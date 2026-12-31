use std::collections::HashMap;
use std::io;
use std::net::{Ipv6Addr, SocketAddrV6};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tracing::{debug, warn};

use crate::protocol::dhcp6;

const DHCP6_CLIENT_PORT: u16 = 546;
const DHCP6_SERVER_PORT: u16 = 547;

pub struct Interface {
    pub name: String,
    pub index: u32,
    pub scope_id: u32,
    pub mac: [u8; 6],
}

pub struct Dhcp6Socket {
    sock: Socket,
    pub iface: Interface,
    ra_count: u32,
}

pub struct Dhcp6Message {
    pub msg_type: u8,
    pub txid: [u8; 3],
    pub opts: HashMap<u16, Vec<u8>>,
    pub src: String,
    pub src_scope: u32,
}

impl Dhcp6Socket {
    pub fn bind(iface_name: &str, ifindex: Option<u32>) -> io::Result<Self> {
        let (name, index) = if let Some(idx) = ifindex {
            (iface_name.to_string(), idx)
        } else {
            let idx = iface_index(iface_name)?;
            (iface_name.to_string(), idx)
        };
        let scope_id = index;
        let mac = read_mac(&name, index).unwrap_or([0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01]);

        let sock = Socket::new(Domain::IPV6, Type::DGRAM, None)?;
        sock.set_reuse_address(true)?;

        // Bind to the interface's link-local address if available (pins recv
        // to this interface on all platforms), otherwise fall back to [::]
        let bind_ip = get_link_local(index).unwrap_or(Ipv6Addr::UNSPECIFIED);
        let bind_addr = SocketAddrV6::new(bind_ip, DHCP6_SERVER_PORT, 0, scope_id);
        sock.bind(&SockAddr::from(bind_addr))?;

        // Additional per-platform interface binding
        bind_to_interface(&sock, &name, index);

        let mcast = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0x0001, 0x0002);
        join_multicast(&sock, &mcast, scope_id)?;

        debug!(name, index, scope_id, "DHCPv6 socket bound");

        Ok(Self {
            sock,
            iface: Interface {
                name,
                index,
                scope_id,
                mac,
            },
            ra_count: 0,
        })
    }

    pub fn send_ra(&mut self) -> io::Result<()> {
        self.ra_count += 1;
        let mac = &self.iface.mac;

        let mut ra = Vec::with_capacity(64);
        // ICMPv6 Router Advertisement
        ra.extend_from_slice(&[134, 0, 0, 0]); // type=134, code=0, cksum=0
        ra.extend_from_slice(&[64, 0xC8]); // hop=64, flags=M|O|Prf=High
        ra.extend_from_slice(&1800u16.to_be_bytes()); // lifetime
        ra.extend_from_slice(&[0; 8]); // reachable=0, retrans=0
                                       // Prefix Info option
        ra.extend_from_slice(&[3, 4]); // type=3(prefix), len=4 (32B)
        ra.extend_from_slice(&[64, 0xC0]); // prefixlen=64, L|A
        ra.extend_from_slice(&7200u32.to_be_bytes()); // valid
        ra.extend_from_slice(&3600u32.to_be_bytes()); // preferred
        ra.extend_from_slice(&0u32.to_be_bytes()); // reserved
        ra.extend_from_slice(&[0x20, 0x01, 0x0d, 0x20]); // 2001:0d20::
        ra.extend_from_slice(&[0; 12]);
        // Source link-layer address option
        ra.extend_from_slice(&[1, 1]); // type=1, len=1 (8B)
        ra.extend_from_slice(mac);

        let raw = Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6))?;
        raw.set_multicast_hops_v6(255)?;
        raw.set_unicast_hops_v6(255)?;
        raw.set_multicast_if_v6(self.iface.index)?;
        bind_to_interface(&raw, &self.iface.name, self.iface.index);

        let dest = SocketAddrV6::new(
            Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1),
            0,
            0,
            self.iface.scope_id,
        );
        raw.send_to(&ra, &SockAddr::from(dest))?;
        debug!(count = self.ra_count, "RA sent");
        Ok(())
    }

    pub fn send_pkt(&self, pkt: &[u8], dst: &str, ifidx: u32) -> io::Result<()> {
        let addr = dst
            .split('%')
            .next()
            .unwrap()
            .parse::<Ipv6Addr>()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let dest = SocketAddrV6::new(addr, DHCP6_CLIENT_PORT, 0, ifidx);
        match self.sock.send_to(pkt, &SockAddr::from(dest)) {
            Ok(n) => {
                debug!(len = pkt.len(), sent = n, %dst, ifidx, "sent DHCPv6 packet");
                Ok(())
            }
            Err(e) => {
                warn!(len = pkt.len(), %dst, ifidx, err = %e, "unicast send failed, trying multicast");
                let fallback = SocketAddrV6::new(
                    Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0x0001, 0x0002),
                    DHCP6_CLIENT_PORT,
                    0,
                    ifidx,
                );
                self.sock.send_to(pkt, &SockAddr::from(fallback))?;
                debug!(len = pkt.len(), "sent DHCPv6 packet (multicast fallback)");
                Ok(())
            }
        }
    }

    pub fn wait_msg(
        &mut self,
        types: &[u8],
        timeout: Duration,
        ra_interval: Option<Duration>,
    ) -> Option<Dhcp6Message> {
        let deadline = Instant::now() + timeout;
        let mut next_ra = ra_interval.map(|iv| Instant::now() + iv);

        while Instant::now() < deadline {
            if let Some(nra) = next_ra {
                if Instant::now() >= nra {
                    let _ = self.send_ra();
                    next_ra = ra_interval.map(|iv| Instant::now() + iv);
                }
            }

            let rem = deadline.saturating_duration_since(Instant::now());
            let poll = rem.min(Duration::from_millis(100));
            self.sock.set_read_timeout(Some(poll)).ok();

            let mut buf = [0u8; 4096];
            let (len, addr) = match self.sock.recv_from(unsafe {
                &mut *(&mut buf[..] as *mut [u8] as *mut [std::mem::MaybeUninit<u8>])
            }) {
                Ok((len, addr)) => (len, addr),
                Err(_) => continue,
            };

            let src = addr
                .as_socket_ipv6()
                .map(|a| a.ip().to_string())
                .unwrap_or_default();
            let src_scope = addr.as_socket_ipv6().map(|a| a.scope_id()).unwrap_or(0);

            let data = &buf[..len];
            if let Some(parsed) = dhcp6::parse_dhcp6(data) {
                if types.contains(&parsed.msg_type) {
                    let mut opts = HashMap::new();
                    for (k, v) in parsed.options {
                        opts.insert(k, v);
                    }
                    return Some(Dhcp6Message {
                        msg_type: parsed.msg_type,
                        txid: parsed.txid,
                        opts,
                        src,
                        src_scope,
                    });
                }
            }
        }
        None
    }
}

pub fn ping_alive(ip: &str, timeout: Duration) -> bool {
    let secs = timeout.as_secs().max(1);
    let result = std::process::Command::new("ping")
        .args(["-c", "1", "-W", &secs.to_string(), ip])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    matches!(result, Ok(s) if s.success())
}

fn iface_index(name: &str) -> io::Result<u32> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        let cname = CString::new(name)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad iface name"))?;
        let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
        if idx == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(idx)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("interface resolution not implemented for this platform (tried: {name})"),
        ))
    }
}

fn parse_mac_hex(s: &str) -> Option<[u8; 6]> {
    let hex: String = s.trim().chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 12 {
        return None;
    }
    let bytes: Vec<u8> = (0..6)
        .filter_map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok())
        .collect();
    if bytes.len() == 6 {
        Some([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]])
    } else {
        None
    }
}

fn read_mac(name: &str, ifindex: u32) -> Option<[u8; 6]> {
    // Linux: sysfs
    if let Some(mac) = std::fs::read_to_string(format!("/sys/class/net/{name}/address"))
        .ok()
        .and_then(|s| parse_mac_hex(&s))
    {
        return Some(mac);
    }

    // Windows: PowerShell Get-NetAdapter by ifindex
    #[cfg(target_os = "windows")]
    {
        let query =
            format!("(Get-NetAdapter | Where-Object InterfaceIndex -eq {ifindex}).MacAddress");
        if let Ok(output) = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", &query])
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            if let Some(mac) = parse_mac_hex(text.trim()) {
                return Some(mac);
            }
        }
    }

    let _ = ifindex;
    None
}

fn bind_to_interface(sock: &Socket, _name: &str, _index: u32) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let name_bytes = _name.as_bytes();
        let mut devbuf = [0u8; 16];
        let len = name_bytes.len().min(15);
        devbuf[..len].copy_from_slice(&name_bytes[..len]);
        unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                devbuf.as_ptr() as *const libc::c_void,
                16,
            );
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::io::AsRawSocket;
        const IPPROTO_IPV6: i32 = 41;
        const IPV6_UNICAST_IF: i32 = 31;
        let idx_be = _index.to_be_bytes();
        unsafe {
            extern "system" {
                fn setsockopt(
                    s: usize,
                    level: i32,
                    optname: i32,
                    optval: *const u8,
                    optlen: i32,
                ) -> i32;
            }
            setsockopt(
                sock.as_raw_socket() as usize,
                IPPROTO_IPV6,
                IPV6_UNICAST_IF,
                idx_be.as_ptr(),
                4,
            );
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (sock, _name);
    }
}

fn get_link_local(ifindex: u32) -> Option<Ipv6Addr> {
    // Linux: scan /proc/net/if_inet6
    // Format: addr ifindex(hex) prefixlen(hex) scope(hex) flags name
    if let Ok(content) = std::fs::read_to_string("/proc/net/if_inet6") {
        for line in content.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 5 {
                let idx = u32::from_str_radix(parts[1], 16).unwrap_or(0);
                let scope = u32::from_str_radix(parts[3], 16).unwrap_or(0);
                if idx == ifindex && scope == 0x20 {
                    if let Some(addr) = parse_proc_ipv6(parts[0]) {
                        return Some(addr);
                    }
                }
            }
        }
    }

    // Windows: PowerShell
    #[cfg(target_os = "windows")]
    {
        let query = format!(
            "(Get-NetIPAddress -InterfaceIndex {ifindex} -AddressFamily IPv6 \
             | Where-Object PrefixOrigin -eq 'WellKnown').IPAddress"
        );
        if let Ok(output) = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", &query])
            .output()
        {
            let text = String::from_utf8_lossy(&output.stdout);
            let addr_str = text.trim().split('%').next().unwrap_or("").trim();
            if let Ok(addr) = addr_str.parse::<Ipv6Addr>() {
                return Some(addr);
            }
        }
    }

    None
}

fn parse_proc_ipv6(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for i in 0..16 {
        octets[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(Ipv6Addr::from(octets))
}

fn join_multicast(sock: &Socket, group: &Ipv6Addr, scope_id: u32) -> io::Result<()> {
    if let Err(e) = sock.join_multicast_v6(group, scope_id) {
        warn!("multicast join failed: {e}");
    }
    Ok(())
}
