# Blu-Point (PS5 DHCPv6 Pre-Authentication Remote Code Execution)

Native Rust implementation of the PS5 DHCPv6 pre-authentication remote code execution chain. Exploits vulnerabilities in the DHCPv6 client within `libSceNet.sprx` to achieve full kernel exploitation from the local network with no user interaction beyond the PS5 initiating a network connection.

Single self-contained binary — all payload shellcode is embedded at compile time.

**Patched in PS5 system software 14.42.** The OOB read and stack overflow are both fixed. This release is for educational and archival purposes — if your PS5 is on 14.42 or later, these vulnerabilities no longer exist.

> **System stability is not guaranteed.** The exploit hijacks a DHCPv6 timer callback inside `libSceNet`'s timer manager thread and corrupts the timer chain and session list via heap unlink. While `repair_net_state` zeroes the corrupted data structures and releases the sceNetSync(3) mutex, the hijacked thread either halts in an infinite sleep or exits via `scePthreadExit`, and the network stack internals remain in a non-standard state. PSN sign-in, "Test Internet Connection", and network-heavy operations after exploitation may behave unexpectedly or crash. A full power cycle restores normal operation.

## Vulnerabilities

Three chained bugs in `libSceNet.sprx`:

1. **Out-of-bounds read** in IA_NA option parsing — leaks heap metadata, defeating ASLR in one exchange
2. **Stack buffer overflow** in DNS server address processing — 9 DNS options overflow a 16-entry buffer via MOVBE indexed store, overwriting a pointer passed to `FreeChunk`
3. **Unsafe unlink** in NetPool allocator — no fd/bk validation, giving a write-what-where primitive

## Supported Firmware

All three vulnerabilities confirmed present via static analysis (MOVBE cluster + unlink pattern + IA_NA parsing) in every libSceNet binary from **2.00 through 14.23**. Patched in 14.42.

| Range | Versions | Chain | Hardware-confirmed |
|-------|----------|-------|--------------------|
| **2.00–5.50** | 19 versions | **Full jailbreak** (mov_rdx_rsi fallback, LC R8 JOP) | 4.51, 5.02 |
| **6.00–7.61** | 9 versions | **Full jailbreak** (LC R8 JOP fallback) | 7.20, 7.40, 7.61 |
| **8.00–13.60** | 28 versions | **Full jailbreak** (DHCPv6 → KASLR → relapse → kexec) | 9.40, 11.40, 12.00, 12.70, 13.20, 13.40, 13.60 |
| **14.00** | 1 version | **DHCPv6 RCE** (userland PoC) | Notification RCE live-tested on retail. Relapse patched on 14.00 |
| 14.10–14.23 | — | Vulns confirmed, offsets not derived | — |
| 14.40 | — | **Unknown** | Needs vuln test to determine if patched |
| **14.42+** | — | **Patched** | OOB read and stack overflow both fixed |

57 firmware versions with userland offsets (2.00–14.00); 56 with relapse kernel offsets (2.00–13.60).

## Network Setup

Blu-Point acts as a rogue DHCPv6 server on your computer. The PS5 must be on the same Layer 2 network (same switch or direct Ethernet cable).

### Quick Setup

1. **Connect your PS5 directly to your computer** via Ethernet, or put both on the same switch/VLAN with no router between them.

2. **On the PS5**, go to Settings > Network > Settings > Set Up Internet Connection. Select your connection and configure it with **Manual** IP settings:
   - IP Address: `10.77.0.2`
   - Subnet Mask: `255.255.255.0`
   - Default Gateway: `10.77.0.1`
   - Primary DNS: `10.77.0.1` (or any value)
   - Leave MTU and Proxy as default

3. **On your computer**, assign a static IP on the same subnet:
   ```bash
   # Linux
   sudo ip addr add 10.77.0.1/24 dev eth0
   sudo ip link set eth0 up

   # Windows (admin PowerShell)
   New-NetIPAddress -InterfaceAlias "Ethernet" -IPAddress 10.77.0.1 -PrefixLength 24
   ```

4. **Verify connectivity**:
   ```bash
   ping 10.77.0.2
   ```

When the PS5 performs "Test Internet Connection" (or boots with networking enabled), it sends a DHCPv6 Solicit. Blu-Point responds with crafted Advertise/Reply packets to trigger the vulnerabilities.

## Usage

Requires root/admin for raw socket access.

### Full Exploit

```bash
# Linux (defaults to firmware 13.20)
sudo ./blu-point --iface eth0

# Specify firmware
sudo ./blu-point --iface eth0 --firmware 9.00

# Dry run (stop after GOT leak, print library bases)
sudo ./blu-point --iface eth0 --dry-run

# Verbose output (-v debug, -vv trace)
sudo ./blu-point --iface eth0 -v

# Windows (admin shell, use interface index from Get-NetAdapter)
blu-point.exe --ifindex 2
```

Then trigger **"Test Internet Connection"** on the PS5. The exploit completes in ~3 seconds from first Solicit.

### Payload Delivery (`--send`)

`--send` sends ELF payloads to the PS5 over IPv6 link-local after a successful jailbreak. It connects to elfldr's listening port (9021) using the same link-local address and interface from the exploit exchange — no IPv4 or manual IP configuration needed. Repeatable: payloads are sent in the order specified. Combine with `--forever` to automatically deliver payloads to every PS5 that connects.

```bash
sudo ./blu-point --iface eth0 --send ftpsrv.elf
sudo ./blu-point --iface eth0 --forever --send ps5-mcp.elf --send ftpsrv.elf
```

### Options

```
  --iface <NAME>          Network interface name [default: eth0]
  --ifindex <INDEX>       Interface index (bypasses name resolution)
  --firmware <VERSION>    Target firmware version [default: 13.20]
  --ra-interval <SECS>    RA broadcast interval [default: 4]
  --dry-run               Stop after GOT leak
  --kernel-base <HEX>     Override KASLR leak with known kernel base
  --payload <NAME>        Payload name [default: relapse]
  --spray-mode <MODE>     Force UAF spray method [aio, sendmsg]
  --forever               Persistent server mode
  --send <ELF>            ELF payload to send after jailbreak (repeatable)
  --list-firmware         Show all supported firmware versions
  -v, --verbose           Increase verbosity (-v, -vv)
```

### List Supported Firmware

```bash
./blu-point --list-firmware
```

### Finding Your Interface (Windows)

```powershell
Get-NetAdapter | Format-Table Name, InterfaceIndex, Status, LinkSpeed
```

Use the `InterfaceIndex` value with `--ifindex`.

## Building from Source

### Requirements

- Rust 1.75+ (install via [rustup](https://rustup.rs/))
- Linux: `libc` dev headers (usually pre-installed)
- Cross-compilation: `cross` for arm64 Linux targets

### Build

```bash
git clone --recursive https://github.com/Gl0ttis/ps5-blu-point-rs.git
cd ps5-blu-point-rs
cargo build --release
# Binary at target/release/blu-point
```

### Cross-compile for arm64 Linux

```bash
cargo install cross --git https://github.com/cross-rs/cross
cross build --release --target aarch64-unknown-linux-gnu
```

## Architecture

```
src/
  main.rs                     CLI entry point
  exploit/
    mod.rs                    3-phase exploit state machine (ASLR → ROP → TCP)
    got_leak.rs               DNS overflow, timer chain, GOT value extraction
    kaslr_leak.rs             Route socket KASLR leak + kernel base derivation
    rop_overwrite.rs          TCP pivot loader (socket → bind → accept → read)
  chains/
    relapse/
      orchestrator.rs         Multi-stage kernel exploit over TCP back-channel
      stages.rs               25+ ROP chain stage builders
      offsets.rs              Per-firmware kernel addresses for AIO UAF
  firmware/
    mod.rs                    Offset struct definitions
    versions/                 Per-major-version offset data (v2.rs–v14.rs)
  rop/
    builder.rs                ROP chain builder with firmware-aware gadget selection
    ir.rs                     LLVM-style IR for ROP chain compilation
  protocol/
    dhcp6.rs                  DHCPv6 packet crafting and parsing
  net/
    mod.rs                    DHCPv6 socket, Router Advertisement, multicast
shellcode/
  src/post_esc.rs             Post-escalation shellcode (pipe R/W, compiled from Rust)
  src/post_return_repair.rs   Segment restore shellcode (compiled from Rust)
external/
  elfldr/                     Gl0ttis/elfldr submodule (GPL-3.0, fork with IPv6 + SceRemotePlay)
  elfldr-ps5.elf              Pre-built ELF loader (embedded at compile time)
```

## How It Works

The full exploit completes in a single DHCPv6 exchange:

1. **Router Advertisement** — PS5 initiates DHCPv6, sends a Solicit
2. **OOB Advertise** — Oversized IA_NA leaks heap pointers, defeating ASLR
3. **Exploit Reply** — PS5 sends a Request (leak extracted), we reply with DNS overflow + fake chunk unlink + timer chain — GOT leak reveals `libSceLibcInternal` and `libkernel` bases
4. **ROP Overwrite** — Buffer overwrite arms a delayed timer with `LC_PIVOT`, stack pivot into ROP chain
5. **TCP Pivot** — ROP opens a TCP listener, accepts a connection, reads the next-stage payload
6. **KASLR Leak** — Route socket trick leaks a kernel return address
7. **Relapse** — AIO multi-wait mode-0 UAF, sysctl OID corruption, pipe-based kernel read/write, privilege escalation, OID restore via pipe kwrite, direct elfldr load via JIT ELF parser

## Credits

- Relapse kernel exploit (AIO multi-wait mode-0 UAF) by [ntfargo](https://github.com/ntfargo) and [soniciso1](https://github.com/soniciso1)
- [wobkot](https://github.com/ufm42/wobkot) jailbreak tools by [ufm42](https://github.com/ufm42)
- [elfldr](https://github.com/ps5-payload-dev/elfldr) ELF loader by [John Törnblom](https://github.com/john-tornblom) / ps5-payload-dev (GPL-3.0; this repo uses a [fork](https://github.com/Gl0ttis/elfldr) with IPv6 and SceRemotePlay modifications)
- [Dr.Yenyen](https://github.com/DrYenyen) for domain knowledge and testing
- [Singh2996](https://github.com/Singh2996) for 7.61 relapse fixes (firmware-aware buffers, proc_aio_info, post_esc patching, gadget lookups)
- [15432](https://github.com/15432) for 4.51 relapse fixes (RSI/RDX ordering, CONN_FD relocation, oid_c/walk_counter corrections, derive_N alternate slot, GOT leak retry)

## License

This project is released for educational and research purposes. Use responsibly.

The bundled `external/elfldr-ps5.elf` binary and its source in `external/elfldr/` are derived from [ps5-payload-dev/elfldr](https://github.com/ps5-payload-dev/elfldr) by John Törnblom, licensed under the [GNU General Public License v3.0](https://www.gnu.org/licenses/gpl-3.0.html). The complete modified source is available in the submodule and at [Gl0ttis/elfldr](https://github.com/Gl0ttis/elfldr).
