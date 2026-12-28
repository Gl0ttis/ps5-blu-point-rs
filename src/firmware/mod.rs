mod data;
pub mod kernel;
pub mod libc_gadgets;
pub mod libkernel;
pub mod scenet;

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FirmwareVersion {
    pub major: u8,
    pub minor: u8,
}

impl FirmwareVersion {
    pub const fn new(major: u8, minor: u8) -> Self {
        Self { major, minor }
    }

    pub fn parse(s: &str) -> Option<Self> {
        let (maj, min) = s.split_once('.')?;
        Some(Self {
            major: maj.parse().ok()?,
            minor: min.parse().ok()?,
        })
    }
}

impl fmt::Display for FirmwareVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:02}", self.major, self.minor)
    }
}

#[derive(Debug, Clone, Copy)]
pub enum SyncVariant {
    Direct(u64),
    Ptr(u64),
}

#[derive(Debug, Clone, Copy)]
pub struct ScenetOffsets {
    pub buf_recv: u64,
    pub buf_hdr: u64,
    pub data_start: u64,
    pub timer_mgr: u64,
    pub session_head: u64,
    pub dispatcher: u64,
    pub sendnotif: u64,
    pub build_request: u64,
    pub pool_start: u64,
    pub pool_end: u64,
    pub n_align: u64,
    pub n_range: (u64, u64),
    pub got_memset: u64,
    pub got_close: u64,
    pub plt_memcpy: u64,
    pub plt_socketex: u64,
    pub plt_bind: u64,
    pub plt_listen: u64,
    pub plt_accept: u64,
    pub plt_ioctl: u64,
    pub plt_read: u64,
    pub plt_usleep: u64,
    pub plt_pthread_create: u64,
    pub plt_pthread_join: u64,
    pub plt_pthread_mutex_unlock: u64,
    pub signal_eventloop: u64,
    pub thread_exit: u64,
    pub sync_signal: u64,
    pub sync_obj: SyncVariant,
}

#[derive(Debug, Clone, Copy)]
pub struct LibcGadgets {
    pub ret: u64,
    pub pop_rdi: u64,
    pub pop_rsi: u64,
    pub pop_rcx: u64,
    pub pop_rax: u64,
    pub store: u64,
    pub pivot: u64,
    pub load_rdi: u64,
    pub memset_entry: u64,
    pub pop_rdx: Option<u64>,
    pub mov_rdx_rsi: Option<u64>,
    pub pop_rbx_r14: Option<u64>,
    pub mov_r8_rbx_call_rax: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
pub struct LibkernelOffsets {
    pub read: u64,
    pub write: u64,
    pub close: u64,
    pub getpid: u64,
    pub recvfrom: u64,
    pub socket: u64,
    pub connect: u64,
    pub setsockopt: u64,
    pub socketpair: u64,
    pub sysctl: u64,
    pub mmap: u64,
    pub pipe2: u64,
    pub aio_submit_cmd: Option<u64>,
    pub aio_multi_wait: Option<u64>,
    pub aio_multi_poll: Option<u64>,
    pub aio_multi_cancel: Option<u64>,
    pub aio_submit_read: u64,
    pub sysctlbyname: u64,
    pub __sysctl: u64,
    pub jitshm_create: Option<u64>,
    pub close_entry: u64,
    pub pop_rbx_r14: Option<u64>,
    pub mov_r8_rbx_call_r14: Option<u64>,
    pub clean_syscall: u64,
    pub kernel_dlsym: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
pub struct KernelOffsets {
    pub rtmsg2_ret: u64,
    pub cpus: u64,
    pub ntpadj: u64,
    pub allproc: u64,
    pub route_stack_returns: &'static [u64],
    pub route_stack_min_matches: usize,
}

#[derive(Debug, Clone)]
pub struct Firmware {
    pub version: FirmwareVersion,
    pub sn: &'static ScenetOffsets,
    pub lc: &'static LibcGadgets,
    pub lk: &'static LibkernelOffsets,
    pub kernel: Option<&'static KernelOffsets>,
}

impl Firmware {
    pub fn new(version: FirmwareVersion) -> Option<Self> {
        Some(Self {
            version,
            sn: scenet::lookup(version)?,
            lc: libc_gadgets::lookup(version)?,
            lk: libkernel::lookup(version)?,
            kernel: kernel::lookup(version),
        })
    }

    pub fn from_str(s: &str) -> Option<Self> {
        Self::new(FirmwareVersion::parse(s)?)
    }

    pub fn supported_versions() -> &'static [FirmwareVersion] {
        data::SUPPORTED_VERSIONS
    }
}

impl fmt::Display for Firmware {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Firmware({})", self.version)
    }
}
