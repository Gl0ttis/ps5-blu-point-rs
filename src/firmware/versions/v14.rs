use crate::firmware::{FirmwareVersion, ScenetOffsets, LibcGadgets, LibkernelOffsets, SyncVariant};

use super::FirmwareEntry;

pub(super) static SN_14_00: ScenetOffsets = ScenetOffsets {
    buf_recv: 0x49288,
    buf_hdr: 0x49260,
    data_start: 0x49278,
    timer_mgr: 0x65228,
    session_head: 0x65218,
    dispatcher: 0x19090,
    sendnotif: 0x17020,
    build_request: 0x1E8E0,
    pool_start: 0x440A8,
    pool_end: 0x640A4,
    n_align: 0x4000,
    n_range: (0x800000000, 0x840000000),
    got_memset: 0x40700,
    got_close: 0x40708,
    plt_memcpy: 0x31480,
    plt_socketex: 0x314E0,
    plt_bind: 0x314F0,
    plt_listen: 0x31500,
    plt_accept: 0x31510,
    plt_ioctl: 0x315C0,
    plt_read: 0x31640,
    plt_usleep: 0x31700,
    plt_pthread_create: 0x316B0,
    plt_pthread_join: 0x316F0,
    plt_pthread_mutex_unlock: 0x31780,
    signal_eventloop: 0x20540,
    thread_exit: 0x1BA0,
    sync_signal: 0x1DD0,
    sync_obj: SyncVariant::Ptr(0x40018),
};

pub(super) static LC_14_00: LibcGadgets = LibcGadgets {
    ret: 0xC7,
    pop_rdi: 0x33DE2,
    pop_rsi: 0x3B0D9,
    pop_rcx: 0x46B03,
    pop_rax: 0x465DE,
    store: 0x183C7,
    pivot: 0x39B02,
    load_rdi: 0x361F0,
    memset_entry: 0x14810,
    pop_rdx: Some(0x5AC63),
    mov_rdx_rsi: None,
    pop_rbx_r14: Some(0x3B0D7),
    mov_r8_rbx_call_rax: None,
};

pub(super) static LK_14_00: LibkernelOffsets = LibkernelOffsets {
    read: 0x440,
    write: 0x460,
    close: 0x4A0,
    getpid: 0x5C0,
    recvfrom: 0x6E0,
    socket: 0xBE0,
    connect: 0xC00,
    setsockopt: 0xCC0,
    socketpair: 0xF40,
    sysctl: 0x1180,
    mmap: 0x1FC0,
    pipe2: 0x3500,
    aio_submit_cmd: Some(0x32C0),
    aio_multi_wait: Some(0x3200),
    aio_multi_poll: Some(0x3220),
    aio_multi_cancel: Some(0x3260),
    aio_submit_read: 0x17540,
    sysctlbyname: 0x121A0,
    __sysctl: 0x1180,
    jitshm_create: Some(0x19590),
    close_entry: 0x4A0,
    pop_rbx_r14: Some(0x357B9),
    mov_r8_rbx_call_r14: Some(0x2BDBE),
    clean_syscall: 0x3E7,
    kernel_dlsym: Some(0x36790),
};

pub(super) fn entries() -> Vec<FirmwareEntry> {
    vec![
        FirmwareEntry {
            version: FirmwareVersion::new(14, 0),
            sn: SN_14_00,
            lc: LC_14_00,
            lk: LK_14_00,
            kernel: None,
            relapse: None, // populated by versions/mod.rs
        },
    ]
}
