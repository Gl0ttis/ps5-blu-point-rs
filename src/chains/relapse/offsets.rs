use crate::firmware::FirmwareVersion;

#[derive(Debug, Clone)]
pub struct OidOffsets {
    pub kind: u64,
    pub kind_byte3: u64,
    pub arg1: u64,
    pub arg1_byte1: u64,
    pub arg1_value: u64,
    pub dead_sink: u64,
}

#[derive(Debug, Clone)]
pub struct OidBOffsets {
    pub kind: u64,
    pub kind_byte3: u64,
    pub arg1: u64,
    pub arg1_value: u64,
    pub visible: u64,
}

#[derive(Debug, Clone)]
pub struct OidCOffsets {
    pub kind: u64,
    pub arg1: u64,
    pub arg1_value: u64,
    pub mib: Vec<i32>,
}

#[derive(Debug, Clone)]
pub struct AioGroupOffsets {
    pub num: u64,
    pub state: u64,
    pub waiters: u64,
}

#[derive(Debug, Clone)]
pub struct FiledescOffsets {
    pub files: u64,
    pub cdir: u64,
    pub rdir: u64,
    pub jdir: u64,
}

#[derive(Debug, Clone)]
pub struct DynlibOffsets {
    pub syscall_start: u64,
    pub syscall_end: u64,
    pub status: u64,
    pub eboot: u64,
    pub segments: u64,
    pub seg_addr: u64,
    pub seg_size: u64,
}

#[derive(Debug, Clone)]
pub struct RelapseOffsets {
    pub oid_original_kind: u32,
    pub oid_writable_kind: u32,
    pub oid_a: OidOffsets,
    pub oid_b: OidBOffsets,
    pub oid_c: OidCOffsets,
    pub walk_counter: u64,
    pub walk_counter_mib: Vec<i32>,
    pub node_mutex: u64,
    pub rodata_probe: u64,
    pub proc_aio_info: u64,
    pub aio_group: AioGroupOffsets,
    pub filedesc: FiledescOffsets,
    pub dynlib: DynlibOffsets,
}

#[derive(Debug, Clone)]
pub struct RelapseTune {
    pub waiters: usize,
    pub requests: usize,
    pub churn_before: usize,
    pub churn_after: usize,
    pub sprays: usize,
    pub worker_blockers: usize,
    pub wait_timeout_us: u64,
    pub spray_mode: String,
}

impl Default for RelapseTune {
    fn default() -> Self {
        Self {
            waiters: 10,
            requests: 13,
            churn_before: 32,
            churn_after: 256,
            sprays: 64,
            worker_blockers: 24,
            wait_timeout_us: 1,
            spray_mode: "aio".to_string(),
        }
    }
}

pub fn lookup(_fw: FirmwareVersion) -> Option<RelapseOffsets> {
    // TODO: generate from relapse_offsets.py via codegen
    None
}
