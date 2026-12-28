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

const COMMON_AIO_GROUP: AioGroupOffsets = AioGroupOffsets {
    num: 0x00,
    state: 0x08,
    waiters: 0x50,
};

const COMMON_FILEDESC: FiledescOffsets = FiledescOffsets {
    files: 0x00,
    cdir: 0x08,
    rdir: 0x10,
    jdir: 0x18,
};

const COMMON_DYNLIB: DynlibOffsets = DynlibOffsets {
    syscall_start: 0xF0,
    syscall_end: 0xF8,
    status: 0x140,
    eboot: 0x00,
    segments: 0x40,
    seg_addr: 0x08,
    seg_size: 0x10,
};

const DYNLIB_PRE7: DynlibOffsets = DynlibOffsets {
    syscall_start: 0xF0,
    syscall_end: 0xF8,
    status: 0x118,
    eboot: 0x00,
    segments: 0x40,
    seg_addr: 0x08,
    seg_size: 0x10,
};

fn mk(
    oid_a: OidOffsets,
    oid_b: OidBOffsets,
    oid_c_kind: u64,
    oid_c_arg1: u64,
    oid_c_arg1_value: u64,
    oid_c_mib: [i32; 2],
    walk_counter: u64,
    node_mutex: u64,
    rodata_probe: u64,
    writable_kind: u32,
    proc_aio_info: u64,
    dynlib: DynlibOffsets,
) -> RelapseOffsets {
    RelapseOffsets {
        oid_original_kind: 0x80048002,
        oid_writable_kind: writable_kind,
        oid_a,
        oid_b,
        oid_c: OidCOffsets {
            kind: oid_c_kind,
            arg1: oid_c_arg1,
            arg1_value: oid_c_arg1_value,
            mib: oid_c_mib.to_vec(),
        },
        walk_counter,
        walk_counter_mib: vec![9, 7],
        node_mutex,
        rodata_probe,
        proc_aio_info,
        aio_group: COMMON_AIO_GROUP,
        filedesc: COMMON_FILEDESC,
        dynlib,
    }
}

pub fn lookup(fw: FirmwareVersion) -> Option<RelapseOffsets> {
    let (major, minor) = (fw.major, fw.minor);

    let proc_aio = match major {
        0..=2 => 0x0BC8,
        3..=5 => 0x0C00,
        6 => 0x0C28,
        7..=9 => 0x0C38,
        10 | 11 => 0x0C40,
        _ => 0x0C48,
    };

    let dynlib = if major < 7 { DYNLIB_PRE7 } else { COMMON_DYNLIB };

    let r = match (major, minor) {
        (2, 0) => mk(
            OidOffsets { kind: 0x034BE3EC, kind_byte3: 0x034BE3EF, arg1: 0x034BE3F0, arg1_byte1: 0x034BE3F1, arg1_value: 0x034BE3C8, dead_sink: 0x034BE427 },
            OidBOffsets { kind: 0x034BE2C4, kind_byte3: 0x034BE2C7, arg1: 0x034BE2C8, arg1_value: 0x034BE1E0, visible: 0x034BE300 },
            0x034BE44C, 0x034BE450, 0x081E2A6C, [9, 8],
            0x081E2A68, 0x027BDE38, 0x01F5E51A, 0x70048002, proc_aio, dynlib,
        ),
        (2, 20) => mk(
            OidOffsets { kind: 0x034BE4EC, kind_byte3: 0x034BE4EF, arg1: 0x034BE4F0, arg1_byte1: 0x034BE4F1, arg1_value: 0x034BE4C8, dead_sink: 0x034BE527 },
            OidBOffsets { kind: 0x034BE3C4, kind_byte3: 0x034BE3C7, arg1: 0x034BE3C8, arg1_value: 0x034BE2E0, visible: 0x034BE400 },
            0x034BE54C, 0x034BE550, 0x081E2A6C, [9, 8],
            0x081E2A68, 0x027BDE78, 0x01F5DF93, 0x70048002, proc_aio, dynlib,
        ),
        (2, 25) => mk(
            OidOffsets { kind: 0x034BE4EC, kind_byte3: 0x034BE4EF, arg1: 0x034BE4F0, arg1_byte1: 0x034BE4F1, arg1_value: 0x034BE4C8, dead_sink: 0x034BE527 },
            OidBOffsets { kind: 0x034BE3C4, kind_byte3: 0x034BE3C7, arg1: 0x034BE3C8, arg1_value: 0x034BE2E0, visible: 0x034BE400 },
            0x034BE54C, 0x034BE550, 0x081E2A6C, [9, 8],
            0x081E2A68, 0x027BDE78, 0x01F5E9E8, 0x70048002, proc_aio, dynlib,
        ),
        (2, 26) => mk(
            OidOffsets { kind: 0x034BE4EC, kind_byte3: 0x034BE4EF, arg1: 0x034BE4F0, arg1_byte1: 0x034BE4F1, arg1_value: 0x034BE4C8, dead_sink: 0x034BE527 },
            OidBOffsets { kind: 0x034BE3C4, kind_byte3: 0x034BE3C7, arg1: 0x034BE3C8, arg1_value: 0x034BE2E0, visible: 0x034BE400 },
            0x034BE54C, 0x034BE550, 0x081E2A6C, [9, 8],
            0x081E2A68, 0x027BDE78, 0x01F5E308, 0x70048002, proc_aio, dynlib,
        ),
        (2, 30) => mk(
            OidOffsets { kind: 0x034BE66C, kind_byte3: 0x034BE66F, arg1: 0x034BE670, arg1_byte1: 0x034BE671, arg1_value: 0x034BE648, dead_sink: 0x034BE6A7 },
            OidBOffsets { kind: 0x034BE544, kind_byte3: 0x034BE547, arg1: 0x034BE548, arg1_value: 0x034BE460, visible: 0x034BE580 },
            0x034C950C, 0x034C9510, 0x0822267C, [9, 8],
            0x08222678, 0x027BDFF8, 0x01F5EF43, 0x70048002, proc_aio, dynlib,
        ),
        (2, 50) => mk(
            OidOffsets { kind: 0x034BE6AC, kind_byte3: 0x034BE6AF, arg1: 0x034BE6B0, arg1_byte1: 0x034BE6B1, arg1_value: 0x034BE688, dead_sink: 0x034BE6E7 },
            OidBOffsets { kind: 0x034BE584, kind_byte3: 0x034BE587, arg1: 0x034BE588, arg1_value: 0x034BE4A0, visible: 0x034BE5C0 },
            0x034BE70C, 0x034BE710, 0x081E2A6C, [9, 8],
            0x081E2A68, 0x027BDFF8, 0x01F5E5A1, 0x70048002, proc_aio, dynlib,
        ),
        (3, 0) => mk(
            OidOffsets { kind: 0x0256D72C, kind_byte3: 0x0256D72F, arg1: 0x0256D730, arg1_byte1: 0x0256D731, arg1_value: 0x0256D708, dead_sink: 0x0256D767 },
            OidBOffsets { kind: 0x0256D604, kind_byte3: 0x0256D607, arg1: 0x0256D608, arg1_value: 0x0256D520, visible: 0x0256D640 },
            0x0256D78C, 0x0256D790, 0x072B922C, [9, 8],
            0x072B9228, 0x0186E9F8, 0x00FB90EF, 0x7F048002, proc_aio, dynlib,
        ),
        (3, 10) => mk(
            OidOffsets { kind: 0x0256D72C, kind_byte3: 0x0256D72F, arg1: 0x0256D730, arg1_byte1: 0x0256D731, arg1_value: 0x0256D708, dead_sink: 0x0256D767 },
            OidBOffsets { kind: 0x0256D604, kind_byte3: 0x0256D607, arg1: 0x0256D608, arg1_value: 0x0256D520, visible: 0x0256D640 },
            0x0256D78C, 0x0256D790, 0x072B922C, [9, 8],
            0x072B9228, 0x0186E9F8, 0x00FB889F, 0x7F048002, proc_aio, dynlib,
        ),
        (3, 20) => mk(
            OidOffsets { kind: 0x0256D72C, kind_byte3: 0x0256D72F, arg1: 0x0256D730, arg1_byte1: 0x0256D731, arg1_value: 0x0256D708, dead_sink: 0x0256D767 },
            OidBOffsets { kind: 0x0256D604, kind_byte3: 0x0256D607, arg1: 0x0256D608, arg1_value: 0x0256D520, visible: 0x0256D640 },
            0x0256D78C, 0x0256D790, 0x072B922C, [9, 8],
            0x072B9228, 0x0186E9F8, 0x00FB8C4C, 0x7F048002, proc_aio, dynlib,
        ),
        (3, 21) => mk(
            OidOffsets { kind: 0x0256D72C, kind_byte3: 0x0256D72F, arg1: 0x0256D730, arg1_byte1: 0x0256D731, arg1_value: 0x0256D708, dead_sink: 0x0256D767 },
            OidBOffsets { kind: 0x0256D604, kind_byte3: 0x0256D607, arg1: 0x0256D608, arg1_value: 0x0256D520, visible: 0x0256D640 },
            0x0256D78C, 0x0256D790, 0x072B922C, [9, 8],
            0x072B9228, 0x0186E9F8, 0x00FB8A70, 0x7F048002, proc_aio, dynlib,
        ),
        (4, 0) => mk(
            OidOffsets { kind: 0x0260FD6C, kind_byte3: 0x0260FD6F, arg1: 0x0260FD70, arg1_byte1: 0x0260FD71, arg1_value: 0x0260FD48, dead_sink: 0x0260FDA7 },
            OidBOffsets { kind: 0x0260FC44, kind_byte3: 0x0260FC47, arg1: 0x0260FC48, arg1_value: 0x0260FB60, visible: 0x0260FC80 },
            0x0293248C, 0x02932490, 0x072653FC, [9, 8],
            0x072653F8, 0x0190F758, 0x00FF0D84, 0x7F048002, proc_aio, dynlib,
        ),
        (4, 2) => mk(
            OidOffsets { kind: 0x0260FD6C, kind_byte3: 0x0260FD6F, arg1: 0x0260FD70, arg1_byte1: 0x0260FD71, arg1_value: 0x0260FD48, dead_sink: 0x0260FDA7 },
            OidBOffsets { kind: 0x0260FC44, kind_byte3: 0x0260FC47, arg1: 0x0260FC48, arg1_value: 0x0260FB60, visible: 0x0260FC80 },
            0x0293248C, 0x02932490, 0x072653FC, [9, 8],
            0x072653F8, 0x0190F758, 0x00FF15CB, 0x7F048002, proc_aio, dynlib,
        ),
        (4, 3) => mk(
            OidOffsets { kind: 0x0260FD6C, kind_byte3: 0x0260FD6F, arg1: 0x0260FD70, arg1_byte1: 0x0260FD71, arg1_value: 0x0260FD48, dead_sink: 0x0260FDA7 },
            OidBOffsets { kind: 0x0260FC44, kind_byte3: 0x0260FC47, arg1: 0x0260FC48, arg1_value: 0x0260FB60, visible: 0x0260FC80 },
            0x0293248C, 0x02932490, 0x072653FC, [9, 8],
            0x072653F8, 0x0190F758, 0x00FF1398, 0x7F048002, proc_aio, dynlib,
        ),
        (4, 50) => mk(
            OidOffsets { kind: 0x0260FD6C, kind_byte3: 0x0260FD6F, arg1: 0x0260FD70, arg1_byte1: 0x0260FD71, arg1_value: 0x0260FD48, dead_sink: 0x0260FDA7 },
            OidBOffsets { kind: 0x0260FC44, kind_byte3: 0x0260FC47, arg1: 0x0260FC48, arg1_value: 0x0260FB60, visible: 0x0260FC80 },
            0x0293248C, 0x02932490, 0x072653FC, [9, 8],
            0x072653F8, 0x0190F758, 0x00FF0D52, 0x7F048002, proc_aio, dynlib,
        ),
        (4, 51) => mk(
            OidOffsets { kind: 0x0260FD6C, kind_byte3: 0x0260FD6F, arg1: 0x0260FD70, arg1_byte1: 0x0260FD71, arg1_value: 0x0260FD48, dead_sink: 0x0260FDA7 },
            OidBOffsets { kind: 0x0260FC44, kind_byte3: 0x0260FC47, arg1: 0x0260FC48, arg1_value: 0x0260FB60, visible: 0x0260FC80 },
            0x0293248C, 0x02932490, 0x072653FC, [9, 8],
            0x072653F8, 0x0190F758, 0x00FF119E, 0x7F048002, proc_aio, dynlib,
        ),
        (5, 0) => mk(
            OidOffsets { kind: 0x0273C6FC, kind_byte3: 0x0273C6FF, arg1: 0x0273C700, arg1_byte1: 0x0273C701, arg1_value: 0x0273C6D8, dead_sink: 0x0273C737 },
            OidBOffsets { kind: 0x0273C5D4, kind_byte3: 0x0273C5D7, arg1: 0x0273C5D8, arg1_value: 0x0273C4F0, visible: 0x0273C610 },
            0x02A5EF6C, 0x02A5EF70, 0x0741327C, [9, 8],
            0x07413278, 0x01A3EFB8, 0x01074B80, 0x7F048002, proc_aio, dynlib,
        ),
        (5, 2) => mk(
            OidOffsets { kind: 0x0273C6FC, kind_byte3: 0x0273C6FF, arg1: 0x0273C700, arg1_byte1: 0x0273C701, arg1_value: 0x0273C6D8, dead_sink: 0x0273C737 },
            OidBOffsets { kind: 0x0273C5D4, kind_byte3: 0x0273C5D7, arg1: 0x0273C5D8, arg1_value: 0x0273C4F0, visible: 0x0273C610 },
            0x02A5EF6C, 0x02A5EF70, 0x0741327C, [9, 8],
            0x07413278, 0x01A3EFB8, 0x01074AC6, 0x7F048002, proc_aio, dynlib,
        ),
        (5, 10) => mk(
            OidOffsets { kind: 0x0273C6FC, kind_byte3: 0x0273C6FF, arg1: 0x0273C700, arg1_byte1: 0x0273C701, arg1_value: 0x0273C6D8, dead_sink: 0x0273C737 },
            OidBOffsets { kind: 0x0273C5D4, kind_byte3: 0x0273C5D7, arg1: 0x0273C5D8, arg1_value: 0x0273C4F0, visible: 0x0273C610 },
            0x02A5EF6C, 0x02A5EF70, 0x0741327C, [9, 8],
            0x07413278, 0x01A3EFB8, 0x01074396, 0x7F048002, proc_aio, dynlib,
        ),
        (5, 50) => mk(
            OidOffsets { kind: 0x0273C83C, kind_byte3: 0x0273C83F, arg1: 0x0273C840, arg1_byte1: 0x0273C841, arg1_value: 0x0273C818, dead_sink: 0x0273C877 },
            OidBOffsets { kind: 0x0273C714, kind_byte3: 0x0273C717, arg1: 0x0273C718, arg1_value: 0x0273C630, visible: 0x0273C750 },
            0x02A5F0AC, 0x02A5F0B0, 0x0741327C, [9, 8],
            0x07413278, 0x01A3EFB8, 0x01075165, 0x7F048002, proc_aio, dynlib,
        ),
        (6, 0) => mk(
            OidOffsets { kind: 0x0277E4DC, kind_byte3: 0x0277E4DF, arg1: 0x0277E4E0, arg1_byte1: 0x0277E4E1, arg1_value: 0x0277E4B8, dead_sink: 0x0277E517 },
            OidBOffsets { kind: 0x0277E3B4, kind_byte3: 0x0277E3B7, arg1: 0x0277E3B8, arg1_value: 0x0277E2D0, visible: 0x0277E3F0 },
            0x02AA0D4C, 0x02AA0D50, 0x0737FC3C, [9, 8],
            0x0737FC38, 0x01A7F478, 0x0109ABC9, 0x7F048002, proc_aio, dynlib,
        ),
        (6, 2) => mk(
            OidOffsets { kind: 0x0277E4DC, kind_byte3: 0x0277E4DF, arg1: 0x0277E4E0, arg1_byte1: 0x0277E4E1, arg1_value: 0x0277E4B8, dead_sink: 0x0277E517 },
            OidBOffsets { kind: 0x0277E3B4, kind_byte3: 0x0277E3B7, arg1: 0x0277E3B8, arg1_value: 0x0277E2D0, visible: 0x0277E3F0 },
            0x02AA0D4C, 0x02AA0D50, 0x0737FC3C, [9, 8],
            0x0737FC38, 0x01A7F478, 0x0109B728, 0x7F048002, proc_aio, dynlib,
        ),
        (6, 50) => mk(
            OidOffsets { kind: 0x0277E4DC, kind_byte3: 0x0277E4DF, arg1: 0x0277E4E0, arg1_byte1: 0x0277E4E1, arg1_value: 0x0277E4B8, dead_sink: 0x0277E517 },
            OidBOffsets { kind: 0x0277E3B4, kind_byte3: 0x0277E3B7, arg1: 0x0277E3B8, arg1_value: 0x0277E2D0, visible: 0x0277E3F0 },
            0x02AA0D4C, 0x02AA0D50, 0x0737FC3C, [9, 8],
            0x0737FC38, 0x01A7F478, 0x0109B055, 0x7F048002, proc_aio, dynlib,
        ),
        (7, 0) => mk(
            OidOffsets { kind: 0x027706DC, kind_byte3: 0x027706DF, arg1: 0x027706E0, arg1_byte1: 0x027706E1, arg1_value: 0x027706B8, dead_sink: 0x027706E8 },
            OidBOffsets { kind: 0x027705B4, kind_byte3: 0x027705B7, arg1: 0x027705B8, arg1_value: 0x027704D0, visible: 0x027705F0 },
            0x02A92FBC, 0x02A92FC0, 0x03C93F3C, [9, 8],
            0x03C93F38, 0x01A6FE18, 0x01010A7A, 0x7F048002, proc_aio, dynlib,
        ),
        (7, 1) => mk(
            OidOffsets { kind: 0x027706DC, kind_byte3: 0x027706DF, arg1: 0x027706E0, arg1_byte1: 0x027706E1, arg1_value: 0x027706B8, dead_sink: 0x027706E8 },
            OidBOffsets { kind: 0x027705B4, kind_byte3: 0x027705B7, arg1: 0x027705B8, arg1_value: 0x027704D0, visible: 0x027705F0 },
            0x02A92FBC, 0x02A92FC0, 0x03C93F3C, [9, 8],
            0x03C93F38, 0x01A6FE18, 0x01010FA2, 0x7F048002, proc_aio, dynlib,
        ),
        (7, 20) => mk(
            OidOffsets { kind: 0x0277079C, kind_byte3: 0x0277079F, arg1: 0x027707A0, arg1_byte1: 0x027707A1, arg1_value: 0x02770778, dead_sink: 0x027707A8 },
            OidBOffsets { kind: 0x02770674, kind_byte3: 0x02770677, arg1: 0x02770678, arg1_value: 0x02770590, visible: 0x027706B0 },
            0x02A9307C, 0x02A93080, 0x03C93F7C, [9, 8],
            0x03C93F78, 0x01A6FED8, 0x01010B71, 0x7F048002, proc_aio, dynlib,
        ),
        (7, 40) => mk(
            OidOffsets { kind: 0x0277079C, kind_byte3: 0x0277079F, arg1: 0x027707A0, arg1_byte1: 0x027707A1, arg1_value: 0x02770778, dead_sink: 0x027707A8 },
            OidBOffsets { kind: 0x02770674, kind_byte3: 0x02770677, arg1: 0x02770678, arg1_value: 0x02770590, visible: 0x027706B0 },
            0x02A9307C, 0x02A93080, 0x03C93F7C, [9, 8],
            0x03C93F78, 0x01A6FED8, 0x010110B6, 0x7F048002, proc_aio, dynlib,
        ),
        (7, 60) => mk(
            OidOffsets { kind: 0x0277081C, kind_byte3: 0x0277081F, arg1: 0x02770820, arg1_byte1: 0x02770821, arg1_value: 0x027707F8, dead_sink: 0x02770828 },
            OidBOffsets { kind: 0x027706F4, kind_byte3: 0x027706F7, arg1: 0x027706F8, arg1_value: 0x02770610, visible: 0x02770730 },
            0x02A930FC, 0x02A93100, 0x03C93F7C, [9, 8],
            0x03C93F78, 0x01A6FED8, 0x01010BCA, 0x7F048002, proc_aio, dynlib,
        ),
        (7, 61) => mk(
            OidOffsets { kind: 0x0277081C, kind_byte3: 0x0277081F, arg1: 0x02770820, arg1_byte1: 0x02770821, arg1_value: 0x027707F8, dead_sink: 0x02770828 },
            OidBOffsets { kind: 0x027706F4, kind_byte3: 0x027706F7, arg1: 0x027706F8, arg1_value: 0x02770610, visible: 0x02770730 },
            0x02A930FC, 0x02A93100, 0x03C93F7C, [9, 8],
            0x03C93F78, 0x01A6FED8, 0x0101114F, 0x7F048002, proc_aio, dynlib,
        ),
        (8, 0) => mk(
            OidOffsets { kind: 0x027914FC, kind_byte3: 0x027914FF, arg1: 0x02791500, arg1_byte1: 0x02791501, arg1_value: 0x027914D8, dead_sink: 0x02791508 },
            OidBOffsets { kind: 0x027913D4, kind_byte3: 0x027913D7, arg1: 0x027913D8, arg1_value: 0x027912F0, visible: 0x02791410 },
            0x02AB3DDC, 0x02AB3DE0, 0x03CE7F7C, [9, 8],
            0x03CE7F78, 0x01A8FF48, 0x010254E9, 0x7F048002, proc_aio, dynlib,
        ),
        (8, 20) => mk(
            OidOffsets { kind: 0x027913BC, kind_byte3: 0x027913BF, arg1: 0x027913C0, arg1_byte1: 0x027913C1, arg1_value: 0x02791398, dead_sink: 0x027913C8 },
            OidBOffsets { kind: 0x02791294, kind_byte3: 0x02791297, arg1: 0x02791298, arg1_value: 0x027911B0, visible: 0x027912D0 },
            0x02AB3C9C, 0x02AB3CA0, 0x03CE7F7C, [9, 8],
            0x03CE7F78, 0x01A8FF48, 0x0102527F, 0x7F048002, proc_aio, dynlib,
        ),
        (8, 40) => mk(
            OidOffsets { kind: 0x027913BC, kind_byte3: 0x027913BF, arg1: 0x027913C0, arg1_byte1: 0x027913C1, arg1_value: 0x02791398, dead_sink: 0x027913C8 },
            OidBOffsets { kind: 0x02791294, kind_byte3: 0x02791297, arg1: 0x02791298, arg1_value: 0x027911B0, visible: 0x027912D0 },
            0x02AB3C9C, 0x02AB3CA0, 0x03CE7F7C, [9, 8],
            0x03CE7F78, 0x01A8FF48, 0x01024D9F, 0x7F048002, proc_aio, dynlib,
        ),
        (8, 60) => mk(
            OidOffsets { kind: 0x027913BC, kind_byte3: 0x027913BF, arg1: 0x027913C0, arg1_byte1: 0x027913C1, arg1_value: 0x02791398, dead_sink: 0x027913C8 },
            OidBOffsets { kind: 0x02791294, kind_byte3: 0x02791297, arg1: 0x02791298, arg1_value: 0x027911B0, visible: 0x027912D0 },
            0x02AB3C9C, 0x02AB3CA0, 0x03CE7F7C, [9, 8],
            0x03CE7F78, 0x01A8FF48, 0x0102534F, 0x7F048002, proc_aio, dynlib,
        ),
        (9, 0) => mk(
            OidOffsets { kind: 0x02787ACC, kind_byte3: 0x02787ACF, arg1: 0x02787AD0, arg1_byte1: 0x02787AD1, arg1_value: 0x02787AA8, dead_sink: 0x02787AD8 },
            OidBOffsets { kind: 0x027879A4, kind_byte3: 0x027879A7, arg1: 0x027879A8, arg1_value: 0x027878C0, visible: 0x027879E0 },
            0x02AAA68C, 0x02AAA690, 0x03BF8F3C, [9, 8],
            0x03BF8F38, 0x01A588E8, 0x0110791A, 0x7F048002, proc_aio, dynlib,
        ),
        (9, 20) => mk(
            OidOffsets { kind: 0x02787ACC, kind_byte3: 0x02787ACF, arg1: 0x02787AD0, arg1_byte1: 0x02787AD1, arg1_value: 0x02787AA8, dead_sink: 0x02787AD8 },
            OidBOffsets { kind: 0x027879A4, kind_byte3: 0x027879A7, arg1: 0x027879A8, arg1_value: 0x027878C0, visible: 0x027879E0 },
            0x02AAA68C, 0x02AAA690, 0x03BF8F3C, [9, 8],
            0x03BF8F38, 0x01A588E8, 0x011077CF, 0x7F048002, proc_aio, dynlib,
        ),
        (9, 40) => mk(
            OidOffsets { kind: 0x02787ACC, kind_byte3: 0x02787ACF, arg1: 0x02787AD0, arg1_byte1: 0x02787AD1, arg1_value: 0x02787AA8, dead_sink: 0x02787AD8 },
            OidBOffsets { kind: 0x027879A4, kind_byte3: 0x027879A7, arg1: 0x027879A8, arg1_value: 0x027878C0, visible: 0x027879E0 },
            0x02AAA68C, 0x02AAA690, 0x03BF8F3C, [9, 8],
            0x03BF8F38, 0x01A588E8, 0x0110790F, 0x7F048002, proc_aio, dynlib,
        ),
        (9, 60) => mk(
            OidOffsets { kind: 0x02787ACC, kind_byte3: 0x02787ACF, arg1: 0x02787AD0, arg1_byte1: 0x02787AD1, arg1_value: 0x02787AA8, dead_sink: 0x02787AD8 },
            OidBOffsets { kind: 0x027879A4, kind_byte3: 0x027879A7, arg1: 0x027879A8, arg1_value: 0x027878C0, visible: 0x027879E0 },
            0x02AAA68C, 0x02AAA690, 0x03BF8F3C, [9, 8],
            0x03BF8F38, 0x01A588E8, 0x01107BFA, 0x7F048002, proc_aio, dynlib,
        ),
        (10, 0) => mk(
            OidOffsets { kind: 0x027A814C, kind_byte3: 0x027A814F, arg1: 0x027A8150, arg1_byte1: 0x027A8151, arg1_value: 0x027A8128, dead_sink: 0x027A8158 },
            OidBOffsets { kind: 0x027A8024, kind_byte3: 0x027A8027, arg1: 0x027A8028, arg1_value: 0x027A7F40, visible: 0x027A8060 },
            0x02ACADEC, 0x02ACADF0, 0x03BE306C, [9, 8],
            0x03BE3078, 0x01A78978, 0x0112DAE5, 0x7F048002, proc_aio, dynlib,
        ),
        (10, 1) => mk(
            OidOffsets { kind: 0x027A814C, kind_byte3: 0x027A814F, arg1: 0x027A8150, arg1_byte1: 0x027A8151, arg1_value: 0x027A8128, dead_sink: 0x027A8158 },
            OidBOffsets { kind: 0x027A8024, kind_byte3: 0x027A8027, arg1: 0x027A8028, arg1_value: 0x027A7F40, visible: 0x027A8060 },
            0x02ACADEC, 0x02ACADF0, 0x03BE307C, [9, 8],
            0x03BE3078, 0x01A78978, 0x0112DB73, 0x7F048002, proc_aio, dynlib,
        ),
        (10, 20) => mk(
            OidOffsets { kind: 0x027A814C, kind_byte3: 0x027A814F, arg1: 0x027A8150, arg1_byte1: 0x027A8151, arg1_value: 0x027A8128, dead_sink: 0x027A8158 },
            OidBOffsets { kind: 0x027A8024, kind_byte3: 0x027A8027, arg1: 0x027A8028, arg1_value: 0x027A7F40, visible: 0x027A8060 },
            0x02ACADEC, 0x02ACADF0, 0x03BE307C, [9, 8],
            0x03BE3078, 0x01A78978, 0x0112DAF5, 0x7F048002, proc_aio, dynlib,
        ),
        (10, 40) => mk(
            OidOffsets { kind: 0x027A814C, kind_byte3: 0x027A814F, arg1: 0x027A8150, arg1_byte1: 0x027A8151, arg1_value: 0x027A8128, dead_sink: 0x027A8158 },
            OidBOffsets { kind: 0x027A8024, kind_byte3: 0x027A8027, arg1: 0x027A8028, arg1_value: 0x027A7F40, visible: 0x027A8060 },
            0x02ACADEC, 0x02ACADF0, 0x03BE307C, [9, 8],
            0x03BE3078, 0x01A78978, 0x0112DB1F, 0x7F048002, proc_aio, dynlib,
        ),
        (10, 60) => mk(
            OidOffsets { kind: 0x027A814C, kind_byte3: 0x027A814F, arg1: 0x027A8150, arg1_byte1: 0x027A8151, arg1_value: 0x027A8128, dead_sink: 0x027A8158 },
            OidBOffsets { kind: 0x027A8024, kind_byte3: 0x027A8027, arg1: 0x027A8028, arg1_value: 0x027A7F40, visible: 0x027A8060 },
            0x02ACADEC, 0x02ACADF0, 0x03BE307C, [9, 8],
            0x03BE3078, 0x01A78978, 0x0112D569, 0x7F048002, proc_aio, dynlib,
        ),
        (11, 0) => mk(
            OidOffsets { kind: 0x02929E6C, kind_byte3: 0x02929E6F, arg1: 0x02929E70, arg1_byte1: 0x02929E71, arg1_value: 0x02929E48, dead_sink: 0x02929E78 },
            OidBOffsets { kind: 0x02929D44, kind_byte3: 0x02929D47, arg1: 0x02929D48, arg1_value: 0x02929C60, visible: 0x02929D80 },
            0x02C4CB2C, 0x02C4CB30, 0x03D670BC, [9, 8],
            0x03D670B8, 0x01AF9F18, 0x011A7ABA, 0x7F048002, proc_aio, dynlib,
        ),
        (11, 20) => mk(
            OidOffsets { kind: 0x02929E6C, kind_byte3: 0x02929E6F, arg1: 0x02929E70, arg1_byte1: 0x02929E71, arg1_value: 0x02929E48, dead_sink: 0x02929E78 },
            OidBOffsets { kind: 0x02929D44, kind_byte3: 0x02929D47, arg1: 0x02929D48, arg1_value: 0x02929C60, visible: 0x02929D80 },
            0x02C4CB2C, 0x02C4CB30, 0x03D670BC, [9, 8],
            0x03D670B8, 0x01AF9F18, 0x011A7625, 0x7F048002, proc_aio, dynlib,
        ),
        (11, 40) => mk(
            OidOffsets { kind: 0x02929EAC, kind_byte3: 0x02929EAF, arg1: 0x02929EB0, arg1_byte1: 0x02929EB1, arg1_value: 0x02929E88, dead_sink: 0x02929EB8 },
            OidBOffsets { kind: 0x02929D84, kind_byte3: 0x02929D87, arg1: 0x02929D88, arg1_value: 0x02929CA0, visible: 0x02929DC0 },
            0x02C4CB6C, 0x02C4CB70, 0x03D670BC, [9, 8],
            0x03D670B8, 0x035686D0, 0x011A7C0E, 0x7F048002, proc_aio, dynlib,
        ),
        (11, 60) => mk(
            OidOffsets { kind: 0x02929EEC, kind_byte3: 0x02929EEF, arg1: 0x02929EF0, arg1_byte1: 0x02929EF1, arg1_value: 0x02929EC8, dead_sink: 0x02929EF8 },
            OidBOffsets { kind: 0x02929DC4, kind_byte3: 0x02929DC7, arg1: 0x02929DC8, arg1_value: 0x02929CE0, visible: 0x02929E00 },
            0x02C4CBAC, 0x02C4CBB0, 0x03D670BC, [9, 8],
            0x03D670B8, 0x03B77E20, 0x011A7987, 0x7F048002, proc_aio, dynlib,
        ),
        (12, 0) => mk(
            OidOffsets { kind: 0x0294B41C, kind_byte3: 0x0294B41F, arg1: 0x0294B420, arg1_byte1: 0x0294B421, arg1_value: 0x0294B3F8, dead_sink: 0x0294B428 },
            OidBOffsets { kind: 0x0294B2F4, kind_byte3: 0x0294B2F7, arg1: 0x0294B2F8, arg1_value: 0x0294B210, visible: 0x0294B330 },
            0x02C6E11C, 0x02C6E120, 0x03DA32BC, [9, 8],
            0x03DA32B8, 0x01B4DD78, 0x011C8F51, 0x7F048002, proc_aio, dynlib,
        ),
        (12, 2) => mk(
            OidOffsets { kind: 0x0294B41C, kind_byte3: 0x0294B41F, arg1: 0x0294B420, arg1_byte1: 0x0294B421, arg1_value: 0x0294B3F8, dead_sink: 0x0294B428 },
            OidBOffsets { kind: 0x0294B2F4, kind_byte3: 0x0294B2F7, arg1: 0x0294B2F8, arg1_value: 0x0294B210, visible: 0x0294B330 },
            0x02C6E11C, 0x02C6E120, 0x03DA32BC, [9, 8],
            0x03DA32B8, 0x01B1AB78, 0x011C8DA2, 0x7F048002, proc_aio, dynlib,
        ),
        (12, 20) => mk(
            OidOffsets { kind: 0x0294B41C, kind_byte3: 0x0294B41F, arg1: 0x0294B420, arg1_byte1: 0x0294B421, arg1_value: 0x0294B3F8, dead_sink: 0x0294B428 },
            OidBOffsets { kind: 0x0294B2F4, kind_byte3: 0x0294B2F7, arg1: 0x0294B2F8, arg1_value: 0x0294B210, visible: 0x0294B330 },
            0x02C6E11C, 0x02C6E120, 0x03DA32BC, [9, 8],
            0x03DA32B8, 0x01B1AB78, 0x011C9013, 0x7F048002, proc_aio, dynlib,
        ),
        (12, 40) => mk(
            OidOffsets { kind: 0x0294B41C, kind_byte3: 0x0294B41F, arg1: 0x0294B420, arg1_byte1: 0x0294B421, arg1_value: 0x0294B3F8, dead_sink: 0x0294B428 },
            OidBOffsets { kind: 0x0294B2F4, kind_byte3: 0x0294B2F7, arg1: 0x0294B2F8, arg1_value: 0x0294B210, visible: 0x0294B330 },
            0x02C6E11C, 0x02C6E120, 0x03DA32BC, [9, 8],
            0x03DA32B8, 0x01B1AB78, 0x011C8E15, 0x7F048002, proc_aio, dynlib,
        ),
        (12, 60) => mk(
            OidOffsets { kind: 0x0294B41C, kind_byte3: 0x0294B41F, arg1: 0x0294B420, arg1_byte1: 0x0294B421, arg1_value: 0x0294B3F8, dead_sink: 0x0294B428 },
            OidBOffsets { kind: 0x0294B2F4, kind_byte3: 0x0294B2F7, arg1: 0x0294B2F8, arg1_value: 0x0294B210, visible: 0x0294B330 },
            0x02C6E11C, 0x02C6E120, 0x03DA32BC, [9, 8],
            0x03DA32B8, 0x01B1AB78, 0x011C8E92, 0x7F048002, proc_aio, dynlib,
        ),
        (12, 70) => mk(
            OidOffsets { kind: 0x0294B41C, kind_byte3: 0x0294B41F, arg1: 0x0294B420, arg1_byte1: 0x0294B421, arg1_value: 0x0294B3F8, dead_sink: 0x0294B428 },
            OidBOffsets { kind: 0x0294B2F4, kind_byte3: 0x0294B2F7, arg1: 0x0294B2F8, arg1_value: 0x0294B210, visible: 0x0294B330 },
            0x02C6E11C, 0x02C6E120, 0x03DA32BC, [9, 8],
            0x03DA32B8, 0x01B1AB78, 0x011C86D5, 0x7F048002, proc_aio, dynlib,
        ),
        (13, 0) => mk(
            OidOffsets { kind: 0x028BEC9C, kind_byte3: 0x028BEC9F, arg1: 0x028BECA0, arg1_byte1: 0x028BECA1, arg1_value: 0x028BEC78, dead_sink: 0x028BECA8 },
            OidBOffsets { kind: 0x028BEB74, kind_byte3: 0x028BEB77, arg1: 0x028BEB78, arg1_value: 0x028BEA90, visible: 0x028BEBB0 },
            0x02BE196C, 0x02BE1970, 0x03D5E73C, [9, 8],
            0x03D5E738, 0x01A8BA78, 0x013678A5, 0x7F048002, proc_aio, dynlib,
        ),
        (13, 20) => mk(
            OidOffsets { kind: 0x028BEC9C, kind_byte3: 0x028BEC9F, arg1: 0x028BECA0, arg1_byte1: 0x028BECA1, arg1_value: 0x028BEC78, dead_sink: 0x028BECA8 },
            OidBOffsets { kind: 0x028BEB74, kind_byte3: 0x028BEB77, arg1: 0x028BEB78, arg1_value: 0x028BEA90, visible: 0x028BEBB0 },
            0x02BE196C, 0x02BE1970, 0x03D5E73C, [9, 8],
            0x03D5E738, 0x01A8BA78, 0x01367C97, 0x7F048002, proc_aio, dynlib,
        ),
        (13, 40) => mk(
            OidOffsets { kind: 0x028BEE9C, kind_byte3: 0x028BEE9F, arg1: 0x028BEEA0, arg1_byte1: 0x028BEEA1, arg1_value: 0x028BEE78, dead_sink: 0x028BEEA8 },
            OidBOffsets { kind: 0x028BED74, kind_byte3: 0x028BED77, arg1: 0x028BED78, arg1_value: 0x028BEC90, visible: 0x028BEDB0 },
            0x02BE1B6C, 0x02BE1B70, 0x03D6273C, [9, 8],
            0x03D62738, 0x01A8BAB8, 0x01367A24, 0x7F048002, proc_aio, dynlib,
        ),
        (13, 42) => mk(
            OidOffsets { kind: 0x028BEE9C, kind_byte3: 0x028BEE9F, arg1: 0x028BEEA0, arg1_byte1: 0x028BEEA1, arg1_value: 0x028BEE78, dead_sink: 0x028BEEA8 },
            OidBOffsets { kind: 0x028BED74, kind_byte3: 0x028BED77, arg1: 0x028BED78, arg1_value: 0x028BEC90, visible: 0x028BEDB0 },
            0x02BE1B6C, 0x02BE1B70, 0x03D6273C, [9, 8],
            0x03D62738, 0x01A8BAB8, 0x01367E06, 0x7F048002, proc_aio, dynlib,
        ),
        (13, 60) => mk(
            OidOffsets { kind: 0x028CEF7C, kind_byte3: 0x028CEF7F, arg1: 0x028CEF80, arg1_byte1: 0x028CEF81, arg1_value: 0x028CEF58, dead_sink: 0x028CEF88 },
            OidBOffsets { kind: 0x028CEE54, kind_byte3: 0x028CEE57, arg1: 0x028CEE58, arg1_value: 0x028CED70, visible: 0x028CEE90 },
            0x02BF1C4C, 0x02BF1C50, 0x03D831BC, [9, 8],
            0x03D831B8, 0x01A9BAB8, 0x01379D6C, 0x7F048002, proc_aio, dynlib,
        ),
        _ => return None,
    };
    Some(r)
}
