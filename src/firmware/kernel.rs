use super::{FirmwareVersion, KernelOffsets};

static V2_00: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0x9CD053,
    cpus: 0x34BE3D0,
    ntpadj: 0x1C16A88,
    allproc: 0x31383A8,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V2_20: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0x9CD513,
    cpus: 0x34BE4D0,
    ntpadj: 0x1C16AE8,
    allproc: 0x3138488,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V2_25: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0x9CD5C3,
    cpus: 0x34BE4D0,
    ntpadj: 0x1C16AE8,
    allproc: 0x3138488,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V2_26: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0x9CD5F3,
    cpus: 0x34BE4D0,
    ntpadj: 0x1C16AE8,
    allproc: 0x3138488,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V2_30: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0x9CD8C3,
    cpus: 0x34BE650,
    ntpadj: 0x1C16AE8,
    allproc: 0x3138628,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V2_50: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0x9CDB63,
    cpus: 0x34BE690,
    ntpadj: 0x1C16AE8,
    allproc: 0x3138648,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V3_00: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA1AB8A,
    cpus: 0x256D710,
    ntpadj: 0x186E9F8,
    allproc: 0x333DC58,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V3_10: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA1ABCA,
    cpus: 0x256D710,
    ntpadj: 0x186E9F8,
    allproc: 0x333DC58,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V3_20: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA1B08A,
    cpus: 0x256D710,
    ntpadj: 0x186E9F8,
    allproc: 0x333DC58,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V3_21: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA1B08A,
    cpus: 0x256D710,
    ntpadj: 0x186E9F8,
    allproc: 0x333DC58,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V4_00: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA48C47,
    cpus: 0x260FD50,
    ntpadj: 0x190F758,
    allproc: 0x33EDCB8,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V4_02: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA48C97,
    cpus: 0x260FD50,
    ntpadj: 0x190F758,
    allproc: 0x33EDCB8,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V4_03: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA48D27,
    cpus: 0x260FD50,
    ntpadj: 0x190F758,
    allproc: 0x33EDCB8,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V4_50: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA48ED7,
    cpus: 0x260FD50,
    ntpadj: 0x190F758,
    allproc: 0x33EDCB8,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V4_51: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA49307,
    cpus: 0x260FD50,
    ntpadj: 0x190F758,
    allproc: 0x33EDCB8,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V5_00: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA7884F,
    cpus: 0x273C6E0,
    ntpadj: 0x1A3EFB8,
    allproc: 0x355DD00,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V5_02: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA7884F,
    cpus: 0x273C6E0,
    ntpadj: 0x1A3EFB8,
    allproc: 0x355DD00,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V5_10: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA78A9F,
    cpus: 0x273C6E0,
    ntpadj: 0x1A3EFB8,
    allproc: 0x355DD00,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V5_50: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA7988F,
    cpus: 0x273C820,
    ntpadj: 0x1A3EFB8,
    allproc: 0x355DD00,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V6_00: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA9E7A0,
    cpus: 0x277E4C0,
    ntpadj: 0x1A7F478,
    allproc: 0x34C9D20,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V6_02: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA9E780,
    cpus: 0x277E4C0,
    ntpadj: 0x1A7F478,
    allproc: 0x34C9D20,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V6_50: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA9EEF0,
    cpus: 0x277E4C0,
    ntpadj: 0x1A7F478,
    allproc: 0x34C9D20,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V7_00: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA83731,
    cpus: 0x27706C0,
    ntpadj: 0x1A6FE18,
    allproc: 0x34A9D50,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V7_01: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA83731,
    cpus: 0x27706C0,
    ntpadj: 0x1A6FE18,
    allproc: 0x34A9D50,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V7_20: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA83B81,
    cpus: 0x2770780,
    ntpadj: 0x1A6FED8,
    allproc: 0x34A9D50,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V7_40: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA83B81,
    cpus: 0x2770780,
    ntpadj: 0x1A6FED8,
    allproc: 0x34A9D50,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V7_60: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA84191,
    cpus: 0x2770800,
    ntpadj: 0x1A6FED8,
    allproc: 0x34A9D50,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V7_61: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA84191,
    cpus: 0x2770800,
    ntpadj: 0x1A6FED8,
    allproc: 0x34A9D50,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V8_00: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA9CAC5,
    cpus: 0x27914E0,
    ntpadj: 0x1A8FF48,
    allproc: 0x34E5D50,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V8_20: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA9DEC5,
    cpus: 0x27913A0,
    ntpadj: 0x1A8FF48,
    allproc: 0x34E5D50,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V8_40: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA9E155,
    cpus: 0x27913A0,
    ntpadj: 0x1A8FF48,
    allproc: 0x34E5D50,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V8_60: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xA9E3D5,
    cpus: 0x27913A0,
    ntpadj: 0x1A8FF48,
    allproc: 0x34E5D50,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V9_00: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xAC1451,
    cpus: 0x2787AB0,
    ntpadj: 0x1A588E8,
    allproc: 0x33F5D50,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V9_20: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xAC1471,
    cpus: 0x2787AB0,
    ntpadj: 0x1A588E8,
    allproc: 0x33F5D50,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V9_40: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xAC19E1,
    cpus: 0x2787AB0,
    ntpadj: 0x1A588E8,
    allproc: 0x33F5D50,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V9_60: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xAC1BC1,
    cpus: 0x2787AB0,
    ntpadj: 0x1A588E8,
    allproc: 0x33F5D50,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V10_00: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xADF87F,
    cpus: 0x27A8130,
    ntpadj: 0x1A78978,
    allproc: 0x3425D70,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V10_01: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xADF87F,
    cpus: 0x27A8130,
    ntpadj: 0x1A78978,
    allproc: 0x3425D70,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V10_20: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xADFA9F,
    cpus: 0x27A8130,
    ntpadj: 0x1A78978,
    allproc: 0x3425D70,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V10_40: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xADFA9F,
    cpus: 0x27A8130,
    ntpadj: 0x1A78978,
    allproc: 0x3425D70,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V10_60: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xADFA7F,
    cpus: 0x27A8130,
    ntpadj: 0x1A78978,
    allproc: 0x3425D70,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V11_00: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xB52B61,
    cpus: 0x2929E50,
    ntpadj: 0x1AF9F18,
    allproc: 0x35A5D70,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V11_20: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xB52B61,
    cpus: 0x2929E50,
    ntpadj: 0x1AF9F18,
    allproc: 0x35A5D70,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V11_40: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xB53751,
    cpus: 0x2929E90,
    ntpadj: 0x1AF9F38,
    allproc: 0x35A5D70,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V11_60: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xB53301,
    cpus: 0x2929ED0,
    ntpadj: 0x1AF9F38,
    allproc: 0x35A5D70,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V12_00: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xB6EC71,
    cpus: 0x294B400,
    ntpadj: 0x1B1AB78,
    allproc: 0x35D5E00,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V12_02: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xB6EC71,
    cpus: 0x294B400,
    ntpadj: 0x1B1AB78,
    allproc: 0x35D5E00,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V12_20: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xB6EAF1,
    cpus: 0x294B400,
    ntpadj: 0x1B1AB78,
    allproc: 0x35D5E00,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V12_40: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xB6EAF1,
    cpus: 0x294B400,
    ntpadj: 0x1B1AB78,
    allproc: 0x35D5E00,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V12_60: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xB6EB51,
    cpus: 0x294B400,
    ntpadj: 0x1B1AB78,
    allproc: 0x35D5E00,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V12_70: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xB6EB51,
    cpus: 0x294B400,
    ntpadj: 0x1B1AB78,
    allproc: 0x35D5E00,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V13_00: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xAD8582,
    cpus: 0x28BEC80,
    ntpadj: 0x1A8BA78,
    allproc: 0x3575E00,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V13_20: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xAD8790,
    cpus: 0x28BEC80,
    ntpadj: 0x1A8BA78,
    allproc: 0x3575E00,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V13_40: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xAD8AA0,
    cpus: 0x28BEE80,
    ntpadj: 0x1A8BAB8,
    allproc: 0x3579E80,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V13_42: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xAD8AA0,
    cpus: 0x28BEE80,
    ntpadj: 0x1A8BAB8,
    allproc: 0x3579E80,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

static V13_60: KernelOffsets = KernelOffsets {
    rtmsg2_ret: 0xAE2DA0,
    cpus: 0x28CEF60,
    ntpadj: 0x1A9BAB8,
    allproc: 0x3589E80,
    route_stack_returns: &[],
    route_stack_min_matches: 1,
};

pub fn lookup(fw: FirmwareVersion) -> Option<&'static KernelOffsets> {
    match (fw.major, fw.minor) {
        (2, 0) => Some(&V2_00),
        (2, 20) => Some(&V2_20),
        (2, 25) => Some(&V2_25),
        (2, 26) => Some(&V2_26),
        (2, 30) => Some(&V2_30),
        (2, 50) => Some(&V2_50),
        (3, 0) => Some(&V3_00),
        (3, 10) => Some(&V3_10),
        (3, 20) => Some(&V3_20),
        (3, 21) => Some(&V3_21),
        (4, 0) => Some(&V4_00),
        (4, 2) => Some(&V4_02),
        (4, 3) => Some(&V4_03),
        (4, 50) => Some(&V4_50),
        (4, 51) => Some(&V4_51),
        (5, 0) => Some(&V5_00),
        (5, 2) => Some(&V5_02),
        (5, 10) => Some(&V5_10),
        (5, 50) => Some(&V5_50),
        (6, 0) => Some(&V6_00),
        (6, 2) => Some(&V6_02),
        (6, 50) => Some(&V6_50),
        (7, 0) => Some(&V7_00),
        (7, 1) => Some(&V7_01),
        (7, 20) => Some(&V7_20),
        (7, 40) => Some(&V7_40),
        (7, 60) => Some(&V7_60),
        (7, 61) => Some(&V7_61),
        (8, 0) => Some(&V8_00),
        (8, 20) => Some(&V8_20),
        (8, 40) => Some(&V8_40),
        (8, 60) => Some(&V8_60),
        (9, 0) => Some(&V9_00),
        (9, 20) => Some(&V9_20),
        (9, 40) => Some(&V9_40),
        (9, 60) => Some(&V9_60),
        (10, 0) => Some(&V10_00),
        (10, 1) => Some(&V10_01),
        (10, 20) => Some(&V10_20),
        (10, 40) => Some(&V10_40),
        (10, 60) => Some(&V10_60),
        (11, 0) => Some(&V11_00),
        (11, 20) => Some(&V11_20),
        (11, 40) => Some(&V11_40),
        (11, 60) => Some(&V11_60),
        (12, 0) => Some(&V12_00),
        (12, 2) => Some(&V12_02),
        (12, 20) => Some(&V12_20),
        (12, 40) => Some(&V12_40),
        (12, 60) => Some(&V12_60),
        (12, 70) => Some(&V12_70),
        (13, 0) => Some(&V13_00),
        (13, 20) => Some(&V13_20),
        (13, 40) => Some(&V13_40),
        (13, 42) => Some(&V13_42),
        (13, 60) => Some(&V13_60),
        _ => None,
    }
}
