mod v10;
mod v11;
mod v12;
mod v13;
mod v14;
mod v2;
mod v3;
mod v4;
mod v5;
mod v6;
mod v7;
mod v8;
mod v9;

use crate::chains::relapse::offsets::RelapseOffsets;
use crate::firmware::{
    FirmwareVersion, KernelOffsets, LibcGadgets, LibkernelOffsets, ScenetOffsets,
};

#[derive(Debug, Clone)]
pub struct FirmwareEntry {
    pub version: FirmwareVersion,
    pub sn: ScenetOffsets,
    pub lc: LibcGadgets,
    pub lk: LibkernelOffsets,
    pub kernel: Option<KernelOffsets>,
    pub relapse: Option<RelapseOffsets>,
}

pub fn lookup(fw: FirmwareVersion) -> Option<FirmwareEntry> {
    let entries_fn: fn() -> Vec<FirmwareEntry> = match fw.major {
        2 => v2::entries,
        3 => v3::entries,
        4 => v4::entries,
        5 => v5::entries,
        6 => v6::entries,
        7 => v7::entries,
        8 => v8::entries,
        9 => v9::entries,
        10 => v10::entries,
        11 => v11::entries,
        12 => v12::entries,
        13 => v13::entries,
        14 => v14::entries,
        _ => return None,
    };
    entries_fn().into_iter().find(|e| e.version == fw)
}

pub fn supported_versions() -> Vec<FirmwareVersion> {
    let mut all = Vec::new();
    all.extend(v2::entries().into_iter().map(|e| e.version));
    all.extend(v3::entries().into_iter().map(|e| e.version));
    all.extend(v4::entries().into_iter().map(|e| e.version));
    all.extend(v5::entries().into_iter().map(|e| e.version));
    all.extend(v6::entries().into_iter().map(|e| e.version));
    all.extend(v7::entries().into_iter().map(|e| e.version));
    all.extend(v8::entries().into_iter().map(|e| e.version));
    all.extend(v9::entries().into_iter().map(|e| e.version));
    all.extend(v10::entries().into_iter().map(|e| e.version));
    all.extend(v11::entries().into_iter().map(|e| e.version));
    all.extend(v12::entries().into_iter().map(|e| e.version));
    all.extend(v13::entries().into_iter().map(|e| e.version));
    all.extend(v14::entries().into_iter().map(|e| e.version));
    all
}
