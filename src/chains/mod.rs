pub mod relapse;

use crate::firmware::Firmware;

pub type ChainBuilder = fn(
    n: u64,
    lc: u64,
    lk: u64,
    base: u64,
    kernel_base: u64,
    fw: &Firmware,
) -> Vec<u8>;

pub fn get_builder(name: &str) -> Option<ChainBuilder> {
    match name {
        "relapse" => Some(relapse::build_chain_relapse),
        _ => None,
    }
}

pub fn available_builders() -> &'static [&'static str] {
    &["relapse"]
}
