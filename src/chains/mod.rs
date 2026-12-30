pub mod relapse;

use crate::firmware::Firmware;
use crate::rop::builder::RopBuilder;

/// Callback that adds payload-specific ROP to the bootstrap chain.
/// Called between pre-payload and post-payload phases.
pub type PayloadSetup = fn(r: &mut RopBuilder, n: u64, buf_off: u64, fw: &Firmware);

/// Returns (payload_setup, payload_name) for a named chain.
pub fn get_payload_setup(name: &str) -> Option<PayloadSetup> {
    match name {
        "relapse" => Some(relapse::payload_setup),
        _ => None,
    }
}

pub fn available_payloads() -> &'static [&'static str] {
    &["relapse"]
}
