use crate::rop::builder::RopBuilder;

pub trait RelapseStages {
    fn new_rop(&self) -> RopBuilder;
    fn reload_dest(&self) -> u64;
    fn scratch(&self) -> u64;
    fn conn_fd_loc(&self) -> u64;
    fn reload_size(&self) -> u64;
    fn diag(&self) -> bool;
}
