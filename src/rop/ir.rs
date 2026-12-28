//! Intermediate representation for the ROP lifter.
//!
//! The lifter compiles a sequence of high-level `IrOp` instructions into
//! ROP gadget chains via `RopBuilder`. This decouples chain logic from
//! gadget selection, making chains firmware-independent at the IR level.
//!
//! # Architecture
//!
//! ```text
//! Chain Logic (Rust DSL)
//!       │
//!       ▼
//!   IR Program  ─── Vec<IrOp>
//!       │
//!       ▼
//!   ROP Lifter  ─── firmware-specific gadget selection
//!       │
//!       ▼
//!   RopBuilder  ─── raw gadget emission
//!       │
//!       ▼
//!   Vec<u8>     ─── executable ROP chain
//! ```

use crate::firmware::Firmware;

use super::builder::RopBuilder;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Register {
    Rdi,
    Rsi,
    Rdx,
    Rcx,
    Rax,
    R8,
}

#[derive(Debug, Clone, Copy)]
pub enum Value {
    Immediate(u64),
    Register(Register),
    ModuleOffset { module: Module, offset: u64 },
    Address(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Module {
    SceNet,
    LibcInternal,
    Libkernel,
    Kernel,
}

#[derive(Debug, Clone)]
pub enum IrOp {
    SetReg {
        reg: Register,
        value: Value,
    },
    Call {
        target: Value,
        args: Vec<Value>,
    },
    SyscallRaw {
        number: u64,
        args: Vec<Value>,
    },
    Store {
        addr: Value,
        value: Value,
    },
    Load {
        addr: Value,
        dest: Register,
    },
    Align,
    Sleep {
        microseconds: u64,
    },
    TcpSend {
        addr: Value,
        length: u64,
    },
    ReloadLoop {
        dest: Value,
        size: u64,
    },
    Halt,
    ExitThread,
    RepairNetState,
    Label(String),
    PlaceData(Vec<u8>),
}

#[derive(Debug)]
pub struct IrProgram {
    pub ops: Vec<IrOp>,
}

impl IrProgram {
    pub fn new() -> Self {
        Self { ops: Vec::new() }
    }

    pub fn push(&mut self, op: IrOp) {
        self.ops.push(op);
    }

    pub fn emit(&mut self, op: IrOp) -> &mut Self {
        self.ops.push(op);
        self
    }
}

impl Default for IrProgram {
    fn default() -> Self {
        Self::new()
    }
}

pub trait Lifter {
    fn lower(
        &self,
        program: &IrProgram,
        n: u64,
        lc: u64,
        lk: u64,
        base_addr: u64,
        fw: &Firmware,
    ) -> RopBuilder;
}

pub struct DefaultLifter;

impl Lifter for DefaultLifter {
    fn lower(
        &self,
        program: &IrProgram,
        n: u64,
        lc: u64,
        lk: u64,
        base_addr: u64,
        fw: &Firmware,
    ) -> RopBuilder {
        let mut r = RopBuilder::new(n, lc, lk, base_addr, fw.clone());

        for op in &program.ops {
            match op {
                IrOp::SetReg { reg, value } => {
                    let v = self.resolve_value(&r, value);
                    match reg {
                        Register::Rdi => r.pop_rdi(v),
                        Register::Rsi => r.pop_rsi(v),
                        Register::Rdx => r.pop_rdx(v),
                        Register::Rcx => r.pop_rcx(v),
                        Register::Rax => r.pop_rax(v),
                        Register::R8 => r.set_r8(v),
                    }
                }
                IrOp::Call { target, args } => {
                    r.align();
                    match args.len() {
                        0 => {}
                        1 => {
                            r.pop_rdi(self.resolve_value(&r, &args[0]));
                        }
                        2 => {
                            r.pop_rdi(self.resolve_value(&r, &args[0]));
                            r.pop_rsi(self.resolve_value(&r, &args[1]));
                        }
                        3 => {
                            r.set_args(
                                self.resolve_value(&r, &args[0]),
                                self.resolve_value(&r, &args[1]),
                                self.resolve_value(&r, &args[2]),
                                None,
                            );
                        }
                        _ => {
                            r.set_args(
                                self.resolve_value(&r, &args[0]),
                                self.resolve_value(&r, &args[1]),
                                self.resolve_value(&r, &args[2]),
                                Some(self.resolve_value(&r, &args[3])),
                            );
                        }
                    }
                    r.qw(self.resolve_value(&r, target));
                }
                IrOp::Align => r.align(),
                IrOp::Sleep { microseconds } => r.sleep(*microseconds),
                IrOp::Halt => {
                    r.halt();
                }
                IrOp::ExitThread => r.exit_thread(),
                IrOp::RepairNetState => r.repair_net_state(),
                IrOp::PlaceData(data) => {
                    r.place(data);
                }
                _ => {
                    // Other ops will be implemented as the lifter matures
                }
            }
        }

        r
    }
}

impl DefaultLifter {
    fn resolve_value(&self, r: &RopBuilder, value: &Value) -> u64 {
        match value {
            Value::Immediate(v) => *v,
            Value::Address(a) => *a,
            Value::ModuleOffset { module, offset } => {
                let fw = r.firmware();
                match module {
                    Module::SceNet => fw.sn.plt_memcpy - fw.sn.plt_memcpy + *offset,
                    Module::LibcInternal | Module::Libkernel | Module::Kernel => *offset,
                }
            }
            Value::Register(_) => {
                panic!("Cannot resolve register value at compile time")
            }
        }
    }
}
