//! Forward stack-pointer analysis (x64). Tracks rsp, and any register holding a
//! stack address, as an offset from the stack pointer at function entry, so
//! memory operands can become named stack slots.

use crate::cfg::{BasicBlock, Cfg};
use crate::loader::Binary;
use iced_x86::{Decoder, DecoderOptions, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register};
use std::collections::HashMap;

const CALL_CLOBBERS: [Register; 7] = [
    Register::RAX,
    Register::RCX,
    Register::RDX,
    Register::R8,
    Register::R9,
    Register::R10,
    Register::R11,
];

#[derive(Clone, Debug, PartialEq)]
pub struct SpState {
    pub sp: Option<i64>,
    /// Registers holding a stack address, sorted by register.
    alias: Vec<(Register, i64)>,
    /// `mov eax, N` before `call __chkstk; sub rsp, rax`.
    rax_imm: Option<i64>,
}

impl SpState {
    pub fn entry() -> SpState {
        SpState {
            sp: Some(0),
            alias: Vec::new(),
            rax_imm: None,
        }
    }

    pub fn unknown() -> SpState {
        SpState {
            sp: None,
            alias: Vec::new(),
            rax_imm: None,
        }
    }

    /// Stack offset held by `reg`, if it is rsp or a tracked alias.
    pub fn offset(&self, reg: Register) -> Option<i64> {
        let r = reg.full_register();
        if r == Register::RSP {
            return self.sp;
        }
        self.alias.iter().find(|(a, _)| *a == r).map(|&(_, o)| o)
    }

    fn kill(&mut self, r: Register) {
        self.alias.retain(|(a, _)| *a != r);
    }

    fn set(&mut self, r: Register, off: i64) {
        self.kill(r);
        self.alias.push((r, off));
        self.alias.sort_by_key(|(a, _)| *a as u32);
    }

    fn join(&self, o: &SpState) -> SpState {
        SpState {
            sp: if self.sp == o.sp { self.sp } else { None },
            alias: self
                .alias
                .iter()
                .filter(|a| o.alias.contains(a))
                .copied()
                .collect(),
            rax_imm: if self.rax_imm == o.rax_imm {
                self.rax_imm
            } else {
                None
            },
        }
    }

    /// Advance the state past one instruction.
    pub fn step(&mut self, insn: &Instruction, factory: &mut InstructionInfoFactory) {
        use Mnemonic::*;
        let m = insn.mnemonic();
        match m {
            Call => {
                // __chkstk preserves rax, so `rax_imm` survives the call.
                for r in CALL_CLOBBERS {
                    self.kill(r);
                }
                return;
            }
            Ret | Retf => return,
            Leave => {
                self.sp = self.offset(Register::RBP).map(|o| o + 8);
                self.kill(Register::RBP);
                return;
            }
            _ => {}
        }

        let mem = |s: &SpState| -> Option<i64> {
            if insn.memory_index() != Register::None {
                return None;
            }
            s.offset(insn.memory_base())
                .map(|o| o + insn.memory_displacement64() as i64)
        };
        let is_imm = |k: OpKind| !matches!(k, OpKind::Register | OpKind::Memory);
        let reg0 = (insn.op0_kind() == OpKind::Register).then(|| insn.op0_register());
        let full0 = reg0.map(|r| r.full_register());

        let mut sp_handled = false;
        if insn.is_stack_instruction() {
            self.sp = self.sp.map(|s| s + insn.stack_pointer_increment() as i64);
            sp_handled = true;
        }

        let mut alias = None;
        let mut rax_imm = None;
        if full0 == Some(Register::RSP) {
            sp_handled = true;
            let k1 = insn.op1_kind();
            self.sp = match m {
                Add if is_imm(k1) => self.sp.map(|s| s + insn.immediate(1) as i64),
                Sub if is_imm(k1) => self.sp.map(|s| s - insn.immediate(1) as i64),
                Sub if k1 == OpKind::Register && insn.op1_register().full_register() == Register::RAX => {
                    self.sp.zip(self.rax_imm).map(|(s, n)| s - n)
                }
                Lea => mem(self),
                Mov if k1 == OpKind::Register => self.offset(insn.op1_register()),
                _ => None,
            };
        } else if let (Some(r), Some(full)) = (reg0, full0) {
            if r.is_gpr64() {
                let k1 = insn.op1_kind();
                alias = match m {
                    Mov if k1 == OpKind::Register => self.offset(insn.op1_register()),
                    Lea => mem(self),
                    Add if is_imm(k1) => self.offset(full).map(|o| o + insn.immediate(1) as i64),
                    Sub if is_imm(k1) => self.offset(full).map(|o| o - insn.immediate(1) as i64),
                    _ => None,
                }
                .map(|o| (full, o));
            }
            if m == Mov && full == Register::RAX && is_imm(insn.op1_kind()) {
                rax_imm = Some(insn.immediate(1) as i64);
            }
        }

        let mut rax_written = false;
        for u in factory.info(insn).used_registers() {
            if !matches!(
                u.access(),
                OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
            ) {
                continue;
            }
            let r = u.register().full_register();
            if r == Register::RSP {
                if !sp_handled {
                    self.sp = None;
                }
            } else {
                self.kill(r);
                rax_written |= r == Register::RAX;
            }
        }
        if rax_written {
            self.rax_imm = rax_imm;
        }
        if let Some((r, o)) = alias {
            self.set(r, o);
        }
    }
}

/// Entry state of every block. Empty for non-x64 binaries, where callee stack
/// cleanup makes rsp unknowable without prototypes.
pub fn analyze(bin: &Binary, g: &Cfg) -> HashMap<u64, SpState> {
    let mut entry: HashMap<u64, SpState> = HashMap::new();
    if bin.arch.bitness() != 64 {
        return entry;
    }
    let Some(first) = g.blocks.first() else {
        return entry;
    };
    let by_start: HashMap<u64, &BasicBlock> = g.blocks.iter().map(|b| (b.start, b)).collect();
    let mut factory = InstructionInfoFactory::new();
    entry.insert(first.start, SpState::entry());
    let mut work = vec![first.start];

    while let Some(s) = work.pop() {
        let Some(b) = by_start.get(&s).copied() else {
            continue;
        };
        if b.insns.is_empty() {
            continue;
        }
        let Some(bytes) = bin.bytes_at(b.start, (b.end - b.start) as usize) else {
            continue;
        };
        let mut st = entry[&s].clone();
        let mut dec = Decoder::with_ip(64, bytes, b.start, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        while dec.can_decode() && dec.ip() < b.end {
            dec.decode_out(&mut insn);
            st.step(&insn, &mut factory);
        }
        for &n in &b.succ {
            match entry.get(&n) {
                None => {
                    entry.insert(n, st.clone());
                    work.push(n);
                }
                Some(old) => {
                    let joined = old.join(&st);
                    if joined != *old {
                        entry.insert(n, joined);
                        work.push(n);
                    }
                }
            }
        }
    }
    entry
}
