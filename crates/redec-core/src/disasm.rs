use crate::arch::Arch;
use serde::Serialize;
use std::cell::RefCell;

/// Control-flow class of an instruction. This is the only semantic detail the CFG
/// builder needs from the disassembler backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Flow {
    Normal,
    Call,
    Jump,     // unconditional direct/indirect jump
    CondJump, // conditional branch
    Return,
    Interrupt,
    Invalid,
}

#[derive(Clone, Debug, Serialize)]
pub struct Insn {
    pub va: u64,
    pub len: u8,
    pub mnemonic: String,
    /// Full formatted text, e.g. `mov eax,[rbx+8]`.
    pub text: String,
    pub flow: Flow,
    /// Direct branch/call target when statically known.
    pub target: Option<u64>,
    /// RIP-relative data address referenced by this instruction, if any.
    pub mem_ref: Option<u64>,
}

/// Pluggable disassembler backend. iced-x86 is the default; Capstone is available
/// behind the `capstone` feature.
pub trait Disassembler: Send + Sync {
    fn disasm_one(&self, bytes: &[u8], va: u64) -> Option<Insn>;
    fn name(&self) -> &str;
}

// ---------------------------------------------------------------------------
// iced-x86 backend
// ---------------------------------------------------------------------------

thread_local! {
    static ICED_FMT: RefCell<iced_x86::NasmFormatter> =
        RefCell::new(iced_x86::NasmFormatter::new());
}

pub struct IcedBackend {
    bitness: u32,
}

impl IcedBackend {
    pub fn new(arch: Arch) -> Self {
        Self {
            bitness: arch.bitness(),
        }
    }
}

impl Disassembler for IcedBackend {
    fn name(&self) -> &str {
        "iced-x86"
    }

    fn disasm_one(&self, bytes: &[u8], va: u64) -> Option<Insn> {
        use iced_x86::{
            Code, Decoder, DecoderOptions, Formatter, Instruction, Mnemonic, OpKind,
        };

        if bytes.is_empty() {
            return None;
        }
        let mut dec = Decoder::with_ip(self.bitness, bytes, va, DecoderOptions::NONE);
        if !dec.can_decode() {
            return None;
        }
        let mut insn = Instruction::default();
        dec.decode_out(&mut insn);

        let len = insn.len() as u8;
        if insn.code() == Code::INVALID || len == 0 {
            return Some(Insn {
                va,
                len: len.max(1),
                mnemonic: "(bad)".into(),
                text: "(bad)".into(),
                flow: Flow::Invalid,
                target: None,
                mem_ref: None,
            });
        }

        let text = ICED_FMT.with(|f| {
            let mut f = f.borrow_mut();
            let mut s = String::new();
            f.format(&insn, &mut s);
            s
        });

        let flow = map_flow(&insn);
        let target = match insn.op0_kind() {
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                Some(insn.near_branch_target())
            }
            _ => None,
        };
        let mem_ref = if insn.is_ip_rel_memory_operand() {
            Some(insn.ip_rel_memory_address())
        } else {
            None
        };

        let mnemonic = mnemonic_str(insn.mnemonic());
        let _ = Mnemonic::INVALID; // keep Mnemonic import meaningful across versions

        Some(Insn {
            va,
            len,
            mnemonic,
            text,
            flow,
            target,
            mem_ref,
        })
    }
}

fn map_flow(insn: &iced_x86::Instruction) -> Flow {
    use iced_x86::FlowControl::*;
    match insn.flow_control() {
        Call | IndirectCall => Flow::Call,
        UnconditionalBranch | IndirectBranch => Flow::Jump,
        ConditionalBranch => Flow::CondJump,
        Return => Flow::Return,
        Interrupt => Flow::Interrupt,
        _ => Flow::Normal,
    }
}

fn mnemonic_str(m: iced_x86::Mnemonic) -> String {
    // Mnemonic's Debug is the instruction name with a capital first letter.
    let mut s = format!("{:?}", m);
    s.make_ascii_lowercase();
    s
}

// ---------------------------------------------------------------------------
// Capstone backend (optional)
// ---------------------------------------------------------------------------

#[cfg(feature = "capstone")]
pub struct CapstoneBackend {
    arch: Arch,
}

#[cfg(feature = "capstone")]
fn classify_mnemonic(m: &str) -> Flow {
    match m {
        "ret" | "retf" | "iret" | "iretd" | "iretq" => Flow::Return,
        "call" | "lcall" => Flow::Call,
        "jmp" | "ljmp" => Flow::Jump,
        "int" | "int1" | "int3" | "into" | "syscall" | "sysenter" => Flow::Interrupt,
        _ if m.starts_with('j') => Flow::CondJump, // je/jne/jg/jle/loop etc.
        "loop" | "loope" | "loopne" => Flow::CondJump,
        _ => Flow::Normal,
    }
}

#[cfg(feature = "capstone")]
impl CapstoneBackend {
    pub fn new(arch: Arch) -> anyhow::Result<Self> {
        Ok(Self { arch })
    }

    fn engine(&self) -> anyhow::Result<capstone::Capstone> {
        use capstone::arch::BuildsCapstone;
        use capstone::prelude::*;
        let mode = match self.arch {
            Arch::X86 => arch::x86::ArchMode::Mode32,
            Arch::X64 => arch::x86::ArchMode::Mode64,
        };
        let cs = Capstone::new()
            .x86()
            .mode(mode)
            .detail(true)
            .build()
            .map_err(|e| anyhow::anyhow!("capstone init: {e}"))?;
        Ok(cs)
    }
}

#[cfg(feature = "capstone")]
impl Disassembler for CapstoneBackend {
    fn name(&self) -> &str {
        "capstone"
    }

    fn disasm_one(&self, bytes: &[u8], va: u64) -> Option<Insn> {
        let cs = self.engine().ok()?;
        let insns = cs.disasm_count(bytes, va, 1).ok()?;
        let insn = insns.iter().next()?;

        let mnemonic = insn.mnemonic().unwrap_or("?").to_string();
        let op_str = insn.op_str().unwrap_or("");

        // Classify control flow from the mnemonic (stable across capstone versions).
        let flow = classify_mnemonic(&mnemonic);

        // Direct branch/call target: a jump/call whose operand is a bare `0x...`.
        let target = if matches!(flow, Flow::Jump | Flow::CondJump | Flow::Call) {
            let t = op_str.trim();
            t.strip_prefix("0x")
                .and_then(|h| u64::from_str_radix(h, 16).ok())
        } else {
            None
        };

        let text = format!("{} {}", mnemonic, op_str).trim_end().to_string();

        Some(Insn {
            va,
            len: insn.bytes().len() as u8,
            mnemonic,
            text,
            flow,
            target,
            mem_ref: None,
        })
    }
}

#[cfg(all(test, feature = "capstone"))]
mod capstone_tests {
    use super::*;

    #[test]
    fn capstone_decodes_basic_x64() {
        let cs = CapstoneBackend::new(Arch::X64).unwrap();
        // 48 89 e5 = mov rbp, rsp
        let mov = cs.disasm_one(&[0x48, 0x89, 0xe5], 0x1000).unwrap();
        assert_eq!(mov.mnemonic, "mov");
        assert_eq!(mov.len, 3);
        assert_eq!(mov.flow, Flow::Normal);
        // c3 = ret
        let ret = cs.disasm_one(&[0xc3], 0x2000).unwrap();
        assert_eq!(ret.flow, Flow::Return);
        // e8 00 00 00 00 = call rip+5
        let call = cs.disasm_one(&[0xe8, 0, 0, 0, 0], 0x3000).unwrap();
        assert_eq!(call.flow, Flow::Call);
        assert_eq!(call.target, Some(0x3005));
    }
}
