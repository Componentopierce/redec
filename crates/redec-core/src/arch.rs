use serde::{Deserialize, Serialize};

/// Target architecture. Only x86 families are wired up for now; the enum leaves
/// room for ARM/MIPS/RISC-V backends later.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Arch {
    X86,
    X64,
}

impl Arch {
    pub fn pointer_size(self) -> usize {
        match self {
            Arch::X86 => 4,
            Arch::X64 => 8,
        }
    }

    /// Bitness as iced-x86 expects it (16/32/64).
    pub fn bitness(self) -> u32 {
        match self {
            Arch::X86 => 32,
            Arch::X64 => 64,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Arch::X86 => "x86",
            Arch::X64 => "x86-64",
        }
    }
}
