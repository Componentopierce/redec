//! A small, readability-oriented intermediate representation. It is not a
//! faithful machine-semantics IR (no flag modelling beyond conditions); its job
//! is to carry enough structure that the emitter can print legible pseudo-C.

use serde::Serialize;

#[derive(Clone, Debug, Serialize, PartialEq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    /// High half of a widening multiply.
    MulHi,
    Div,
    Rem,
    And,
    Or,
    Xor,
    Shl,
    Shr, // logical
    Sar, // arithmetic
    // comparisons
    Eq,
    Ne,
    Slt,
    Sle,
    Sgt,
    Sge,
    Ult,
    Ule,
    Ugt,
    Uge,
}

impl BinOp {
    pub fn c_op(&self) -> &'static str {
        use BinOp::*;
        match self {
            Add => "+",
            Sub => "-",
            Mul => "*",
            MulHi => "*hi",
            Div => "/",
            Rem => "%",
            And => "&",
            Or => "|",
            Xor => "^",
            Shl => "<<",
            Shr => ">>",
            Sar => ">>",
            Eq => "==",
            Ne => "!=",
            Slt | Ult => "<",
            Sle | Ule => "<=",
            Sgt | Ugt => ">",
            Sge | Uge => ">=",
        }
    }

    pub fn is_cmp(&self) -> bool {
        use BinOp::*;
        matches!(
            self,
            Eq | Ne | Slt | Sle | Sgt | Sge | Ult | Ule | Ugt | Uge
        )
    }
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub enum UnOp {
    Neg,
    Not,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub enum Expr {
    Reg(String),
    Imm(i64),
    /// A resolved string literal (from a data reference).
    Str(String),
    /// A named global / symbol address.
    Sym(String),
    /// Address of a stack slot, as an offset from the stack pointer at function
    /// entry (the return address is at 0, locals are negative).
    StackAddr(i64),
    /// Memory access: *(sizeN*)(addr).
    Mem { addr: Box<Expr>, size: u8 },
    Bin {
        op: BinOp,
        l: Box<Expr>,
        r: Box<Expr>,
    },
    Un {
        op: UnOp,
        e: Box<Expr>,
    },
    /// Logical negation of a boolean condition: !(e).
    LNot(Box<Expr>),
    /// Struct field access: base->field. Produced by struct recovery from a
    /// `*(T*)(base + const)` memory access.
    Field { base: Box<Expr>, field: String },
    /// Conditional value: cond ? a : b (from cmovcc).
    Ternary {
        cond: Box<Expr>,
        a: Box<Expr>,
        b: Box<Expr>,
    },
    /// A call used as a value (its return in rax/eax).
    Call {
        target: Box<Expr>,
        name: Option<String>,
    },
    /// Fallback: raw instruction text we did not lift.
    Raw(String),
}

impl Expr {
    pub fn reg(name: impl Into<String>) -> Expr {
        Expr::Reg(name.into())
    }
    pub fn boxed(self) -> Box<Expr> {
        Box::new(self)
    }
}

/// C name of the stack slot at `off` from the entry stack pointer.
pub fn stack_name(off: i64) -> String {
    if off < 0 {
        format!("var_{:x}", off.unsigned_abs())
    } else if off < 8 {
        format!("retaddr_{:x}", off)
    } else {
        format!("arg_{:x}", off)
    }
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub enum Stmt {
    /// dst = src
    Assign { dst: Expr, src: Expr },
    /// *(sizeN*)(addr) = src
    Store { addr: Expr, size: u8, src: Expr },
    /// call target; optional return destination; recovered arguments.
    Call {
        target: Expr,
        name: Option<String>,
        ret: Option<Expr>,
        args: Vec<Expr>,
        /// Stack pointer at the call, relative to function entry, when known.
        sp: Option<i64>,
    },
    /// if (cond) goto target;
    Branch { cond: Expr, target: u64 },
    Goto(u64),
    /// Jump table dispatch: `targets[value]`.
    Switch { value: Expr, targets: Vec<u64> },
    Return(Option<Expr>),
    /// Untranslated instruction, kept verbatim as a comment-like statement. The
    /// registers it reads and writes keep dataflow honest around it.
    Asm {
        va: u64,
        text: String,
        defs: Vec<String>,
        uses: Vec<String>,
    },
    Nop,
}
