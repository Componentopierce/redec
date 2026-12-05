//! x86/x64 -> IR lifter. Re-decodes each instruction with iced-x86 to read its
//! structured operands, then produces readability-oriented IR statements. It
//! recovers branch conditions by remembering the most recent flag-setting
//! compare within a block (the common `cmp; jcc` / `test; jcc` idiom).

use crate::cfg::{Cfg, SwitchTable};
use crate::dataflow::{canon, collect_regs, contains_mem, key, subst};
use crate::ir::{BinOp, Expr, Stmt, UnOp};
use crate::loader::Binary;
use crate::resolve::Resolver;
use crate::stack::{self, SpState};
use iced_x86::{
    Decoder, DecoderOptions, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind,
    Register,
};
use serde::Serialize;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

/// Holds a jump table's index from the table read until the dispatch, since the
/// read often overwrites the index register.
const SWITCH_INDEX: &str = "switch_index";
/// Temporary for a divide/multiply operand the result registers would clobber.
const WIDE_SRC: &str = "wide_src";
const ALL_GPRS: [&str; 15] = [
    "rax", "rcx", "rdx", "rbx", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15",
];

#[derive(Clone, Debug, Serialize)]
pub struct LiftedBlock {
    pub start: u64,
    pub stmts: Vec<Stmt>,
    pub succ: Vec<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct LiftedFunction {
    pub va: u64,
    pub blocks: Vec<LiftedBlock>,
    /// Convention registers live at entry (filled in by dataflow).
    pub params: Vec<String>,
    /// What could not be determined for this function.
    pub limitations: Vec<String>,
}

struct LiftCtx<'a> {
    bin: &'a Binary,
    state: SpState,
    /// Blocks that belong to this function.
    inside: &'a HashSet<u64>,
    switches: &'a HashMap<u64, &'a SwitchTable>,
    /// Table-read instruction -> index register.
    loads: &'a HashMap<u64, &'a str>,
    factory: RefCell<InstructionInfoFactory>,
    limitations: RefCell<Vec<String>>,
}

impl LiftCtx<'_> {
    fn tracks_stack(&self) -> bool {
        self.bin.arch.bitness() == 64
    }

    /// (registers written, registers read) by an instruction, RSP/RIP excluded.
    fn reg_effects(&self, insn: &Instruction) -> (Vec<String>, Vec<String>) {
        let mut factory = self.factory.borrow_mut();
        let (mut defs, mut uses) = (Vec::new(), Vec::new());
        for u in factory.info(insn).used_registers() {
            let raw = u.register();
            let r = if raw.is_gpr() { raw.full_register() } else { raw };
            if r == Register::RSP || r == Register::RIP {
                continue;
            }
            let Some(name) = reg_name(r) else { continue };
            match u.access() {
                OpAccess::Read | OpAccess::CondRead => uses.push(name),
                OpAccess::Write => defs.push(name),
                OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite => {
                    uses.push(name.clone());
                    defs.push(name);
                }
                _ => {}
            }
        }
        (defs, uses)
    }
}

/// What the most recent flag-setting instruction compared, so a following jcc
/// can be turned into a real condition.
#[derive(Clone)]
enum Flags {
    Cmp { a: Expr, b: Expr },
    Test { a: Expr, b: Expr },
    /// Flags set as a side effect of an arithmetic/logical result (e.g. `dec` /
    /// `sub`): the jcc compares the result against zero.
    Result { val: Expr },
}

pub fn lift_function(bin: &Binary, graph: &Cfg, res: &Resolver) -> LiftedFunction {
    let bitness = bin.arch.bitness();
    let ret_reg = if bin.arch.pointer_size() == 8 { "rax" } else { "eax" };
    let mut blocks = Vec::new();

    let sp_map = stack::analyze(bin, graph);
    let inside: HashSet<u64> = graph
        .blocks
        .iter()
        .filter(|b| !b.insns.is_empty())
        .map(|b| b.start)
        .collect();
    let switches: HashMap<u64, &SwitchTable> =
        graph.switches.iter().map(|s| (s.dispatch, s)).collect();
    let loads: HashMap<u64, &str> = graph
        .switches
        .iter()
        .map(|s| (s.load, s.index.as_str()))
        .collect();
    let mut ctx = LiftCtx {
        bin,
        state: SpState::unknown(),
        inside: &inside,
        switches: &switches,
        loads: &loads,
        factory: RefCell::new(InstructionInfoFactory::new()),
        limitations: RefCell::new(graph.limitations.clone()),
    };

    for b in &graph.blocks {
        let mut stmts = Vec::new();
        let mut flags: Option<Flags> = None;

        if b.insns.is_empty() {
            // Target of a conditional tail call.
            push_tail_call(
                &mut stmts,
                Expr::Imm(b.start as i64),
                bin.symbol_name(b.start).map(|s| s.to_string()),
                ret_reg,
            );
        } else {
            let len = (b.end - b.start) as usize;
            let Some(bytes) = bin.bytes_at(b.start, len) else {
                continue;
            };
            ctx.state = sp_map
                .get(&b.start)
                .cloned()
                .unwrap_or_else(SpState::unknown);
            let mut dec = Decoder::with_ip(bitness, bytes, b.start, DecoderOptions::NONE);
            let mut insn = Instruction::default();
            while dec.can_decode() && dec.ip() < b.end {
                dec.decode_out(&mut insn);
                if let Some(index) = ctx.loads.get(&insn.ip()) {
                    stmts.push(Stmt::Assign {
                        dst: Expr::reg(SWITCH_INDEX),
                        src: Expr::reg(*index),
                    });
                }
                preserve_flag_inputs(&ctx, &insn, &mut stmts, &mut flags);
                let before = stmts.len();
                lift_insn(&ctx, &insn, ret_reg, &mut stmts, &mut flags);
                update_flags(&ctx, &insn, &stmts[before..], &mut flags);
                let LiftCtx { state, factory, .. } = &mut ctx;
                state.step(&insn, factory.get_mut());
            }
        }

        for s in &mut stmts {
            resolve_stmt(s, res);
        }

        blocks.push(LiftedBlock {
            start: b.start,
            stmts,
            succ: b.succ.clone(),
        });
    }

    let mut limitations = ctx.limitations.into_inner();
    limitations.sort();
    limitations.dedup();
    LiftedFunction {
        va: graph.func_va,
        blocks,
        params: Vec::new(),
        limitations,
    }
}

fn records_flags(insn: &Instruction) -> bool {
    use Mnemonic::*;
    matches!(
        insn.mnemonic(),
        Add | Sub | And | Or | Shl | Shr | Sar | Inc | Dec | Cmp | Comiss | Ucomiss | Comisd
            | Ucomisd | Test
    )
}

/// Compilers schedule moves between a compare and its jcc. When one overwrites a
/// compared register, copy the old value so the condition can still be stated.
fn preserve_flag_inputs(
    ctx: &LiftCtx,
    insn: &Instruction,
    out: &mut Vec<Stmt>,
    flags: &mut Option<Flags>,
) {
    if records_flags(insn) || insn.rflags_modified() != 0 {
        return;
    }
    let Some(f) = flags.as_mut() else { return };
    let mut inputs = Vec::new();
    match &*f {
        Flags::Cmp { a, b } | Flags::Test { a, b } => {
            collect_regs(a, &mut inputs);
            collect_regs(b, &mut inputs);
        }
        Flags::Result { val } => collect_regs(val, &mut inputs),
    }
    if inputs.is_empty() {
        return;
    }
    for d in ctx.reg_effects(insn).0 {
        let k = key(&d).to_string();
        if !inputs.iter().any(|i| key(i) == k) {
            continue;
        }
        let saved = Expr::reg(format!("cmp_{k}"));
        out.push(Stmt::Assign {
            dst: saved.clone(),
            src: Expr::reg(k.clone()),
        });
        match f {
            Flags::Cmp { a, b } | Flags::Test { a, b } => {
                subst(a, &k, &saved);
                subst(b, &k, &saved);
            }
            Flags::Result { val } => subst(val, &k, &saved),
        }
    }
}

/// A recorded compare is only valid until something changes the flags or the
/// values it compared.
fn update_flags(ctx: &LiftCtx, insn: &Instruction, added: &[Stmt], flags: &mut Option<Flags>) {
    if records_flags(insn) {
        return;
    }
    if insn.rflags_modified() != 0 {
        *flags = None;
        return;
    }
    let Some(f) = flags.as_ref() else { return };
    let exprs: Vec<&Expr> = match f {
        Flags::Cmp { a, b } | Flags::Test { a, b } => vec![a, b],
        Flags::Result { val } => vec![val],
    };
    let mut inputs = Vec::new();
    exprs.iter().for_each(|e| collect_regs(e, &mut inputs));
    let mem = exprs.iter().any(|e| contains_mem(e));
    let stale_mem = mem
        && added
            .iter()
            .any(|s| matches!(s, Stmt::Store { .. } | Stmt::Call { .. } | Stmt::Asm { .. }));
    let same = |a: &str, b: &str| {
        let (ca, cb) = (canon(a), canon(b));
        if ca == "?" || cb == "?" {
            a == b
        } else {
            ca == cb
        }
    };
    let (defs, _) = ctx.reg_effects(insn);
    if stale_mem || defs.iter().any(|d| inputs.iter().any(|i| same(d, i))) {
        *flags = None;
    }
}

/// `return target(...)`: a jump out of the function.
fn push_tail_call(out: &mut Vec<Stmt>, target: Expr, name: Option<String>, ret_reg: &str) {
    out.push(Stmt::Call {
        target,
        name,
        ret: Some(Expr::reg(ret_reg)),
        args: Vec::new(),
        sp: None,
    });
    out.push(Stmt::Return(Some(Expr::reg(ret_reg))));
}

/// One-operand mul/imul: rdx:rax = rax * src.
fn push_widening_mul(ctx: &LiftCtx, insn: &Instruction, acc: &str, out: &mut Vec<Stmt>) {
    let hi = if acc == "rax" { "rdx" } else { "edx" };
    let src = stable_wide_src(operand_expr(ctx, insn, 0), hi, out);
    out.push(Stmt::Assign {
        dst: Expr::reg(hi),
        src: Expr::Bin {
            op: BinOp::MulHi,
            l: Box::new(Expr::reg(acc)),
            r: Box::new(src.clone()),
        },
    });
    out.push(Stmt::Assign {
        dst: Expr::reg(acc),
        src: Expr::Bin {
            op: BinOp::Mul,
            l: Box::new(Expr::reg(acc)),
            r: Box::new(src),
        },
    });
}

/// Keep an operand readable after `clobbered` is written.
fn stable_wide_src(src: Expr, clobbered: &str, out: &mut Vec<Stmt>) -> Expr {
    let mut regs = Vec::new();
    collect_regs(&src, &mut regs);
    if regs.iter().any(|r| canon(r) == canon(clobbered)) {
        out.push(Stmt::Assign {
            dst: Expr::reg(WIDE_SRC),
            src,
        });
        Expr::reg(WIDE_SRC)
    } else {
        src
    }
}

/// Rewrite address-valued constants into string literals, named globals, and
/// resolved call targets.
fn resolve_stmt(s: &mut Stmt, res: &Resolver) {
    match s {
        Stmt::Assign { dst, src } => {
            resolve_expr(dst, res);
            resolve_expr(src, res);
        }
        Stmt::Store { addr, src, .. } => {
            resolve_expr(addr, res);
            resolve_expr(src, res);
        }
        Stmt::Call {
            target, name, args, ..
        } => {
            if name.is_none() {
                // A direct call to a named address, or an indirect call through
                // an import slot (`call qword ptr [rip+x]`): in both cases the
                // constant address resolves to a known name.
                let slot = match target {
                    Expr::Imm(v) => Some(*v as u64),
                    Expr::Mem { addr, .. } => match addr.as_ref() {
                        Expr::Imm(v) => Some(*v as u64),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(v) = slot {
                    if let Some(n) = res.name_at(v) {
                        *name = Some(n.to_string());
                    }
                }
            }
            resolve_expr(target, res);
            for a in args {
                resolve_expr(a, res);
            }
        }
        Stmt::Branch { cond, .. } => resolve_expr(cond, res),
        Stmt::Switch { value, .. } => resolve_expr(value, res),
        Stmt::Return(Some(e)) => resolve_expr(e, res),
        _ => {}
    }
}

fn resolve_expr(e: &mut Expr, res: &Resolver) {
    match e {
        Expr::Imm(v) => {
            let a = *v as u64;
            if res.looks_like_addr(a) {
                if let Some(s) = res.string_at(a) {
                    *e = Expr::Str(s.to_string());
                } else if let Some(n) = res.name_at(a) {
                    *e = Expr::Sym(n.to_string());
                }
            }
        }
        Expr::Mem { addr, .. } => resolve_expr(addr, res),
        Expr::Bin { l, r, .. } => {
            resolve_expr(l, res);
            resolve_expr(r, res);
        }
        Expr::Un { e, .. } | Expr::LNot(e) => resolve_expr(e, res),
        Expr::Ternary { cond, a, b } => {
            resolve_expr(cond, res);
            resolve_expr(a, res);
            resolve_expr(b, res);
        }
        _ => {}
    }
}

fn lift_insn(
    ctx: &LiftCtx,
    insn: &Instruction,
    ret_reg: &str,
    out: &mut Vec<Stmt>,
    flags: &mut Option<Flags>,
) {
    use Mnemonic::*;
    let m = insn.mnemonic();

    // Register destination whose post-value becomes the flag source for arith ops.
    let reg_dst = || {
        if insn.op0_kind() == OpKind::Register {
            reg_name(insn.op_register(0)).map(Expr::Reg)
        } else {
            None
        }
    };

    // rep-prefixed string ops become memset/memcpy. Handled first so the string
    // `movsd` doesn't collide with the SSE scalar-double `movsd`.
    if insn.has_rep_prefix() || insn.has_repe_prefix() || insn.has_repne_prefix() {
        match m {
            Stosb | Stosw | Stosd | Stosq => {
                out.push(Stmt::Call {
                    target: Expr::reg("rdi"),
                    name: Some("memset".into()),
                    ret: None,
                    args: vec![Expr::reg("rdi"), Expr::reg("rax"), Expr::reg("rcx")],
                    sp: None,
                });
                return;
            }
            Movsb | Movsw | Movsd | Movsq => {
                out.push(Stmt::Call {
                    target: Expr::reg("rdi"),
                    name: Some("memcpy".into()),
                    ret: None,
                    args: vec![Expr::reg("rdi"), Expr::reg("rsi"), Expr::reg("rcx")],
                    sp: None,
                });
                return;
            }
            _ => {}
        }
    }

    // Direct stack-pointer arithmetic is captured by the stack analysis.
    if ctx.tracks_stack()
        && matches!(m, Add | Sub | And | Lea | Mov)
        && insn.op0_kind() == OpKind::Register
        && insn.op0_register().full_register() == Register::RSP
    {
        return;
    }

    match m {
        Mov | Movzx | Movsx | Movsxd
        // scalar/vector float moves and int<->float conversions, treated as copies
        | Movss | Movsd | Movaps | Movups | Movapd | Movupd | Movdqa | Movdqu | Movd | Movq
        | Cvtsi2ss | Cvtsi2sd | Cvtss2si | Cvtsd2si | Cvttss2si | Cvttsd2si | Cvtss2sd
        | Cvtsd2ss => {
            let src = operand_expr(ctx, insn, 1);
            out.push(set_op0(ctx, insn, src));
        }
        // scalar float arithmetic: dst = dst OP src (no integer flags set)
        Addss | Addsd | Subss | Subsd | Mulss | Mulsd | Divss | Divsd => {
            let op = match m {
                Addss | Addsd => BinOp::Add,
                Subss | Subsd => BinOp::Sub,
                Mulss | Mulsd => BinOp::Mul,
                Divss | Divsd => BinOp::Div,
                _ => unreachable!(),
            };
            let dst = operand_expr(ctx, insn, 0);
            let rhs = operand_expr(ctx, insn, 1);
            out.push(set_op0(
                ctx, insn,
                Expr::Bin {
                    op,
                    l: Box::new(dst),
                    r: Box::new(rhs),
                },
            ));
        }
        Lea => {
            // destination = effective address (not dereferenced)
            let addr = mem_addr_expr(ctx, insn);
            out.push(Stmt::Assign {
                dst: operand_expr(ctx, insn, 0),
                src: addr,
            });
        }
        Add | Sub | And | Or | Shl | Shr | Sar | Andps | Andpd | Orps | Orpd => {
            let op = match m {
                Add => BinOp::Add,
                Sub => BinOp::Sub,
                And | Andps | Andpd => BinOp::And,
                Or | Orps | Orpd => BinOp::Or,
                Shl => BinOp::Shl,
                Shr => BinOp::Shr,
                Sar => BinOp::Sar,
                _ => unreachable!(),
            };
            let dst = operand_expr(ctx, insn, 0);
            let rhs = operand_expr(ctx, insn, 1);
            let value = Expr::Bin {
                op,
                l: Box::new(dst),
                r: Box::new(rhs),
            };
            out.push(set_op0(ctx, insn, value));
            // The SSE logical ops leave EFLAGS alone.
            if !matches!(m, Andps | Andpd | Orps | Orpd) {
                *flags = reg_dst().map(|v| Flags::Result { val: v });
            }
        }
        // imul: 1-op (rdx:rax = rax*src), 2-op (dst*=src), 3-op (dst=src*imm).
        Imul => {
            let acc = if ctx.bin.arch.pointer_size() == 8 { "rax" } else { "eax" };
            match insn.op_count() {
                0 | 1 => push_widening_mul(ctx, insn, acc, out),
                2 => {
                    let dst = operand_expr(ctx, insn, 0);
                    let rhs = operand_expr(ctx, insn, 1);
                    out.push(set_op0(
                        ctx, insn,
                        Expr::Bin {
                            op: BinOp::Mul,
                            l: Box::new(dst),
                            r: Box::new(rhs),
                        },
                    ));
                }
                _ => out.push(set_op0(
                    ctx, insn,
                    Expr::Bin {
                        op: BinOp::Mul,
                        l: Box::new(operand_expr(ctx, insn, 1)),
                        r: Box::new(operand_expr(ctx, insn, 2)),
                    },
                )),
            }
        }
        // mul: unsigned rdx:rax = rax * src.
        Mul => {
            let acc = if ctx.bin.arch.pointer_size() == 8 { "rax" } else { "eax" };
            push_widening_mul(ctx, insn, acc, out);
        }
        // div/idiv: quotient in rax, remainder in rdx (dividend rdx:rax approximated as rax).
        Div | Idiv => {
            let (acc, rem) = if ctx.bin.arch.pointer_size() == 8 {
                ("rax", "rdx")
            } else {
                ("eax", "edx")
            };
            let src = stable_wide_src(operand_expr(ctx, insn, 0), rem, out);
            out.push(Stmt::Assign {
                dst: Expr::reg(rem),
                src: Expr::Bin {
                    op: BinOp::Rem,
                    l: Box::new(Expr::reg(acc)),
                    r: Box::new(src.clone()),
                },
            });
            out.push(Stmt::Assign {
                dst: Expr::reg(acc),
                src: Expr::Bin {
                    op: BinOp::Div,
                    l: Box::new(Expr::reg(acc)),
                    r: Box::new(src),
                },
            });
        }
        // sign/zero extend of the accumulator.
        Cdq | Cqo => {
            let (acc, hi) = if m == Cqo { ("rax", "rdx") } else { ("eax", "edx") };
            out.push(Stmt::Assign {
                dst: Expr::reg(hi),
                src: Expr::Bin {
                    op: BinOp::Sar,
                    l: Box::new(Expr::reg(acc)),
                    r: Box::new(Expr::Imm(if m == Cqo { 63 } else { 31 })),
                },
            });
        }
        Cdqe | Cwde | Cbw => {
            // widen the accumulator in place; a no-op at this abstraction level.
        }
        // setcc: dst = (condition)
        Sete | Setne | Setl | Setle | Setg | Setge | Setb | Setbe | Seta | Setae | Sets
        | Setns => {
            let jcc = setcc_to_jcc(m);
            let cond = cond_from(flags, jcc)
                .unwrap_or_else(|| Expr::Raw(format!("{:?}", m).to_lowercase()));
            out.push(set_op0(ctx, insn, cond));
        }
        // cmovcc: dst = cond ? src : dst
        Cmove | Cmovne | Cmovl | Cmovle | Cmovg | Cmovge | Cmovb | Cmovbe | Cmova | Cmovae
        | Cmovs | Cmovns => {
            let jcc = cmovcc_to_jcc(m);
            let dst = operand_expr(ctx, insn, 0);
            let src = operand_expr(ctx, insn, 1);
            let cond = cond_from(flags, jcc)
                .unwrap_or_else(|| Expr::Raw(format!("{:?}", m).to_lowercase()));
            out.push(set_op0(
                ctx, insn,
                Expr::Ternary {
                    cond: Box::new(cond),
                    a: Box::new(src),
                    b: Box::new(dst),
                },
            ));
        }
        Xor | Xorps | Xorpd | Pxor => {
            // xor reg,reg (and the float/vector forms) is the standard zero idiom.
            if insn.op0_kind() == OpKind::Register
                && insn.op1_kind() == OpKind::Register
                && insn.op_register(0) == insn.op_register(1)
            {
                out.push(set_op0(ctx, insn, Expr::Imm(0)));
            } else {
                let dst = operand_expr(ctx, insn, 0);
                let rhs = operand_expr(ctx, insn, 1);
                out.push(set_op0(
                    ctx, insn,
                    Expr::Bin {
                        op: BinOp::Xor,
                        l: Box::new(dst),
                        r: Box::new(rhs),
                    },
                ));
            }
        }
        Inc | Dec => {
            let dst = operand_expr(ctx, insn, 0);
            let op = if m == Inc { BinOp::Add } else { BinOp::Sub };
            out.push(set_op0(
                ctx, insn,
                Expr::Bin {
                    op,
                    l: Box::new(dst),
                    r: Box::new(Expr::Imm(1)),
                },
            ));
            *flags = reg_dst().map(|v| Flags::Result { val: v });
        }
        Neg => {
            let dst = operand_expr(ctx, insn, 0);
            out.push(set_op0(
                ctx, insn,
                Expr::Un {
                    op: UnOp::Neg,
                    e: Box::new(dst),
                },
            ));
        }
        Not => {
            let dst = operand_expr(ctx, insn, 0);
            out.push(set_op0(
                ctx, insn,
                Expr::Un {
                    op: UnOp::Not,
                    e: Box::new(dst),
                },
            ));
        }
        Cmp | Comiss | Ucomiss | Comisd | Ucomisd => {
            *flags = Some(Flags::Cmp {
                a: operand_expr(ctx, insn, 0),
                b: operand_expr(ctx, insn, 1),
            });
        }
        Test => {
            *flags = Some(Flags::Test {
                a: operand_expr(ctx, insn, 0),
                b: operand_expr(ctx, insn, 1),
            });
        }
        Call => {
            let (target, name) = call_target(ctx, insn);
            out.push(Stmt::Call {
                target,
                name,
                ret: Some(Expr::reg(ret_reg)),
                args: Vec::new(),
                sp: ctx.state.sp,
            });
        }
        Ret => {
            out.push(Stmt::Return(Some(Expr::reg(ret_reg))));
        }
        Jmp => {
            if let Some(t) = branch_target(insn) {
                if ctx.inside.contains(&t) {
                    out.push(Stmt::Goto(t));
                } else {
                    let name = ctx.bin.symbol_name(t).map(|s| s.to_string());
                    push_tail_call(out, Expr::Imm(t as i64), name, ret_reg);
                }
            } else if let Some(sw) = ctx.switches.get(&insn.ip()) {
                out.push(Stmt::Switch {
                    value: Expr::reg(SWITCH_INDEX),
                    targets: sw.targets.clone(),
                });
            } else if ctx.state.sp == Some(0) {
                // With the frame torn down, an indirect jump is a tail call.
                push_tail_call(out, operand_expr(ctx, insn, 0), None, ret_reg);
            } else {
                ctx.limitations
                    .borrow_mut()
                    .push(format!("unresolved indirect jump at {:#x}", insn.ip()));
                let (defs, mut uses) = ctx.reg_effects(insn);
                uses.extend(ALL_GPRS.iter().map(|r| r.to_string()));
                out.push(Stmt::Asm {
                    va: insn.ip(),
                    text: format!("unresolved indirect jump: {}", format_insn(insn)),
                    defs,
                    uses,
                });
            }
        }
        Push => {
            if let Some(sp) = ctx.state.sp {
                let size = insn.stack_pointer_increment().unsigned_abs() as i64;
                out.push(Stmt::Store {
                    addr: Expr::StackAddr(sp - size),
                    size: size as u8,
                    src: operand_expr(ctx, insn, 0),
                });
            }
        }
        Pop => {
            let value = match ctx.state.sp {
                Some(sp) => Expr::Mem {
                    addr: Box::new(Expr::StackAddr(sp)),
                    size: insn.stack_pointer_increment() as u8,
                },
                None => Expr::Raw("pop()".into()),
            };
            out.push(set_op0(ctx, insn, value));
        }
        Leave => {
            if let Some(frame) = ctx.state.offset(Register::RBP) {
                out.push(Stmt::Assign {
                    dst: Expr::reg("rbp"),
                    src: Expr::Mem {
                        addr: Box::new(Expr::StackAddr(frame)),
                        size: 8,
                    },
                });
            }
        }
        Nop | Endbr64 | Endbr32 => {}
        _ => {
            if let Some(t) = branch_target(insn) {
                // A conditional branch.
                if let Some(cond) = cond_from(flags, m) {
                    out.push(Stmt::Branch { cond, target: t });
                } else {
                    out.push(Stmt::Branch {
                        cond: Expr::Raw(format!("{:?}", m).to_lowercase()),
                        target: t,
                    });
                }
            } else {
                let (defs, uses) = ctx.reg_effects(insn);
                out.push(Stmt::Asm {
                    va: insn.ip(),
                    text: format_insn(insn),
                    defs,
                    uses,
                });
            }
        }
    }
}

/// Build an assignment or store depending on whether operand 0 is memory.
fn set_op0(ctx: &LiftCtx, insn: &Instruction, value: Expr) -> Stmt {
    if insn.op0_kind() == OpKind::Memory {
        Stmt::Store {
            addr: mem_addr_expr(ctx, insn),
            size: mem_size_bytes(insn),
            src: value,
        }
    } else {
        Stmt::Assign {
            dst: Expr::reg(reg_name(insn.op_register(0)).unwrap_or_else(|| "?".into())),
            src: value,
        }
    }
}

fn operand_expr(ctx: &LiftCtx, insn: &Instruction, i: u32) -> Expr {
    match insn.op_kind(i) {
        OpKind::Register => {
            let r = insn.op_register(i);
            if r == Register::RSP && ctx.tracks_stack() {
                if let Some(sp) = ctx.state.sp {
                    return Expr::StackAddr(sp);
                }
            }
            Expr::reg(reg_name(r).unwrap_or_else(|| "?".into()))
        }
        OpKind::Immediate8
        | OpKind::Immediate16
        | OpKind::Immediate32
        | OpKind::Immediate64
        | OpKind::Immediate8to16
        | OpKind::Immediate8to32
        | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => Expr::Imm(insn.immediate(i) as i64),
        OpKind::Memory => {
            // RIP-relative constants can be resolved to a symbol.
            if insn.is_ip_rel_memory_operand() {
                let a = insn.ip_rel_memory_address();
                if let Some(name) = ctx.bin.symbol_name(a) {
                    return Expr::Mem {
                        addr: Box::new(Expr::Raw(format!("&{name}"))),
                        size: mem_size_bytes(insn),
                    };
                }
            }
            Expr::Mem {
                addr: Box::new(mem_addr_expr(ctx, insn)),
                size: mem_size_bytes(insn),
            }
        }
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
            Expr::Imm(insn.near_branch_target() as i64)
        }
        _ => Expr::Raw(format_insn(insn)),
    }
}

fn mem_addr_expr(ctx: &LiftCtx, insn: &Instruction) -> Expr {
    if insn.is_ip_rel_memory_operand() {
        return Expr::Imm(insn.ip_rel_memory_address() as i64);
    }
    let mut acc: Option<Expr> = None;
    let mut disp = insn.memory_displacement64() as i64;
    match ctx.state.offset(insn.memory_base()) {
        // rsp, or a register holding a stack address: a named stack slot.
        Some(off) if ctx.tracks_stack() => {
            acc = Some(Expr::StackAddr(off.wrapping_add(disp)));
            disp = 0;
        }
        _ => {
            if let Some(b) = reg_name(insn.memory_base()) {
                add_term(&mut acc, Expr::Reg(b));
            }
        }
    }
    if let Some(ix) = reg_name(insn.memory_index()) {
        let scale = insn.memory_index_scale();
        let e = if scale > 1 {
            Expr::Bin {
                op: BinOp::Mul,
                l: Box::new(Expr::Reg(ix)),
                r: Box::new(Expr::Imm(scale as i64)),
            }
        } else {
            Expr::Reg(ix)
        };
        add_term(&mut acc, e);
    }
    if disp != 0 || acc.is_none() {
        add_term(&mut acc, Expr::Imm(disp));
    }
    acc.unwrap_or(Expr::Imm(0))
}

fn add_term(acc: &mut Option<Expr>, e: Expr) {
    *acc = Some(match acc.take() {
        Some(a) => Expr::Bin {
            op: BinOp::Add,
            l: Box::new(a),
            r: Box::new(e),
        },
        None => e,
    });
}

fn call_target(ctx: &LiftCtx, insn: &Instruction) -> (Expr, Option<String>) {
    if let Some(t) = branch_target(insn) {
        let name = ctx.bin.symbol_name(t).map(|s| s.to_string());
        (Expr::Imm(t as i64), name)
    } else {
        (operand_expr(ctx, insn, 0), None)
    }
}

fn branch_target(insn: &Instruction) -> Option<u64> {
    match insn.op0_kind() {
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
            Some(insn.near_branch_target())
        }
        _ => None,
    }
}

/// Turn a recorded flag state + a jcc mnemonic into a boolean condition.
fn cond_from(flags: &Option<Flags>, m: Mnemonic) -> Option<Expr> {
    use Mnemonic::*;
    let cmp = |op: BinOp, l: Expr, r: Expr| Expr::Bin {
        op,
        l: Box::new(l),
        r: Box::new(r),
    };

    match flags.as_ref()? {
        Flags::Cmp { a, b } => {
            let op = match m {
                Je => BinOp::Eq,
                Jne => BinOp::Ne,
                Jl => BinOp::Slt,
                Jle => BinOp::Sle,
                Jg => BinOp::Sgt,
                Jge => BinOp::Sge,
                Jb => BinOp::Ult,
                Jbe => BinOp::Ule,
                Ja => BinOp::Ugt,
                Jae => BinOp::Uge,
                _ => return None,
            };
            Some(cmp(op, a.clone(), b.clone()))
        }
        Flags::Test { a, b } => {
            // `test x,x` compares x against 0; `test a,b` tests (a & b) against 0.
            let lhs = if a == b {
                a.clone()
            } else {
                cmp(BinOp::And, a.clone(), b.clone())
            };
            let op = match m {
                Je => BinOp::Eq,
                Jne => BinOp::Ne,
                Js => BinOp::Slt,
                Jns => BinOp::Sge,
                Jg => BinOp::Sgt,
                Jge => BinOp::Sge,
                Jl => BinOp::Slt,
                Jle => BinOp::Sle,
                Ja => BinOp::Ne,
                Jbe => BinOp::Eq,
                _ => return None,
            };
            Some(cmp(op, lhs, Expr::Imm(0)))
        }
        Flags::Result { val } => {
            // Flags from an arithmetic result: compare the result against zero.
            let op = match m {
                Je => BinOp::Eq,
                Jne => BinOp::Ne,
                Js => BinOp::Slt,
                Jns => BinOp::Sge,
                Jg => BinOp::Sgt,
                Jge => BinOp::Sge,
                Jl => BinOp::Slt,
                Jle => BinOp::Sle,
                _ => return None,
            };
            Some(cmp(op, val.clone(), Expr::Imm(0)))
        }
    }
}

fn setcc_to_jcc(m: Mnemonic) -> Mnemonic {
    use Mnemonic::*;
    match m {
        Sete => Je,
        Setne => Jne,
        Setl => Jl,
        Setle => Jle,
        Setg => Jg,
        Setge => Jge,
        Setb => Jb,
        Setbe => Jbe,
        Seta => Ja,
        Setae => Jae,
        Sets => Js,
        Setns => Jns,
        _ => m,
    }
}

fn cmovcc_to_jcc(m: Mnemonic) -> Mnemonic {
    use Mnemonic::*;
    match m {
        Cmove => Je,
        Cmovne => Jne,
        Cmovl => Jl,
        Cmovle => Jle,
        Cmovg => Jg,
        Cmovge => Jge,
        Cmovb => Jb,
        Cmovbe => Jbe,
        Cmova => Ja,
        Cmovae => Jae,
        Cmovs => Js,
        Cmovns => Jns,
        _ => m,
    }
}

fn reg_name(r: Register) -> Option<String> {
    if r == Register::None {
        None
    } else {
        let mut s = format!("{:?}", r);
        s.make_ascii_lowercase();
        Some(s)
    }
}

fn mem_size_bytes(insn: &Instruction) -> u8 {
    insn.memory_size().size() as u8
}

fn format_insn(insn: &Instruction) -> String {
    use iced_x86::{Formatter, NasmFormatter};
    let mut f = NasmFormatter::new();
    let mut s = String::new();
    f.format(insn, &mut s);
    s
}
