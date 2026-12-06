//! Dataflow cleanup that turns literal instruction-by-instruction IR into
//! readable pseudo-C: callee-saved register cleanup, x64 call-argument recovery,
//! single-use copy propagation, and liveness-based dead-store elimination. All
//! passes are conservative: when a transform can't be proven safe it is skipped,
//! so output stays correct.

use crate::ir::{Expr, Stmt};
use crate::lift::LiftedFunction;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Integer-argument registers in the Windows x64 convention.
const ARG_REGS: [&str; 4] = ["rcx", "rdx", "r8", "r9"];
const FLOAT_ARG_REGS: [&str; 4] = ["xmm0", "xmm1", "xmm2", "xmm3"];
const SAVED_REGS: [&str; 8] = ["rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"];
const CALL_CLOBBERS: [&str; 13] = [
    "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
];
/// Inline `rep` string operations only touch these.
const STRING_OP_CLOBBERS: [&str; 3] = ["rcx", "rdi", "rsi"];
/// First stack argument, relative to rsp at the call (after the shadow space).
const FIRST_STACK_ARG: i64 = 0x20;
/// How far propagation looks ahead, which keeps huge blocks linear.
const PROPAGATE_WINDOW: usize = 128;
const MAX_INLINE_NODES: usize = 24;

/// Maps the register keys (`key()` output) a function uses to small integer ids,
/// so live sets are bitsets instead of hashed strings.
#[derive(Default)]
struct Interner {
    ids: HashMap<String, u32>,
}

impl Interner {
    fn intern(&mut self, s: &str) -> u32 {
        if let Some(&id) = self.ids.get(s) {
            return id;
        }
        let id = self.ids.len() as u32;
        self.ids.insert(s.to_string(), id);
        id
    }
    fn get(&self, s: &str) -> Option<u32> {
        self.ids.get(s).copied()
    }
    fn len(&self) -> usize {
        self.ids.len()
    }
}

/// A small fixed-width bit set over interned register ids.
#[derive(Clone, PartialEq, Eq)]
struct Bits {
    w: Vec<u64>,
}

impl Bits {
    fn new(n: usize) -> Bits {
        Bits { w: vec![0; n.div_ceil(64)] }
    }
    fn insert(&mut self, i: u32) {
        self.w[i as usize / 64] |= 1u64 << (i % 64);
    }
    fn remove(&mut self, i: u32) {
        self.w[i as usize / 64] &= !(1u64 << (i % 64));
    }
    fn contains(&self, i: u32) -> bool {
        self.w[i as usize / 64] & (1u64 << (i % 64)) != 0
    }
    /// self |= other; returns whether self changed.
    fn union(&mut self, other: &Bits) -> bool {
        let mut changed = false;
        for (a, b) in self.w.iter_mut().zip(&other.w) {
            let n = *a | *b;
            changed |= n != *a;
            *a = n;
        }
        changed
    }
}

pub fn optimize(func: &mut LiftedFunction) {
    recover_args(func);
    strip_saved_regs(func);
    func.params = entry_params(func);
    normalize_returns(func);

    // Intern every register key the function uses, once; propagation and DCE
    // only remove statements, so no new key appears across passes.
    let mut intern = Interner::default();
    for b in &func.blocks {
        for s in &b.stmts {
            each_use(s, &mut |u| {
                intern.intern(u);
            });
            for_each_def(s, &mut |d| {
                intern.intern(key(d));
            });
        }
    }

    for _ in 0..3 {
        let live_out = liveness(func, &intern).1;
        let mut changed = false;
        for b in &mut func.blocks {
            let lo = live_out.get(&b.start);
            changed |= propagate(&mut b.stmts, lo, &intern);
            changed |= dce(&mut b.stmts, lo, &intern);
        }
        if !changed {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// Register canonicalization (sub-registers -> 64-bit parent)
// ---------------------------------------------------------------------------

pub fn canon(r: &str) -> &'static str {
    match r {
        "rax" | "eax" | "ax" | "al" | "ah" => "rax",
        "rbx" | "ebx" | "bx" | "bl" | "bh" => "rbx",
        "rcx" | "ecx" | "cx" | "cl" | "ch" => "rcx",
        "rdx" | "edx" | "dx" | "dl" | "dh" => "rdx",
        "rsi" | "esi" | "si" | "sil" => "rsi",
        "rdi" | "edi" | "di" | "dil" => "rdi",
        "rbp" | "ebp" | "bp" | "bpl" => "rbp",
        "rsp" | "esp" | "sp" | "spl" => "rsp",
        "r8" | "r8d" | "r8w" | "r8b" | "r8l" => "r8",
        "r9" | "r9d" | "r9w" | "r9b" | "r9l" => "r9",
        "r10" | "r10d" | "r10w" | "r10b" | "r10l" => "r10",
        "r11" | "r11d" | "r11w" | "r11b" | "r11l" => "r11",
        "r12" | "r12d" | "r12w" | "r12b" | "r12l" => "r12",
        "r13" | "r13d" | "r13w" | "r13b" | "r13l" => "r13",
        "r14" | "r14d" | "r14w" | "r14b" | "r14l" => "r14",
        "r15" | "r15d" | "r15w" | "r15b" | "r15l" => "r15",
        _ => "?",
    }
}

pub(crate) fn key(r: &str) -> &str {
    match canon(r) {
        "?" => r,
        c => c,
    }
}

/// 8- and 16-bit writes keep the rest of the register, so they are not full
/// definitions. (32-bit writes zero-extend and are.)
pub(crate) fn is_partial_reg(r: &str) -> bool {
    match r {
        "al" | "ah" | "bl" | "bh" | "cl" | "ch" | "dl" | "dh" | "sil" | "dil" | "bpl" | "spl"
        | "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp" => true,
        _ => {
            let b = r.as_bytes();
            b.len() >= 3
                && b[0] == b'r'
                && b[1].is_ascii_digit()
                && matches!(b[b.len() - 1], b'l' | b'w' | b'b')
        }
    }
}

// ---------------------------------------------------------------------------
// Expression helpers
// ---------------------------------------------------------------------------

pub(crate) fn collect_regs(e: &Expr, out: &mut Vec<String>) {
    match e {
        Expr::Reg(r) => out.push(r.clone()),
        Expr::Mem { addr, .. } => collect_regs(addr, out),
        Expr::Bin { l, r, .. } => {
            collect_regs(l, out);
            collect_regs(r, out);
        }
        Expr::Un { e, .. } | Expr::LNot(e) => collect_regs(e, out),
        Expr::Call { target, .. } => collect_regs(target, out),
        Expr::Field { base, .. } => collect_regs(base, out),
        Expr::Ternary { cond, a, b } => {
            collect_regs(cond, out);
            collect_regs(a, out);
            collect_regs(b, out);
        }
        _ => {}
    }
}

/// Visit every register in `e` without allocating (collect_regs' counterpart).
fn each_reg(e: &Expr, f: &mut dyn FnMut(&str)) {
    match e {
        Expr::Reg(r) => f(r),
        Expr::Mem { addr, .. } => each_reg(addr, f),
        Expr::Bin { l, r, .. } => {
            each_reg(l, f);
            each_reg(r, f);
        }
        Expr::Un { e, .. } | Expr::LNot(e) => each_reg(e, f),
        Expr::Call { target, .. } => each_reg(target, f),
        Expr::Field { base, .. } => each_reg(base, f),
        Expr::Ternary { cond, a, b } => {
            each_reg(cond, f);
            each_reg(a, f);
            each_reg(b, f);
        }
        _ => {}
    }
}

/// Visit every register a statement reads, canonicalized, without allocating.
/// Mirrors [`stmt_uses`] exactly.
fn each_use(s: &Stmt, f: &mut dyn FnMut(&str)) {
    let mut g = |r: &str| f(key(r));
    match s {
        Stmt::Assign { dst, src } => {
            match dst {
                Expr::Mem { addr, .. } => each_reg(addr, &mut g),
                Expr::Reg(r) if is_partial_reg(r) => g(r),
                _ => {}
            }
            each_reg(src, &mut g);
        }
        Stmt::Store { addr, src, .. } => {
            each_reg(addr, &mut g);
            each_reg(src, &mut g);
        }
        Stmt::Call { target, args, .. } => {
            each_reg(target, &mut g);
            for a in args {
                each_reg(a, &mut g);
            }
        }
        Stmt::Branch { cond, .. } => each_reg(cond, &mut g),
        Stmt::Switch { value, .. } => each_reg(value, &mut g),
        Stmt::Return(Some(e)) => each_reg(e, &mut g),
        Stmt::Asm { uses, .. } => {
            for u in uses {
                g(u);
            }
        }
        _ => {}
    }
}

/// How many times `reg` (already canonical) is read by `s`.
fn count_uses(s: &Stmt, reg: &str) -> usize {
    let mut n = 0;
    each_use(s, &mut |r| {
        if r == reg {
            n += 1;
        }
    });
    n
}

pub(crate) fn contains_mem(e: &Expr) -> bool {
    match e {
        Expr::Mem { .. } => true,
        Expr::Bin { l, r, .. } => contains_mem(l) || contains_mem(r),
        Expr::Un { e, .. } | Expr::LNot(e) => contains_mem(e),
        Expr::Field { .. } => true,
        Expr::Ternary { cond, a, b } => contains_mem(cond) || contains_mem(a) || contains_mem(b),
        _ => false,
    }
}

fn expr_nodes(e: &Expr) -> usize {
    1 + match e {
        Expr::Mem { addr, .. } => expr_nodes(addr),
        Expr::Bin { l, r, .. } => expr_nodes(l) + expr_nodes(r),
        Expr::Un { e, .. } | Expr::LNot(e) => expr_nodes(e),
        Expr::Call { target, .. } => expr_nodes(target),
        Expr::Field { base, .. } => expr_nodes(base),
        Expr::Ternary { cond, a, b } => expr_nodes(cond) + expr_nodes(a) + expr_nodes(b),
        _ => 0,
    }
}

/// Every stack offset an expression mentions.
fn collect_stack(e: &Expr, out: &mut Vec<i64>) {
    match e {
        Expr::StackAddr(o) => out.push(*o),
        Expr::Mem { addr, .. } => collect_stack(addr, out),
        Expr::Bin { l, r, .. } => {
            collect_stack(l, out);
            collect_stack(r, out);
        }
        Expr::Un { e, .. } | Expr::LNot(e) => collect_stack(e, out),
        Expr::Call { target, .. } => collect_stack(target, out),
        Expr::Field { base, .. } => collect_stack(base, out),
        Expr::Ternary { cond, a, b } => {
            collect_stack(cond, out);
            collect_stack(a, out);
            collect_stack(b, out);
        }
        _ => {}
    }
}

fn stmt_stack(s: &Stmt, out: &mut Vec<i64>) {
    match s {
        Stmt::Assign { dst, src } => {
            collect_stack(dst, out);
            collect_stack(src, out);
        }
        Stmt::Store { addr, src, .. } => {
            collect_stack(addr, out);
            collect_stack(src, out);
        }
        Stmt::Call { target, args, .. } => {
            collect_stack(target, out);
            args.iter().for_each(|a| collect_stack(a, out));
        }
        Stmt::Branch { cond, .. } => collect_stack(cond, out),
        Stmt::Switch { value, .. } => collect_stack(value, out),
        Stmt::Return(Some(e)) => collect_stack(e, out),
        _ => {}
    }
}

/// Substitute `reg` (by canonical identity) with `val` everywhere in `e`.
pub(crate) fn subst(e: &mut Expr, reg: &str, val: &Expr) {
    match e {
        Expr::Reg(r) if key(r) == reg => *e = val.clone(),
        Expr::Mem { addr, .. } => subst(addr, reg, val),
        Expr::Bin { l, r, .. } => {
            subst(l, reg, val);
            subst(r, reg, val);
        }
        Expr::Un { e, .. } | Expr::LNot(e) => subst(e, reg, val),
        Expr::Field { base, .. } => subst(base, reg, val),
        Expr::Ternary { cond, a, b } => {
            subst(cond, reg, val);
            subst(a, reg, val);
            subst(b, reg, val);
        }
        _ => {}
    }
}

fn subst_stmt(s: &mut Stmt, reg: &str, val: &Expr) {
    match s {
        Stmt::Assign { dst, src } => {
            if let Expr::Mem { addr, .. } = dst {
                subst(addr, reg, val);
            }
            subst(src, reg, val);
        }
        Stmt::Store { addr, src, .. } => {
            subst(addr, reg, val);
            subst(src, reg, val);
        }
        Stmt::Call { target, args, .. } => {
            subst(target, reg, val);
            for a in args {
                subst(a, reg, val);
            }
        }
        Stmt::Branch { cond, .. } => subst(cond, reg, val),
        Stmt::Switch { value, .. } => subst(value, reg, val),
        Stmt::Return(Some(e)) => subst(e, reg, val),
        _ => {}
    }
}

/// Registers fully overwritten by a statement.
fn for_each_def(s: &Stmt, f: &mut dyn FnMut(&str)) {
    match s {
        Stmt::Assign {
            dst: Expr::Reg(r), ..
        } if !is_partial_reg(r) => f(key(r)),
        Stmt::Call { name, ret, .. } => {
            let string_op = ret.is_none() && matches!(name.as_deref(), Some("memset" | "memcpy"));
            if string_op {
                STRING_OP_CLOBBERS.iter().for_each(|r| f(r));
            } else {
                CALL_CLOBBERS.iter().for_each(|r| f(r));
            }
            if let Some(Expr::Reg(r)) = ret {
                f(key(r));
            }
        }
        Stmt::Asm { defs, .. } => defs.iter().for_each(|r| f(key(r))),
        _ => {}
    }
}

fn defines(s: &Stmt, reg: &str) -> bool {
    let mut hit = false;
    for_each_def(s, &mut |d| hit |= d == reg);
    hit
}

fn stmt_uses(s: &Stmt) -> Vec<String> {
    let mut out = Vec::new();
    match s {
        Stmt::Assign { dst, src } => {
            match dst {
                Expr::Mem { addr, .. } => collect_regs(addr, &mut out),
                // A partial write merges into the old value.
                Expr::Reg(r) if is_partial_reg(r) => out.push(r.clone()),
                _ => {}
            }
            collect_regs(src, &mut out);
        }
        Stmt::Store { addr, src, .. } => {
            collect_regs(addr, &mut out);
            collect_regs(src, &mut out);
        }
        Stmt::Call { target, args, .. } => {
            collect_regs(target, &mut out);
            for a in args {
                collect_regs(a, &mut out);
            }
        }
        Stmt::Branch { cond, .. } => collect_regs(cond, &mut out),
        Stmt::Switch { value, .. } => collect_regs(value, &mut out),
        Stmt::Return(Some(e)) => collect_regs(e, &mut out),
        Stmt::Asm { uses, .. } => out.extend(uses.iter().cloned()),
        _ => {}
    }
    out.iter().map(|r| key(r).to_string()).collect()
}

fn writes_memory(s: &Stmt) -> bool {
    matches!(
        s,
        Stmt::Store { .. }
            | Stmt::Call { .. }
            | Stmt::Asm { .. }
            | Stmt::Assign {
                dst: Expr::Mem { .. },
                ..
            }
    )
}

// ---------------------------------------------------------------------------
// Callee-saved register cleanup
// ---------------------------------------------------------------------------

/// Remove prologue saves and epilogue restores of callee-saved registers. A slot
/// qualifies only if it holds the register's entry value and nothing else
/// touches it.
fn strip_saved_regs(func: &mut LiftedFunction) {
    let mut slots: BTreeMap<i64, Option<String>> = BTreeMap::new();
    for s in func.blocks.iter().flat_map(|b| &b.stmts) {
        if let Stmt::Store {
            addr: Expr::StackAddr(o),
            size: 8,
            src: Expr::Reg(r),
        } = s
        {
            if SAVED_REGS.contains(&key(r)) {
                let k = key(r).to_string();
                slots
                    .entry(*o)
                    .and_modify(|v| {
                        if v.as_deref() != Some(k.as_str()) {
                            *v = None;
                        }
                    })
                    .or_insert(Some(k));
            }
        }
    }

    let is_save = |s: &Stmt, off: i64, reg: &str| {
        matches!(s, Stmt::Store { addr: Expr::StackAddr(o), size: 8, src: Expr::Reg(r) }
            if *o == off && key(r) == reg)
    };
    let is_restore = |s: &Stmt, off: i64, reg: &str| {
        matches!(s, Stmt::Assign { dst: Expr::Reg(r), src: Expr::Mem { addr, size: 8 } }
            if key(r) == reg && **addr == Expr::StackAddr(off))
    };

    // A stack address loaded into a register nothing reads (`lea r11, [rsp+40h]`
    // before `mov rsp, r11`) does not expose the slot.
    let read: HashSet<String> = func
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .flat_map(stmt_uses)
        .collect();

    let mut strip: Vec<(i64, String)> = Vec::new();
    for (off, reg) in slots {
        let Some(reg) = reg else { continue };
        let exclusive = func.blocks.iter().flat_map(|b| &b.stmts).all(|s| {
            if is_save(s, off, &reg) || is_restore(s, off, &reg) {
                return true;
            }
            if let Stmt::Assign {
                dst: Expr::Reg(x),
                src: Expr::StackAddr(_),
            } = s
            {
                if !read.contains(key(x)) {
                    return true;
                }
            }
            let mut seen = Vec::new();
            stmt_stack(s, &mut seen);
            !seen.contains(&off)
        });
        if exclusive && saved_before_write(func, off, &reg, &is_save, &is_restore) {
            strip.push((off, reg));
        }
    }
    if strip.is_empty() {
        return;
    }
    for b in &mut func.blocks {
        b.stmts.retain(|s| {
            !strip
                .iter()
                .any(|(o, r)| is_save(s, *o, r) || is_restore(s, *o, r))
        });
    }
}

/// Does every save of `reg` run before anything else writes it?
fn saved_before_write(
    func: &LiftedFunction,
    off: i64,
    reg: &str,
    is_save: &dyn Fn(&Stmt, i64, &str) -> bool,
    is_restore: &dyn Fn(&Stmt, i64, &str) -> bool,
) -> bool {
    let writes = |s: &Stmt| {
        if is_restore(s, off, reg) {
            return false;
        }
        defines(s, reg)
            || matches!(s, Stmt::Assign { dst: Expr::Reg(r), .. } if is_partial_reg(r) && key(r) == reg)
    };
    let may_write = forward_may(func, &writes);
    func.blocks.iter().all(|b| {
        let mut written = may_write.get(&b.start).copied().unwrap_or(false);
        for s in &b.stmts {
            if is_save(s, off, reg) && written {
                return false;
            }
            written |= writes(s);
        }
        true
    })
}

/// For each block: may `gen` have happened on some path before it starts?
fn forward_may(func: &LiftedFunction, gen: &dyn Fn(&Stmt) -> bool) -> HashMap<u64, bool> {
    let mut input: HashMap<u64, bool> = func.blocks.iter().map(|b| (b.start, false)).collect();
    let block_gen: HashMap<u64, bool> = func
        .blocks
        .iter()
        .map(|b| (b.start, b.stmts.iter().any(gen)))
        .collect();
    let mut changed = true;
    while changed {
        changed = false;
        for b in &func.blocks {
            let out = input[&b.start] || block_gen[&b.start];
            if !out {
                continue;
            }
            for n in &b.succ {
                if let Some(v) = input.get_mut(n) {
                    if !*v {
                        *v = true;
                        changed = true;
                    }
                }
            }
        }
    }
    input
}

// ---------------------------------------------------------------------------
// Call-argument recovery
// ---------------------------------------------------------------------------

/// Arguments are the convention registers written since the last call, plus
/// contiguous outgoing stack slots. Arguments stay register reads so later
/// propagation can only inline values it has proven unchanged.
fn recover_args(func: &mut LiftedFunction) {
    // Slots read or address-taken anywhere must keep their stores.
    let mut seen: Vec<i64> = Vec::new();
    for s in func.blocks.iter().flat_map(|b| &b.stmts) {
        match s {
            Stmt::Store { addr, src, .. } => {
                if !matches!(addr, Expr::StackAddr(_)) {
                    collect_stack(addr, &mut seen);
                }
                collect_stack(src, &mut seen);
            }
            other => stmt_stack(other, &mut seen),
        }
    }
    let read_slots: HashSet<i64> = seen.into_iter().collect();

    for b in &mut func.blocks {
        let mut written: HashSet<String> = HashSet::new();
        let mut slots: BTreeMap<i64, (usize, Expr)> = BTreeMap::new();
        for i in 0..b.stmts.len() {
            let call_sp = match &b.stmts[i] {
                Stmt::Call { args, sp, .. } => {
                    if args.is_empty() {
                        Some(*sp)
                    } else {
                        written.clear();
                        slots.clear();
                        None
                    }
                }
                Stmt::Store {
                    addr: Expr::StackAddr(o),
                    src,
                    ..
                } => {
                    slots.insert(*o, (i, src.clone()));
                    None
                }
                other => {
                    for_each_def(other, &mut |d| {
                        written.insert(d.to_string());
                    });
                    None
                }
            };
            let Some(sp) = call_sp else { continue };

            let mut stack_args = Vec::new();
            if let Some(sp) = sp {
                let mut off = sp + FIRST_STACK_ARG;
                while let Some((at, val)) = slots.get(&off) {
                    let settled = match val {
                        Expr::Imm(_) | Expr::Str(_) | Expr::Sym(_) | Expr::StackAddr(_) => true,
                        Expr::Reg(r) => !b.stmts[at + 1..i].iter().any(|s| defines(s, key(r))),
                        _ => false,
                    };
                    if settled && !read_slots.contains(&off) {
                        stack_args.push((Some(*at), val.clone()));
                    } else {
                        stack_args.push((
                            None,
                            Expr::Mem {
                                addr: Box::new(Expr::StackAddr(off)),
                                size: 8,
                            },
                        ));
                    }
                    off += 8;
                }
            }

            let has = |k: usize| written.contains(ARG_REGS[k]) || written.contains(FLOAT_ARG_REGS[k]);
            let n = if stack_args.is_empty() {
                (0..4).rev().find(|&k| has(k)).map_or(0, |k| k + 1)
            } else {
                4
            };
            let mut new_args: Vec<Expr> = (0..n)
                .map(|k| {
                    let float = !written.contains(ARG_REGS[k]) && written.contains(FLOAT_ARG_REGS[k]);
                    Expr::reg(if float { FLOAT_ARG_REGS[k] } else { ARG_REGS[k] })
                })
                .collect();
            for (at, val) in stack_args {
                if let Some(at) = at {
                    b.stmts[at] = Stmt::Nop;
                }
                new_args.push(val);
            }
            if let Stmt::Call { args, .. } = &mut b.stmts[i] {
                *args = new_args;
            }
            written.clear();
            slots.clear();
        }
        b.stmts.retain(|s| !matches!(s, Stmt::Nop));
    }
}

// ---------------------------------------------------------------------------
// Parameters and returns
// ---------------------------------------------------------------------------

/// Convention registers that are live on entry are the function's parameters.
fn entry_params(func: &LiftedFunction) -> Vec<String> {
    let Some(first) = func.blocks.first() else {
        return Vec::new();
    };
    let mut intern = Interner::default();
    for b in &func.blocks {
        for s in &b.stmts {
            each_use(s, &mut |u| {
                intern.intern(u);
            });
            for_each_def(s, &mut |d| {
                intern.intern(key(d));
            });
        }
    }
    let live_in = liveness(func, &intern).0;
    let Some(entry) = live_in.get(&first.start) else {
        return Vec::new();
    };
    ARG_REGS
        .iter()
        .chain(FLOAT_ARG_REGS.iter())
        .filter(|r| intern.get(r).is_some_and(|id| entry.contains(id)))
        .map(|r| r.to_string())
        .collect()
}

/// `return rax` when no path ever writes rax is just `return`.
fn normalize_returns(func: &mut LiftedFunction) {
    let writes = |s: &Stmt| {
        defines(s, "rax")
            || matches!(s, Stmt::Assign { dst: Expr::Reg(r), .. } if key(r) == "rax")
    };
    let may = forward_may(func, &writes);
    for b in &mut func.blocks {
        let mut written = may.get(&b.start).copied().unwrap_or(false);
        for s in &mut b.stmts {
            if !written {
                if let Stmt::Return(Some(Expr::Reg(r))) = s {
                    if key(r) == "rax" {
                        *s = Stmt::Return(None);
                        continue;
                    }
                }
            }
            written |= writes(s);
        }
    }
}

// ---------------------------------------------------------------------------
// Copy / expression propagation (single use, within a block)
// ---------------------------------------------------------------------------

fn propagate(stmts: &mut Vec<Stmt>, live_out: Option<&Bits>, intern: &Interner) -> bool {
    let mut changed = false;
    let mut i = 0;
    while i < stmts.len() {
        // Candidate: reg = pure_expr
        let candidate = match &stmts[i] {
            Stmt::Assign {
                dst: Expr::Reg(r),
                src,
            } if !is_partial_reg(r) && !is_call_expr(src) && expr_nodes(src) <= MAX_INLINE_NODES => {
                Some((key(r).to_string(), src.clone()))
            }
            _ => None,
        };
        if let Some((reg, val)) = candidate {
            if let Some(u) = single_use(stmts, i, &reg, &val, live_out, intern) {
                subst_stmt(&mut stmts[u], &reg, &val);
                stmts.remove(i);
                changed = true;
                continue; // re-examine at same index
            }
        }
        i += 1;
    }
    changed
}

/// The one statement that reads this definition, if inlining there is safe: the
/// value's inputs must be unchanged up to that point and the definition must not
/// be read again, including by a later block.
fn single_use(
    stmts: &[Stmt],
    def: usize,
    reg: &str,
    val: &Expr,
    live_out: Option<&Bits>,
    intern: &Interner,
) -> Option<usize> {
    let mut inputs = Vec::new();
    collect_regs(val, &mut inputs);
    let inputs: Vec<String> = inputs.iter().map(|r| key(r).to_string()).collect();
    let mem = contains_mem(val);
    let limit = (def + 1 + PROPAGATE_WINDOW).min(stmts.len());

    let mut found = None;
    for (j, s) in stmts.iter().enumerate().take(limit).skip(def + 1) {
        let n = count_uses(s, reg);
        if n > 0 {
            let partial_self = matches!(s, Stmt::Assign { dst: Expr::Reg(r), .. }
                if is_partial_reg(r) && key(r) == reg);
            if found.is_some() || n != 1 || partial_self || matches!(s, Stmt::Asm { .. }) {
                return None;
            }
            found = Some(j);
        } else if found.is_none() {
            if inputs.iter().any(|r| defines(s, r)) {
                return None;
            }
            if inputs.iter().any(|r| {
                matches!(s, Stmt::Assign { dst: Expr::Reg(d), .. } if is_partial_reg(d) && key(d) == r)
            }) {
                return None;
            }
            if mem && writes_memory(s) {
                return None;
            }
        }
        if defines(s, reg) {
            return found;
        }
    }
    if limit < stmts.len() {
        return None; // not proven dead past the window
    }
    let live = live_out.is_some_and(|lo| intern.get(reg).is_some_and(|id| lo.contains(id)));
    if live {
        return None;
    }
    found
}

fn is_call_expr(e: &Expr) -> bool {
    matches!(e, Expr::Call { .. })
}

// ---------------------------------------------------------------------------
// Dead-store elimination (uses global liveness)
// ---------------------------------------------------------------------------

fn dce(stmts: &mut Vec<Stmt>, live_out: Option<&Bits>, intern: &Interner) -> bool {
    // live-after for each statement, computed backward from live_out.
    let n = stmts.len();
    let mut dead = vec![false; n];
    let mut live = live_out.cloned().unwrap_or_else(|| Bits::new(intern.len()));
    for i in (0..n).rev() {
        if let Stmt::Assign {
            dst: Expr::Reg(r), ..
        } = &stmts[i]
        {
            let k = key(r);
            let live_k = intern.get(k).is_some_and(|id| live.contains(id));
            if !live_k && k != "?" && k != "rsp" {
                // A dead assignment neither defines nor reads anything.
                dead[i] = true;
                continue;
            }
        }
        for_each_def(&stmts[i], &mut |d| {
            if let Some(id) = intern.get(key(d)) {
                live.remove(id);
            }
        });
        each_use(&stmts[i], &mut |u| {
            if let Some(id) = intern.get(u) {
                live.insert(id);
            }
        });
    }
    if !dead.iter().any(|d| *d) {
        return false;
    }
    let mut i = 0;
    stmts.retain(|_| {
        let keep = !dead[i];
        i += 1;
        keep
    });
    true
}

// ---------------------------------------------------------------------------
// Global liveness (backward dataflow over the block CFG)
// ---------------------------------------------------------------------------

type LiveSets = HashMap<u64, Bits>;

/// (live-in, live-out) per block, as bitsets over interned register ids. A key
/// not in the interner is not live anywhere, so it is ignored.
fn liveness(func: &LiftedFunction, intern: &Interner) -> (LiveSets, LiveSets) {
    let n = intern.len();
    let mut use_b: LiveSets = HashMap::new();
    let mut def_b: LiveSets = HashMap::new();
    for b in &func.blocks {
        let mut used = Bits::new(n);
        let mut defined = Bits::new(n);
        for s in &b.stmts {
            each_use(s, &mut |u| {
                if let Some(id) = intern.get(u) {
                    if !defined.contains(id) {
                        used.insert(id);
                    }
                }
            });
            for_each_def(s, &mut |d| {
                if let Some(id) = intern.get(key(d)) {
                    defined.insert(id);
                }
            });
        }
        use_b.insert(b.start, used);
        def_b.insert(b.start, defined);
    }

    let mut live_in: LiveSets = HashMap::new();
    let mut live_out: LiveSets = HashMap::new();
    for b in &func.blocks {
        live_in.insert(b.start, Bits::new(n));
        live_out.insert(b.start, Bits::new(n));
    }

    let mut changed = true;
    while changed {
        changed = false;
        for b in func.blocks.iter().rev() {
            let mut out = Bits::new(n);
            for s in &b.succ {
                if let Some(li) = live_in.get(s) {
                    out.union(li);
                }
            }
            // live_in = use ∪ (live_out − def)
            let mut inn = use_b[&b.start].clone();
            for (word, (&o, &d)) in inn.w.iter_mut().zip(out.w.iter().zip(&def_b[&b.start].w)) {
                *word |= o & !d;
            }
            if live_out[&b.start] != out {
                live_out.insert(b.start, out);
                changed = true;
            }
            if live_in[&b.start] != inn {
                live_in.insert(b.start, inn);
                changed = true;
            }
        }
    }
    (live_in, live_out)
}
