//! Structural analysis: recover `if`/`else` and `while` loops from the CFG using
//! dominators + post-dominators + natural-loop detection. Anything that can't be
//! proven to fit a clean pattern falls back to labels + `goto`, so output is
//! always valid.

use crate::dom::{self, Cfg as DomCfg, Loop};
use crate::emit;
use crate::ir::{BinOp, Expr, Stmt};
use crate::lift::{LiftedBlock, LiftedFunction};
use crate::types::TypeInfo;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write;

const EXIT: u64 = u64::MAX;

enum Term {
    Ret(Option<Expr>),
    Jump(u64),
    Fall(u64),
    Cond {
        cond: Expr,
        taken: u64,
        fallthru: u64,
    },
    Switch {
        value: Expr,
        targets: Vec<u64>,
    },
    End,
}

enum CStmt {
    Raw { start: u64, stmts: Vec<Stmt> },
    If {
        cond: Expr,
        then: Vec<CStmt>,
        els: Vec<CStmt>,
    },
    While {
        /// Label for a header with no statements of its own to carry one.
        label: Option<u64>,
        cond: Option<Expr>, // None => while (1)
        body: Vec<CStmt>,
    },
    Switch {
        value: Expr,
        /// (table indices, body), one entry per distinct target.
        cases: Vec<(Vec<usize>, Vec<CStmt>)>,
    },
    Goto(u64),
    Return(Option<Expr>),
    Break,
    Continue,
}

struct Frame {
    header: u64,
    follow: u64,
    is_switch: bool,
}

struct Ctx<'a> {
    blocks: BTreeMap<u64, &'a LiftedBlock>,
    ipostdom: HashMap<u64, u64>,
    loops: HashMap<u64, Loop>,
    follow: HashMap<u64, u64>,
    labels: BTreeSet<u64>,
}

/// Structured pseudo-C, plus how many blocks had to be placed outside the
/// recovered structure (reached only by `goto`).
pub fn structured_c(name: &str, func: &LiftedFunction, tinfo: &TypeInfo) -> (String, usize) {
    if func.blocks.is_empty() {
        return (format!("{} {{ }}\n", tinfo.signature(name)), 0);
    }
    let blocks: BTreeMap<u64, &LiftedBlock> = func.blocks.iter().map(|b| (b.start, b)).collect();
    let dcfg = DomCfg::from_func(func);
    let doms = dom::dominators(&dcfg);
    let ipostdom = dom::post_dominators(func);
    let loops = dom::find_loops(&dcfg, &doms);

    // Pick a single follow (post-loop) node per loop header.
    let mut follow = HashMap::new();
    for (&h, lp) in &loops {
        let f = choose_follow(lp, &ipostdom);
        follow.insert(h, f);
    }

    let mut ctx = Ctx {
        blocks,
        ipostdom,
        loops,
        follow,
        labels: BTreeSet::new(),
    };

    let entry = func.blocks[0].start;
    let mut visited = HashSet::new();
    let mut frames: Vec<Frame> = Vec::new();
    let mut body = structure_region(&mut ctx, entry, EXIT, &mut frames, &mut visited);

    // Never drop code: anything structuring missed is emitted after the body.
    let mut unplaced = 0;
    for b in &func.blocks {
        if !visited.contains(&b.start) {
            unplaced += 1;
            ctx.labels.insert(b.start);
            body.extend(structure_region(&mut ctx, b.start, EXIT, &mut frames, &mut visited));
        }
    }

    let mut out = String::new();
    out.push_str(&tinfo.struct_defs());
    let _ = writeln!(out, "{} {{", tinfo.signature(name));
    let decls = tinfo.decl_block("    ");
    if !decls.is_empty() {
        out.push_str(&decls);
        out.push('\n');
    }
    emit_seq(&mut out, &body, 1, &ctx.labels);
    let _ = writeln!(out, "}}");
    (out, unplaced)
}

fn choose_follow(lp: &Loop, ipostdom: &HashMap<u64, u64>) -> u64 {
    if lp.exits.len() == 1 {
        return *lp.exits.iter().next().unwrap();
    }
    // Prefer the header's post-dominator if it sits outside the loop.
    if let Some(&pd) = ipostdom.get(&lp.header) {
        if pd != EXIT && !lp.body.contains(&pd) {
            return pd;
        }
    }
    lp.exits.iter().copied().min().unwrap_or(EXIT)
}

enum Route {
    Continue,
    Break,
    /// Leaves more than the innermost construct, which C can only do with goto.
    Goto,
    Normal,
}

fn route(target: u64, frames: &[Frame]) -> Route {
    let mut inner_loop = false;
    for (depth, f) in frames.iter().rev().enumerate() {
        if !f.is_switch && target == f.header {
            return if inner_loop { Route::Goto } else { Route::Continue };
        }
        if target == f.follow {
            return if depth == 0 { Route::Break } else { Route::Goto };
        }
        inner_loop |= !f.is_switch;
    }
    Route::Normal
}

/// The statement that performs a structured exit to `target`, if it is one.
fn route_stmt(ctx: &mut Ctx, target: u64, frames: &[Frame]) -> Option<CStmt> {
    match route(target, frames) {
        Route::Continue => Some(CStmt::Continue),
        Route::Break => Some(CStmt::Break),
        Route::Goto => {
            ctx.labels.insert(target);
            Some(CStmt::Goto(target))
        }
        Route::Normal => None,
    }
}

fn structure_region(
    ctx: &mut Ctx,
    entry: u64,
    stop: u64,
    frames: &mut Vec<Frame>,
    visited: &mut HashSet<u64>,
) -> Vec<CStmt> {
    let mut seq = Vec::new();
    let mut n = entry;
    loop {
        if n == stop || n == EXIT {
            break;
        }
        // Loop header we are not already inside -> emit the loop.
        let is_header = ctx.loops.contains_key(&n) && !frames.iter().any(|f| f.header == n);
        if is_header {
            let follow = ctx.follow.get(&n).copied().unwrap_or(EXIT);
            let loop_stmt = emit_loop(ctx, n, follow, frames, visited);
            seq.push(loop_stmt);
            if follow == stop || follow == EXIT {
                break;
            }
            if let Some(exit) = route_stmt(ctx, follow, frames) {
                seq.push(exit);
                break;
            }
            if visited.contains(&follow) {
                ctx.labels.insert(follow);
                seq.push(CStmt::Goto(follow));
                break;
            }
            n = follow;
            continue;
        }

        if visited.contains(&n) {
            ctx.labels.insert(n);
            seq.push(CStmt::Goto(n));
            break;
        }
        visited.insert(n);

        let (body, term) = block_parts(ctx, n);
        seq.push(CStmt::Raw {
            start: n,
            stmts: body,
        });

        match term {
            Term::Ret(e) => {
                seq.push(CStmt::Return(e));
                break;
            }
            Term::End => break,
            Term::Jump(t) => match step(ctx, t, stop, frames, visited, &mut seq) {
                Some(next) => n = next,
                None => break,
            },
            Term::Fall(next0) => match step(ctx, next0, stop, frames, visited, &mut seq) {
                Some(next) => n = next,
                None => break,
            },
            Term::Switch { value, targets } => {
                let merge = ctx.ipostdom.get(&n).copied().unwrap_or(EXIT);
                let mut groups: Vec<(u64, Vec<usize>)> = Vec::new();
                for (i, &t) in targets.iter().enumerate() {
                    match groups.iter_mut().find(|(g, _)| *g == t) {
                        Some((_, idx)) => idx.push(i),
                        None => groups.push((t, vec![i])),
                    }
                }
                frames.push(Frame {
                    header: EXIT,
                    follow: merge,
                    is_switch: true,
                });
                let mut cases = Vec::with_capacity(groups.len());
                for (t, idx) in groups {
                    let mut body = branch_seq(ctx, t, merge, frames, visited);
                    if !matches!(
                        body.last(),
                        Some(CStmt::Break | CStmt::Continue | CStmt::Goto(_) | CStmt::Return(_))
                    ) {
                        body.push(CStmt::Break);
                    }
                    cases.push((idx, body));
                }
                frames.pop();
                seq.push(CStmt::Switch { value, cases });

                if merge == stop || merge == EXIT {
                    break;
                }
                if let Some(exit) = route_stmt(ctx, merge, frames) {
                    seq.push(exit);
                    break;
                }
                if visited.contains(&merge) {
                    ctx.labels.insert(merge);
                    seq.push(CStmt::Goto(merge));
                    break;
                }
                n = merge;
            }
            Term::Cond {
                cond,
                taken,
                fallthru,
            } => {
                let merge = ctx.ipostdom.get(&n).copied().unwrap_or(EXIT);
                let then_seq = branch_seq(ctx, taken, merge, frames, visited);
                let else_seq = branch_seq(ctx, fallthru, merge, frames, visited);

                let (cond, then_seq, else_seq) = if then_seq.is_empty() && !else_seq.is_empty() {
                    (negate(cond), else_seq, then_seq)
                } else {
                    (cond, then_seq, else_seq)
                };
                let both_exit = terminates(&then_seq) && terminates(&else_seq);
                seq.push(CStmt::If {
                    cond,
                    then: then_seq,
                    els: else_seq,
                });

                if merge == stop || merge == EXIT {
                    break;
                }
                if let Some(exit) = route_stmt(ctx, merge, frames) {
                    if !both_exit {
                        seq.push(exit);
                    }
                    break;
                }
                if visited.contains(&merge) {
                    ctx.labels.insert(merge);
                    seq.push(CStmt::Goto(merge));
                    break;
                }
                n = merge;
            }
        }
    }
    seq
}

/// Does control never run off the end of this sequence?
fn terminates(seq: &[CStmt]) -> bool {
    match seq.last() {
        Some(CStmt::Return(_) | CStmt::Break | CStmt::Continue | CStmt::Goto(_)) => true,
        Some(CStmt::If { then, els, .. }) => terminates(then) && terminates(els),
        _ => false,
    }
}

/// Advance along a single successor edge, honoring break/continue routing.
/// Returns Some(next) to keep going in the current region, or None to stop.
fn step(
    ctx: &mut Ctx,
    target: u64,
    stop: u64,
    frames: &[Frame],
    visited: &HashSet<u64>,
    seq: &mut Vec<CStmt>,
) -> Option<u64> {
    if target == stop || target == EXIT {
        return None;
    }
    if let Some(exit) = route_stmt(ctx, target, frames) {
        seq.push(exit);
        return None;
    }
    if visited.contains(&target) {
        ctx.labels.insert(target);
        seq.push(CStmt::Goto(target));
        None
    } else {
        Some(target)
    }
}

/// Structure one branch of an `if` up to the merge point.
fn branch_seq(
    ctx: &mut Ctx,
    target: u64,
    merge: u64,
    frames: &mut Vec<Frame>,
    visited: &mut HashSet<u64>,
) -> Vec<CStmt> {
    // Loop routing takes priority: reaching a loop header/follow from inside is a
    // continue/break even when that node is also the post-dominator merge.
    if let Some(exit) = route_stmt(ctx, target, frames) {
        return vec![exit];
    }
    if target == merge {
        return vec![];
    }
    if visited.contains(&target) {
        ctx.labels.insert(target);
        vec![CStmt::Goto(target)]
    } else {
        structure_region(ctx, target, merge, frames, visited)
    }
}

fn emit_loop(
    ctx: &mut Ctx,
    header: u64,
    follow: u64,
    frames: &mut Vec<Frame>,
    visited: &mut HashSet<u64>,
) -> CStmt {
    let lp = ctx.loops[&header].clone();
    let (hbody, hterm) = block_parts(ctx, header);

    // Header-controlled `while (cond)` when the header is a clean two-way test
    // with one edge inside the loop and one edge to the follow, and the header
    // has no side-effecting statements before the test.
    if hbody.is_empty() {
        if let Term::Cond {
            cond,
            taken,
            fallthru,
        } = &hterm
        {
            let taken_in = lp.body.contains(taken);
            let fall_in = lp.body.contains(fallthru);
            // `while (cond)` exits to whatever follows it, so the header's exit
            // edge must be the loop's follow node.
            let exit = if taken_in { *fallthru } else { *taken };
            if (taken_in ^ fall_in) && exit == follow {
                let (stay_cond, body_entry) = if taken_in {
                    (cond.clone(), *taken)
                } else {
                    (negate(cond.clone()), *fallthru)
                };
                visited.insert(header);
                frames.push(Frame {
                    header,
                    follow,
                    is_switch: false,
                });
                let body = structure_region(ctx, body_entry, header, frames, visited);
                frames.pop();
                return CStmt::While {
                    label: Some(header),
                    cond: Some(stay_cond),
                    body,
                };
            }
        }
    }

    // General `while (1) { header; ...; }` with explicit break/continue.
    visited.insert(header);
    frames.push(Frame {
        header,
        follow,
        is_switch: false,
    });
    let mut body = vec![CStmt::Raw {
        start: header,
        stmts: hbody,
    }];
    match hterm {
        Term::Ret(e) => body.push(CStmt::Return(e)),
        Term::End => {}
        Term::Switch { value, targets } => {
            // A dispatch in the loop header: every case runs inside the loop.
            let mut groups: Vec<(u64, Vec<usize>)> = Vec::new();
            for (i, &t) in targets.iter().enumerate() {
                match groups.iter_mut().find(|(g, _)| *g == t) {
                    Some((_, idx)) => idx.push(i),
                    None => groups.push((t, vec![i])),
                }
            }
            frames.push(Frame {
                header: EXIT,
                follow: EXIT,
                is_switch: true,
            });
            let mut cases = Vec::with_capacity(groups.len());
            for (t, idx) in groups {
                let mut case = branch_seq(ctx, t, header, frames, visited);
                if !matches!(
                    case.last(),
                    Some(CStmt::Break | CStmt::Continue | CStmt::Goto(_) | CStmt::Return(_))
                ) {
                    case.push(CStmt::Continue);
                }
                cases.push((idx, case));
            }
            frames.pop();
            body.push(CStmt::Switch { value, cases });
        }
        Term::Jump(t) | Term::Fall(t) => {
            let mut dummy = Vec::new();
            if let Some(next) = step(ctx, t, header, frames, visited, &mut dummy) {
                body.extend(structure_region(ctx, next, header, frames, visited));
            } else {
                body.extend(dummy);
            }
        }
        Term::Cond {
            cond,
            taken,
            fallthru,
        } => {
            let merge = ctx.ipostdom.get(&header).copied().unwrap_or(EXIT);
            let then_seq = branch_seq(ctx, taken, merge, frames, visited);
            let else_seq = branch_seq(ctx, fallthru, merge, frames, visited);
            let both_exit = terminates(&then_seq) && terminates(&else_seq);
            body.push(CStmt::If {
                cond,
                then: then_seq,
                els: else_seq,
            });
            if merge != EXIT && merge != header {
                if let Some(exit) = route_stmt(ctx, merge, frames) {
                    if !both_exit {
                        body.push(exit);
                    }
                } else if visited.contains(&merge) {
                    ctx.labels.insert(merge);
                    body.push(CStmt::Goto(merge));
                } else {
                    body.extend(structure_region(ctx, merge, header, frames, visited));
                }
            }
        }
    }
    frames.pop();
    CStmt::While {
        label: None,
        cond: None,
        body,
    }
}

fn block_parts(ctx: &Ctx, addr: u64) -> (Vec<Stmt>, Term) {
    let Some(b) = ctx.blocks.get(&addr) else {
        return (vec![], Term::End);
    };
    let mut body: Vec<Stmt> = b.stmts.clone();
    let term = match body.last().cloned() {
        Some(Stmt::Return(e)) => {
            body.pop();
            Term::Ret(e)
        }
        Some(Stmt::Goto(t)) => {
            body.pop();
            Term::Jump(t)
        }
        Some(Stmt::Switch { value, targets }) => {
            body.pop();
            Term::Switch { value, targets }
        }
        Some(Stmt::Branch { cond, target }) => {
            body.pop();
            let fallthru = b.succ.iter().copied().find(|s| *s != target).unwrap_or(EXIT);
            Term::Cond {
                cond,
                taken: target,
                fallthru,
            }
        }
        _ => match b.succ.as_slice() {
            [one] => Term::Fall(*one),
            [] => Term::End,
            _ => Term::Jump(b.succ[0]),
        },
    };
    (body, term)
}

fn negate(e: Expr) -> Expr {
    match e {
        Expr::Bin { op, l, r } if op.is_cmp() => {
            let flipped = match op {
                BinOp::Eq => BinOp::Ne,
                BinOp::Ne => BinOp::Eq,
                BinOp::Slt => BinOp::Sge,
                BinOp::Sge => BinOp::Slt,
                BinOp::Sle => BinOp::Sgt,
                BinOp::Sgt => BinOp::Sle,
                BinOp::Ult => BinOp::Uge,
                BinOp::Uge => BinOp::Ult,
                BinOp::Ule => BinOp::Ugt,
                BinOp::Ugt => BinOp::Ule,
                other => other,
            };
            Expr::Bin { op: flipped, l, r }
        }
        Expr::LNot(inner) => *inner,
        other => Expr::LNot(Box::new(other)),
    }
}

// --- emission ---

fn emit_seq(out: &mut String, seq: &[CStmt], indent: usize, labels: &BTreeSet<u64>) {
    for s in seq {
        emit_cstmt(out, s, indent, labels);
    }
}

fn emit_cstmt(out: &mut String, s: &CStmt, indent: usize, labels: &BTreeSet<u64>) {
    let pad = "    ".repeat(indent);
    match s {
        CStmt::Raw { start, stmts } => {
            if labels.contains(start) {
                let lpad = "    ".repeat(indent.saturating_sub(1));
                let _ = writeln!(out, "{}{}:", lpad, emit::label(*start));
            }
            for st in stmts {
                let _ = writeln!(out, "{}{}", pad, emit::stmt_c(st));
            }
        }
        CStmt::If { cond, then, els } => {
            let _ = writeln!(out, "{}if ({}) {{", pad, emit::expr_c(cond));
            emit_seq(out, then, indent + 1, labels);
            if els.is_empty() {
                let _ = writeln!(out, "{}}}", pad);
            } else {
                let _ = writeln!(out, "{}}} else {{", pad);
                emit_seq(out, els, indent + 1, labels);
                let _ = writeln!(out, "{}}}", pad);
            }
        }
        CStmt::Switch { value, cases } => {
            let _ = writeln!(out, "{}switch ({}) {{", pad, emit::expr_c(value));
            for (idx, body) in cases {
                for i in idx {
                    let _ = writeln!(out, "{}case {}:", pad, i);
                }
                emit_seq(out, body, indent + 1, labels);
            }
            let _ = writeln!(out, "{}}}", pad);
        }
        CStmt::While { label, cond, body } => {
            if let Some(l) = label.filter(|l| labels.contains(l)) {
                let lpad = "    ".repeat(indent.saturating_sub(1));
                let _ = writeln!(out, "{}{}:", lpad, emit::label(l));
            }
            match cond {
                Some(c) => {
                    let _ = writeln!(out, "{}while ({}) {{", pad, emit::expr_c(c));
                }
                None => {
                    let _ = writeln!(out, "{}while (1) {{", pad);
                }
            }
            emit_seq(out, body, indent + 1, labels);
            let _ = writeln!(out, "{}}}", pad);
        }
        CStmt::Goto(t) => {
            let _ = writeln!(out, "{}goto {};", pad, emit::label(*t));
        }
        CStmt::Return(Some(e)) => {
            let _ = writeln!(out, "{}return {};", pad, emit::expr_c(e));
        }
        CStmt::Return(None) => {
            let _ = writeln!(out, "{}return;", pad);
        }
        CStmt::Break => {
            let _ = writeln!(out, "{}break;", pad);
        }
        CStmt::Continue => {
            let _ = writeln!(out, "{}continue;", pad);
        }
    }
}
