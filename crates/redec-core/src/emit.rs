//! Pseudo-C emitter. This first pass produces correct *goto-form* pseudo-C: every
//! block that is a branch target gets a label, and control flow is expressed with
//! `if (cond) goto L;`. A later structuring pass can fold the common shapes into
//! if/else/while; goto-form is always valid as a fallback.

use crate::ir::{stack_name, Expr, Stmt};
use crate::lift::{LiftedBlock, LiftedFunction};
use crate::types::TypeInfo;
use std::collections::BTreeSet;
use std::fmt::Write;

/// Where control goes when a block runs off its last statement, if anywhere.
fn fallthrough(b: &LiftedBlock) -> Option<u64> {
    match b.stmts.last() {
        Some(Stmt::Goto(_) | Stmt::Return(_) | Stmt::Switch { .. }) => None,
        Some(Stmt::Branch { target, .. }) => b.succ.iter().copied().find(|s| s != target),
        _ => b.succ.first().copied(),
    }
}

pub fn pseudo_c(name: &str, func: &LiftedFunction, tinfo: &TypeInfo) -> String {
    let order: Vec<u64> = func.blocks.iter().map(|b| b.start).collect();

    // Which block addresses are jumped to -> need a label.
    let mut labeled: BTreeSet<u64> = BTreeSet::new();
    for (i, b) in func.blocks.iter().enumerate() {
        for s in &b.stmts {
            match s {
                Stmt::Branch { target, .. } | Stmt::Goto(target) => {
                    labeled.insert(*target);
                }
                Stmt::Switch { targets, .. } => labeled.extend(targets.iter().copied()),
                _ => {}
            }
        }
        // Blocks are in address order, so a fallthrough may need a real jump.
        if let Some(t) = fallthrough(b) {
            if order.get(i + 1) != Some(&t) {
                labeled.insert(t);
            }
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

    for (i, b) in func.blocks.iter().enumerate() {
        let next = order.get(i + 1).copied();
        if labeled.contains(&b.start) {
            let _ = writeln!(out, "{}:", label(b.start));
        }
        for s in &b.stmts {
            match s {
                Stmt::Goto(t) if Some(*t) == next => { /* fall through */ }
                _ => {
                    let _ = writeln!(out, "    {}", stmt_c(s));
                }
            }
        }
        if let Some(t) = fallthrough(b) {
            if Some(t) != next {
                let _ = writeln!(out, "    goto {};", label(t));
            }
        }
    }

    let _ = writeln!(out, "}}");
    out
}

pub fn label(va: u64) -> String {
    format!("L_{:x}", va)
}

pub fn stmt_c(s: &Stmt) -> String {
    match s {
        Stmt::Assign { dst, src } => format!("{} = {};", expr_c(dst), expr_c(src)),
        Stmt::Store {
            addr: Expr::StackAddr(o),
            src,
            ..
        } => format!("{} = {};", stack_name(*o), expr_c(src)),
        Stmt::Store { addr, size, src } => {
            format!("*({}*)({}) = {};", ctype(*size), expr_c(addr), expr_c(src))
        }
        Stmt::Call {
            name,
            ret,
            target,
            args,
            ..
        } => {
            let callee = match name {
                Some(n) => n.clone(),
                None => match target {
                    Expr::Imm(v) => format!("sub_{:x}", *v as u64),
                    other => expr_c(other),
                },
            };
            let arglist = args.iter().map(expr_c).collect::<Vec<_>>().join(", ");
            match ret {
                Some(r) => format!("{} = {}({});", expr_c(r), callee, arglist),
                None => format!("{}({});", callee, arglist),
            }
        }
        Stmt::Branch { cond, target } => {
            format!("if ({}) goto {};", expr_c(cond), label(*target))
        }
        Stmt::Goto(t) => format!("goto {};", label(*t)),
        Stmt::Switch { value, targets } => {
            let cases: Vec<String> = targets
                .iter()
                .enumerate()
                .map(|(i, t)| format!("case {}: goto {};", i, label(*t)))
                .collect();
            format!("switch ({}) {{ {} }}", expr_c(value), cases.join(" "))
        }
        Stmt::Return(Some(e)) => format!("return {};", expr_c(e)),
        Stmt::Return(None) => "return;".to_string(),
        Stmt::Asm { va, text, .. } => format!("/* {:x}: {} */", va, text),
        Stmt::Nop => ";".to_string(),
    }
}

pub fn expr_c(e: &Expr) -> String {
    match e {
        Expr::Reg(r) => r.clone(),
        Expr::Imm(v) => imm_c(*v),
        Expr::Str(s) => format!("\"{}\"", escape_str(s)),
        Expr::Sym(n) => n.clone(),
        Expr::StackAddr(o) => format!("&{}", stack_name(*o)),
        Expr::Mem { addr, size } => match addr.as_ref() {
            // A load from a named global reads as the global itself.
            Expr::Sym(n) => n.clone(),
            Expr::StackAddr(o) => stack_name(*o),
            _ => format!("*({}*)({})", ctype(*size), expr_c(addr)),
        },
        Expr::Bin { op, l, r } => format!("({} {} {})", expr_c(l), op.c_op(), expr_c(r)),
        Expr::Un { op, e } => {
            let sym = match op {
                crate::ir::UnOp::Neg => "-",
                crate::ir::UnOp::Not => "~",
            };
            format!("{}({})", sym, expr_c(e))
        }
        Expr::LNot(e) => format!("!({})", expr_c(e)),
        Expr::Field { base, field } => format!("{}->{}", expr_c(base), field),
        Expr::Ternary { cond, a, b } => {
            format!("({} ? {} : {})", expr_c(cond), expr_c(a), expr_c(b))
        }
        Expr::Call { target, name } => match name {
            Some(n) => format!("{}()", n),
            None => format!("{}()", expr_c(target)),
        },
        Expr::Raw(s) => s.clone(),
    }
}

fn imm_c(v: i64) -> String {
    if v.abs() < 256 {
        format!("{}", v)
    } else if v < 0 {
        format!("-0x{:x}", v.unsigned_abs())
    } else {
        format!("0x{:x}", v)
    }
}

fn escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars().take(120) {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

fn ctype(size: u8) -> &'static str {
    match size {
        1 => "uint8_t",
        2 => "uint16_t",
        4 => "uint32_t",
        8 => "uint64_t",
        16 => "__m128",
        _ => "void",
    }
}
