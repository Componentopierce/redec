//! Light type recovery. Infers a type per register-variable from how it is used
//! (dereferenced => pointer, signed/unsigned compares => signedness, xmm / float
//! ops => float, assigned a string => char*), detects parameters and the return
//! type from the x64 convention, and canonicalizes sub-registers to one variable.

use crate::dataflow::{canon, is_partial_reg};
use crate::ir::{stack_name, BinOp, Expr, Stmt};
use crate::lift::LiftedFunction;
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Clone, PartialEq, Debug)]
pub enum Ty {
    Int(u8),
    Uint(u8),
    Float(u8),
    Ptr,
    Str,
    Void,
    /// Pointer to a recovered struct.
    StructPtr(String),
}

impl Ty {
    pub fn c(&self) -> String {
        match self {
            Ty::Int(n) => format!("int{}_t", n * 8),
            Ty::Uint(n) => format!("uint{}_t", n * 8),
            Ty::Float(4) => "float".into(),
            Ty::Float(_) => "double".into(),
            Ty::Ptr => "void *".into(),
            Ty::Str => "char *".into(),
            Ty::Void => "void".into(),
            Ty::StructPtr(s) => format!("struct {} *", s),
        }
    }

    /// A plain scalar type for a field of the given size in bytes.
    fn scalar_for(size: u8) -> Ty {
        match size {
            1 => Ty::Uint(1),
            2 => Ty::Uint(2),
            4 => Ty::Uint(4),
            _ => Ty::Uint(8),
        }
    }
}

#[derive(Clone)]
pub struct StructDef {
    pub name: String,
    /// (offset, field type), sorted by offset.
    pub fields: Vec<(i64, Ty)>,
}

pub struct TypeInfo {
    pub ret: Ty,
    pub params: Vec<(String, Ty)>,
    pub locals: Vec<(String, Ty)>,
    pub var_ty: HashMap<String, Ty>,
    pub structs: Vec<StructDef>,
}

impl TypeInfo {
    /// Recovered struct definitions, emitted before the function.
    pub fn struct_defs(&self) -> String {
        let mut s = String::new();
        for sd in &self.structs {
            s.push_str(&format!("struct {} {{\n", sd.name));
            for (off, ty) in &sd.fields {
                s.push_str(&format!("    {} {};  // +0x{:x}\n", ty.c(), field_name(*off), off));
            }
            s.push_str("};\n\n");
        }
        s
    }

    /// `int64_t name(char *rcx, int32_t rdx)`
    pub fn signature(&self, name: &str) -> String {
        let params = self
            .params
            .iter()
            .map(|(n, t)| format!("{} {}", t.c(), n))
            .collect::<Vec<_>>()
            .join(", ");
        format!("{} {}({})", self.ret.c(), name, params)
    }

    /// Local variable declarations, one per line, each prefixed with `indent`.
    pub fn decl_block(&self, indent: &str) -> String {
        let mut s = String::new();
        for (n, t) in &self.locals {
            s.push_str(&format!("{}{} {};\n", indent, t.c(), n));
        }
        s
    }
}

/// Infer types and parameters, then canonicalize register names in place.
pub fn analyze(func: &mut LiftedFunction) -> TypeInfo {
    let mut ev: HashMap<String, Evidence> = HashMap::new();

    for b in &func.blocks {
        for s in &b.stmts {
            collect_stmt(s, &mut ev);
        }
    }

    // Synthesize structs for pointers accessed at structured offsets.
    let mut var_ty: HashMap<String, Ty> = HashMap::new();
    let mut structs: Vec<StructDef> = Vec::new();
    let mut struct_regs: BTreeSet<String> = BTreeSet::new();
    for (reg, e) in &ev {
        let structy = !e.string
            && !e.float
            && (e.fields.len() >= 2 || e.fields.keys().any(|&o| o != 0));
        if structy {
            let sname = format!("{}_t", reg);
            let fields = e
                .fields
                .iter()
                .map(|(off, sz)| (*off, Ty::scalar_for(*sz)))
                .collect();
            structs.push(StructDef {
                name: sname.clone(),
                fields,
            });
            struct_regs.insert(reg.clone());
            var_ty.insert(reg.clone(), Ty::StructPtr(sname));
        } else {
            var_ty.insert(reg.clone(), e.resolve());
        }
    }
    structs.sort_by(|a, b| a.name.cmp(&b.name));

    // Rewrite clean field accesses to base->field_off.
    for b in &mut func.blocks {
        for s in &mut b.stmts {
            rewrite_fields(s, &struct_regs);
        }
    }

    // Parameters: convention registers live at entry (from dataflow).
    let params: Vec<(String, Ty)> = func
        .params
        .iter()
        .map(|r| {
            let fallback = if r.starts_with("xmm") {
                Ty::Float(4)
            } else {
                Ty::Int(8)
            };
            (r.clone(), var_ty.get(r).cloned().unwrap_or(fallback))
        })
        .collect();
    let param_names: BTreeSet<String> = params.iter().map(|(n, _)| n.clone()).collect();

    let returns_value = func
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .any(|s| matches!(s, Stmt::Return(Some(_))));
    let ret = if returns_value {
        var_ty.get("rax").cloned().unwrap_or(Ty::Int(8))
    } else {
        Ty::Void
    };

    // Locals: everything else used, except the stack pointer and the params.
    let mut locals = Vec::new();
    let mut seen = BTreeSet::new();
    for b in &func.blocks {
        for s in &b.stmts {
            for u in stmt_uses(s).into_iter().chain(stmt_def(s)) {
                if u == "rsp" || param_names.contains(&u) || !seen.insert(u.clone()) {
                    continue;
                }
                let ty = var_ty.get(&u).cloned().unwrap_or(Ty::Int(8));
                locals.push((u, ty));
            }
        }
    }

    // Stack slots, declared at the widest size they are accessed with.
    let mut slots: BTreeMap<i64, u8> = BTreeMap::new();
    for b in &func.blocks {
        for s in &b.stmts {
            stmt_slots(s, &mut slots);
        }
    }
    for (off, size) in slots {
        locals.push((stack_name(off), Ty::scalar_for(size)));
    }

    // Canonicalize register names in the IR for consistent output.
    for b in &mut func.blocks {
        for s in &mut b.stmts {
            rename_stmt(s);
        }
    }

    TypeInfo {
        ret,
        params,
        locals,
        var_ty,
        structs,
    }
}

/// Record every stack slot a statement touches, with its access size.
fn stmt_slots(s: &Stmt, out: &mut BTreeMap<i64, u8>) {
    let mut note = |o: i64, size: u8| {
        let e = out.entry(o).or_insert(size);
        *e = (*e).max(size);
    };
    fn walk(e: &Expr, note: &mut dyn FnMut(i64, u8)) {
        match e {
            Expr::StackAddr(o) => note(*o, 8),
            Expr::Mem { addr, size } => match addr.as_ref() {
                Expr::StackAddr(o) => note(*o, *size),
                other => walk(other, note),
            },
            Expr::Bin { l, r, .. } => {
                walk(l, note);
                walk(r, note);
            }
            Expr::Un { e, .. } | Expr::LNot(e) => walk(e, note),
            Expr::Field { base, .. } => walk(base, note),
            Expr::Ternary { cond, a, b } => {
                walk(cond, note);
                walk(a, note);
                walk(b, note);
            }
            _ => {}
        }
    }
    match s {
        Stmt::Assign { dst, src } => {
            walk(dst, &mut note);
            walk(src, &mut note);
        }
        Stmt::Store { addr, size, src } => {
            match addr {
                Expr::StackAddr(o) => note(*o, *size),
                other => walk(other, &mut note),
            }
            walk(src, &mut note);
        }
        Stmt::Call { target, args, .. } => {
            walk(target, &mut note);
            args.iter().for_each(|a| walk(a, &mut note));
        }
        Stmt::Branch { cond, .. } => walk(cond, &mut note),
        Stmt::Switch { value, .. } => walk(value, &mut note),
        Stmt::Return(Some(e)) => walk(e, &mut note),
        _ => {}
    }
}

pub(crate) fn field_name(off: i64) -> String {
    if off < 0 {
        format!("field_m{:x}", -off)
    } else {
        format!("field_{:x}", off)
    }
}

/// Replace `*(T*)(reg + const)` with `reg->field_off` for struct-typed registers.
fn rewrite_fields(s: &mut Stmt, struct_regs: &BTreeSet<String>) {
    match s {
        Stmt::Assign { dst, src } => {
            rewrite_fields_expr(dst, struct_regs);
            rewrite_fields_expr(src, struct_regs);
        }
        Stmt::Store { .. } => {
            // Store carries addr/size separately; handled via the dst path when the
            // store target is a field (see below).
            rewrite_store(s, struct_regs);
        }
        Stmt::Call {
            target, args, ret, ..
        } => {
            rewrite_fields_expr(target, struct_regs);
            if let Some(r) = ret {
                rewrite_fields_expr(r, struct_regs);
            }
            for a in args {
                rewrite_fields_expr(a, struct_regs);
            }
        }
        Stmt::Branch { cond, .. } => rewrite_fields_expr(cond, struct_regs),
        Stmt::Switch { value, .. } => rewrite_fields_expr(value, struct_regs),
        Stmt::Return(Some(e)) => rewrite_fields_expr(e, struct_regs),
        _ => {}
    }
}

/// A store whose address is a struct field becomes `reg->field = src`.
fn rewrite_store(s: &mut Stmt, struct_regs: &BTreeSet<String>) {
    if let Stmt::Store { addr, src, .. } = s {
        rewrite_fields_expr(src, struct_regs);
        if let Some((base, off)) = field_access(addr) {
            if struct_regs.contains(&canon_name(base)) {
                let field = Expr::Field {
                    base: Box::new(Expr::Reg(base.to_string())),
                    field: field_name(off),
                };
                *s = Stmt::Assign {
                    dst: field,
                    src: src.clone(),
                };
                return;
            }
        }
        rewrite_fields_expr(addr, struct_regs);
    }
}

fn rewrite_fields_expr(e: &mut Expr, struct_regs: &BTreeSet<String>) {
    // Replace a matching Mem node in place.
    if let Expr::Mem { addr, .. } = e {
        if let Some((base, off)) = field_access(addr) {
            if struct_regs.contains(&canon_name(base)) {
                *e = Expr::Field {
                    base: Box::new(Expr::Reg(base.to_string())),
                    field: field_name(off),
                };
                return;
            }
        }
    }
    // Otherwise recurse.
    match e {
        Expr::Mem { addr, .. } => rewrite_fields_expr(addr, struct_regs),
        Expr::Bin { l, r, .. } => {
            rewrite_fields_expr(l, struct_regs);
            rewrite_fields_expr(r, struct_regs);
        }
        Expr::Un { e, .. } | Expr::LNot(e) => rewrite_fields_expr(e, struct_regs),
        Expr::Field { base, .. } => rewrite_fields_expr(base, struct_regs),
        Expr::Ternary { cond, a, b } => {
            rewrite_fields_expr(cond, struct_regs);
            rewrite_fields_expr(a, struct_regs);
            rewrite_fields_expr(b, struct_regs);
        }
        _ => {}
    }
}

#[derive(Default)]
struct Evidence {
    ptr: bool,
    float: bool,
    string: bool,
    signed: Option<bool>,
    width: u8,
    /// Constant-offset field accesses: offset -> access size. Populated when the
    /// register is the base of a `*(T*)(reg + const)` memory access.
    fields: std::collections::BTreeMap<i64, u8>,
}

impl Evidence {
    fn resolve(&self) -> Ty {
        if self.string {
            Ty::Str
        } else if self.float {
            Ty::Float(4)
        } else if self.ptr {
            Ty::Ptr
        } else {
            let w = if self.width == 0 { 8 } else { self.width };
            match self.signed {
                Some(false) => Ty::Uint(w),
                _ => Ty::Int(w),
            }
        }
    }
}

fn note(ev: &mut HashMap<String, Evidence>, reg: &str, f: impl FnOnce(&mut Evidence)) {
    let e = ev.entry(canon_name(reg)).or_default();
    let w = reg_width(reg);
    if w > e.width {
        e.width = w;
    }
    if reg.starts_with("xmm") {
        e.float = true;
    }
    f(e);
}

fn collect_stmt(s: &Stmt, ev: &mut HashMap<String, Evidence>) {
    match s {
        Stmt::Assign { dst, src } => {
            if let Expr::Reg(r) = dst {
                if matches!(src, Expr::Str(_)) {
                    note(ev, r, |e| e.string = true);
                }
            }
            collect_expr(dst, ev);
            collect_expr(src, ev);
        }
        Stmt::Store { addr, src, size } => {
            if let Some((base, off)) = field_access(addr) {
                let sz = *size;
                note(ev, base, |e| {
                    e.ptr = true;
                    e.fields.entry(off).or_insert(sz);
                });
            } else {
                mark_ptr_base(addr, ev);
                collect_expr(addr, ev);
            }
            collect_expr(src, ev);
        }
        Stmt::Call { target, args, .. } => {
            collect_expr(target, ev);
            for a in args {
                collect_expr(a, ev);
            }
        }
        Stmt::Branch { cond, .. } => collect_expr(cond, ev),
        Stmt::Switch { value, .. } => collect_expr(value, ev),
        Stmt::Return(Some(e)) => collect_expr(e, ev),
        _ => {}
    }
}

fn collect_expr(e: &Expr, ev: &mut HashMap<String, Evidence>) {
    match e {
        Expr::Reg(r) => {
            note(ev, r, |_| {});
        }
        Expr::Mem { addr, size } => {
            if let Some((base, off)) = field_access(addr) {
                let sz = *size;
                note(ev, base, |e| {
                    e.ptr = true;
                    e.fields.entry(off).or_insert(sz);
                });
            } else {
                mark_ptr_base(addr, ev);
            }
            collect_expr(addr, ev);
        }
        Expr::Bin { op, l, r } => {
            if op.is_cmp() {
                let signed = matches!(
                    op,
                    BinOp::Slt | BinOp::Sle | BinOp::Sgt | BinOp::Sge
                );
                let unsigned = matches!(
                    op,
                    BinOp::Ult | BinOp::Ule | BinOp::Ugt | BinOp::Uge
                );
                if signed || unsigned {
                    for side in [l.as_ref(), r.as_ref()] {
                        if let Expr::Reg(rr) = side {
                            note(ev, rr, |e| {
                                if e.signed.is_none() {
                                    e.signed = Some(signed);
                                }
                            });
                        }
                    }
                }
            }
            collect_expr(l, ev);
            collect_expr(r, ev);
        }
        Expr::Un { e, .. } | Expr::LNot(e) => collect_expr(e, ev),
        Expr::Field { base, .. } => collect_expr(base, ev),
        Expr::Ternary { cond, a, b } => {
            collect_expr(cond, ev);
            collect_expr(a, ev);
            collect_expr(b, ev);
        }
        _ => {}
    }
}

/// The base register of an address expression is a pointer.
fn mark_ptr_base(addr: &Expr, ev: &mut HashMap<String, Evidence>) {
    if let Some(r) = base_reg(addr) {
        note(ev, r, |e| e.ptr = true);
    }
}

fn base_reg(e: &Expr) -> Option<&str> {
    match e {
        Expr::Reg(r) => Some(r),
        Expr::Bin { l, r, .. } => base_reg(l).or_else(|| base_reg(r)),
        _ => None,
    }
}

/// A clean `reg` or `reg + const` address: returns (base register, offset).
/// Anything with an index or nested arithmetic is not a struct field.
fn field_access(addr: &Expr) -> Option<(&str, i64)> {
    match addr {
        Expr::Reg(r) => Some((r, 0)),
        Expr::Bin {
            op: BinOp::Add,
            l,
            r,
        } => match (l.as_ref(), r.as_ref()) {
            (Expr::Reg(reg), Expr::Imm(off)) => Some((reg, *off)),
            (Expr::Imm(off), Expr::Reg(reg)) => Some((reg, *off)),
            _ => None,
        },
        _ => None,
    }
}

// --- name canonicalization ---

fn canon_name(r: &str) -> String {
    let c = canon(r);
    if c == "?" {
        r.to_string()
    } else {
        c.to_string()
    }
}

fn rename_stmt(s: &mut Stmt) {
    match s {
        Stmt::Assign { dst, src } => {
            rename_expr(dst);
            rename_expr(src);
        }
        Stmt::Store { addr, src, .. } => {
            rename_expr(addr);
            rename_expr(src);
        }
        Stmt::Call { target, args, ret, .. } => {
            rename_expr(target);
            if let Some(r) = ret {
                rename_expr(r);
            }
            for a in args {
                rename_expr(a);
            }
        }
        Stmt::Branch { cond, .. } => rename_expr(cond),
        Stmt::Switch { value, .. } => rename_expr(value),
        Stmt::Return(Some(e)) => rename_expr(e),
        _ => {}
    }
}

fn rename_expr(e: &mut Expr) {
    match e {
        // 8/16-bit names stay: they are not the whole register.
        Expr::Reg(r) if !is_partial_reg(r) => *r = canon_name(r),
        Expr::Mem { addr, .. } => rename_expr(addr),
        Expr::Bin { l, r, .. } => {
            rename_expr(l);
            rename_expr(r);
        }
        Expr::Un { e, .. } | Expr::LNot(e) => rename_expr(e),
        Expr::Field { base, .. } => rename_expr(base),
        Expr::Ternary { cond, a, b } => {
            rename_expr(cond);
            rename_expr(a);
            rename_expr(b);
        }
        _ => {}
    }
}

fn reg_width(r: &str) -> u8 {
    if r.starts_with("xmm") {
        return 4;
    }
    match r {
        "al" | "bl" | "cl" | "dl" | "ah" | "bh" | "ch" | "dh" | "sil" | "dil" | "bpl" | "spl" => 1,
        "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp" => 2,
        _ if r.starts_with('r') && r.ends_with('d') => 4,
        _ if r.starts_with('r') && r.ends_with('w') => 2,
        _ if r.starts_with('r') && (r.ends_with('b') || r.ends_with('l')) => 1,
        _ if r.starts_with('e') => 4,
        _ => 8,
    }
}

// --- statement use/def (canonical) ---

fn stmt_def(s: &Stmt) -> Option<String> {
    match s {
        Stmt::Assign {
            dst: Expr::Reg(r), ..
        } => Some(canon_name(r)),
        Stmt::Call {
            ret: Some(Expr::Reg(r)),
            ..
        } => Some(canon_name(r)),
        _ => None,
    }
}

fn stmt_uses(s: &Stmt) -> Vec<String> {
    let mut out = Vec::new();
    let go = |e: &Expr, out: &mut Vec<String>| collect_reg_names(e, out);
    match s {
        Stmt::Assign { dst, src } => {
            match dst {
                Expr::Mem { addr, .. } => go(addr, &mut out),
                Expr::Field { base, .. } => go(base, &mut out),
                _ => {}
            }
            go(src, &mut out);
        }
        Stmt::Store { addr, src, .. } => {
            go(addr, &mut out);
            go(src, &mut out);
        }
        Stmt::Call { target, args, .. } => {
            go(target, &mut out);
            for a in args {
                go(a, &mut out);
            }
        }
        Stmt::Branch { cond, .. } => go(cond, &mut out),
        Stmt::Switch { value, .. } => go(value, &mut out),
        Stmt::Return(Some(e)) => go(e, &mut out),
        _ => {}
    }
    out
}

fn collect_reg_names(e: &Expr, out: &mut Vec<String>) {
    match e {
        Expr::Reg(r) => out.push(canon_name(r)),
        Expr::Mem { addr, .. } => collect_reg_names(addr, out),
        Expr::Bin { l, r, .. } => {
            collect_reg_names(l, out);
            collect_reg_names(r, out);
        }
        Expr::Un { e, .. } | Expr::LNot(e) => collect_reg_names(e, out),
        Expr::Field { base, .. } => collect_reg_names(base, out),
        Expr::Ternary { cond, a, b } => {
            collect_reg_names(cond, out);
            collect_reg_names(a, out);
            collect_reg_names(b, out);
        }
        _ => {}
    }
}
