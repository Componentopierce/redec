//! `redec dump`: lay a whole binary out on disk for reading and modding. One
//! structured-C, goto-form pseudo-C, and disassembly file per function, the same
//! text as single greppable files, and tab-separated indexes of functions,
//! calls, strings, and imports.

use anyhow::{anyhow, Context, Result};
use rayon::prelude::*;
use redec_core::{cfg, Function, Program};
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

const HEADER_LIST_CAP: usize = 24;
const HEADER_STRING_CAP: usize = 16;

/// Read `address name` pairs, one per line. `#` starts a comment.
fn read_names(path: &Path) -> Result<Vec<(u64, String)>> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(addr), Some(name)) = (parts.next(), parts.next()) else {
            return Err(anyhow!("{}:{}: expected `address name`", path.display(), n + 1));
        };
        let hex = addr.trim_start_matches("0x").trim_start_matches("0X");
        let va = u64::from_str_radix(hex, 16)
            .map_err(|_| anyhow!("{}:{}: bad address {addr}", path.display(), n + 1))?;
        out.push((va, name.to_string()));
    }
    Ok(out)
}

fn file_stem(va: u64, name: &str) -> String {
    if name == format!("sub_{va:x}") {
        return name.to_string();
    }
    let clean: String = name
        .chars()
        .take(80)
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect();
    format!("{va:x}_{clean}")
}

/// Sub-directory for a function, so no folder holds tens of thousands of files.
fn shard(va: u64) -> String {
    format!("{:x}", va >> 16)
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn short(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(n).collect();
        t.push_str("...");
        t
    }
}

struct Indexes {
    callers: HashMap<u64, BTreeSet<u64>>,
    callees: HashMap<u64, BTreeSet<u64>>,
    /// function -> string addresses it references
    strings: HashMap<u64, BTreeSet<u64>>,
    /// (string, reference site, function)
    string_refs: Vec<(u64, u64, u64)>,
}

/// One pass over the xref table instead of one scan per function.
fn build_indexes(p: &Program) -> Indexes {
    let mut ix = Indexes {
        callers: HashMap::new(),
        callees: HashMap::new(),
        strings: HashMap::new(),
        string_refs: Vec::new(),
    };
    for i in 0..p.xref.src.len() {
        let (src, dst, kind) = (p.xref.src[i], p.xref.dst[i], p.xref.kind[i]);
        if kind == 2 {
            if let Some(f) = p.containing(src) {
                ix.callees.entry(f).or_default().insert(dst);
                ix.callers.entry(dst).or_default().insert(f);
            }
        } else if kind == 0 && p.strings.get(dst).is_some() {
            let f = p.containing(src).unwrap_or(0);
            ix.string_refs.push((dst, src, f));
            if f != 0 {
                ix.strings.entry(f).or_default().insert(dst);
            }
        }
    }
    ix.string_refs.sort_unstable();
    ix
}

struct Row {
    va: u64,
    line: String,
    structured: String,
    pseudo: String,
}

fn header(p: &Program, f: &Function, ix: &Indexes, blocks: usize, insns: usize, size: u64) -> String {
    let mut h = format!(
        "// {} @ {:#x}  ({} blocks, {} insns, {} bytes)\n",
        p.name_of(f.va),
        f.va,
        blocks,
        insns,
        size
    );
    let mut list = |label: &str, set: Option<&BTreeSet<u64>>| {
        let Some(set) = set.filter(|s| !s.is_empty()) else { return };
        let names: Vec<String> = set.iter().take(HEADER_LIST_CAP).map(|&a| p.name_of(a)).collect();
        let more = set.len().saturating_sub(HEADER_LIST_CAP);
        let _ = write!(h, "// {label} ({}): {}", set.len(), names.join(", "));
        if more > 0 {
            let _ = write!(h, ", +{more} more");
        }
        h.push('\n');
    };
    list("callers", ix.callers.get(&f.va));
    list("calls", ix.callees.get(&f.va));
    if let Some(set) = ix.strings.get(&f.va) {
        for &s in set.iter().take(HEADER_STRING_CAP) {
            if let Some(text) = p.strings.get(s) {
                let _ = writeln!(h, "// string {s:#x}: \"{}\"", escape(&short(text, 100)));
            }
        }
        if set.len() > HEADER_STRING_CAP {
            let _ = writeln!(h, "// +{} more strings", set.len() - HEADER_STRING_CAP);
        }
    }
    h
}

pub fn dump(binary: &PathBuf, out: &PathBuf, names: Option<PathBuf>) -> Result<()> {
    let t0 = Instant::now();
    let mut p = Program::load(binary)?;
    let mut applied = 0usize;
    if let Some(path) = &names {
        for (va, name) in read_names(path)? {
            p.names.insert(va, name);
            applied += 1;
        }
    }
    let p = p;
    let ix = build_indexes(&p);
    let load_s = t0.elapsed().as_secs_f64();

    for dir in ["structured", "pseudo", "disasm"] {
        let shards: BTreeSet<String> = p.funcs.iter().map(|f| shard(f.va)).collect();
        for s in shards {
            std::fs::create_dir_all(out.join(dir).join(s))?;
        }
    }

    let t1 = Instant::now();
    let dis = redec_core::default_backend(p.bin.arch);
    let rows: Vec<Result<Row>> = p
        .funcs
        .par_iter()
        .map(|f| {
            let d = p.decompile(f);
            let blocks = d.cfg.blocks.len();
            let insns = d.cfg.instruction_count();
            let size: u64 = if f.chunks.is_empty() {
                f.end.saturating_sub(f.va)
            } else {
                f.chunks.iter().map(|&(a, b)| b.saturating_sub(a)).sum()
            };
            let name = p.name_of(f.va);
            let head = header(&p, f, &ix, blocks, insns, size);
            let structured = format!("{head}{}", d.structured_c);
            let pseudo = format!("{head}{}", d.pseudo_c);

            let graph = cfg::build(&p.bin, dis.as_ref(), f);
            let mut asm = head.replace("// ", "; ");
            let mut ordered: Vec<_> = graph.blocks.iter().filter(|b| !b.insns.is_empty()).collect();
            ordered.sort_by_key(|b| b.start);
            for b in ordered {
                let _ = writeln!(asm, "\nloc_{:x}:", b.start);
                for ins in &b.insns {
                    let _ = write!(asm, "  {:012x}  {}", ins.va, ins.text);
                    if let Some(t) = ins.target.filter(|t| p.names.contains_key(t)) {
                        let _ = write!(asm, "    ; {}", p.name_of(t));
                    }
                    if let Some(m) = ins.mem_ref {
                        if let Some(text) = p.strings.get(m) {
                            let _ = write!(asm, "    ; \"{}\"", escape(&short(text, 80)));
                        } else if let Some(n) = p.names.get(&m) {
                            let _ = write!(asm, "    ; {n}");
                        }
                    }
                    asm.push('\n');
                }
            }

            let rel = format!("{}/{}", shard(f.va), file_stem(f.va, &name));
            std::fs::write(out.join("structured").join(format!("{rel}.c")), &structured)?;
            std::fs::write(out.join("pseudo").join(format!("{rel}.c")), &pseudo)?;
            std::fs::write(out.join("disasm").join(format!("{rel}.asm")), &asm)?;

            let count = |m: &HashMap<u64, BTreeSet<u64>>| m.get(&f.va).map_or(0, BTreeSet::len);
            let line = format!(
                "{:x}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                f.va,
                size,
                blocks,
                insns,
                count(&ix.callers),
                count(&ix.callees),
                count(&ix.strings),
                d.limitations.len(),
                name,
                rel,
                d.signature
            );
            Ok(Row {
                va: f.va,
                line,
                structured,
                pseudo,
            })
        })
        .collect();
    let mut rows = rows.into_iter().collect::<Result<Vec<Row>>>()?;
    rows.sort_by_key(|r| r.va);
    let decomp_s = t1.elapsed().as_secs_f64();

    let write_all = |name: &str, pick: fn(&Row) -> &str| -> Result<u64> {
        let mut w = std::io::BufWriter::new(std::fs::File::create(out.join(name))?);
        let mut bytes = 0u64;
        for r in &rows {
            let text = pick(r);
            w.write_all(text.as_bytes())?;
            w.write_all(b"\n")?;
            bytes += text.len() as u64 + 1;
        }
        w.flush()?;
        Ok(bytes)
    };
    let structured_bytes = write_all("all_structured.c", |r| &r.structured)?;
    let pseudo_bytes = write_all("all_pseudo.c", |r| &r.pseudo)?;

    let mut functions =
        String::from("va\tsize\tblocks\tinsns\tcallers\tcalls\tstrings\tnotes\tname\tfile\tsignature\n");
    for r in &rows {
        functions.push_str(&r.line);
    }
    std::fs::write(out.join("functions.tsv"), functions)?;

    let mut calls = String::from("caller_va\tcaller\tcallee_va\tcallee\n");
    let mut edges = 0usize;
    let mut callers: Vec<_> = ix.callees.iter().collect();
    callers.sort_by_key(|(va, _)| **va);
    for (from, set) in callers {
        for to in set {
            let _ = writeln!(calls, "{from:x}\t{}\t{to:x}\t{}", p.name_of(*from), p.name_of(*to));
            edges += 1;
        }
    }
    std::fs::write(out.join("calls.tsv"), calls)?;

    let mut refcount: HashMap<u64, usize> = HashMap::new();
    for &(s, _, _) in &ix.string_refs {
        *refcount.entry(s).or_default() += 1;
    }
    let mut strings = String::from("va\trefs\twide\ttext\n");
    for e in p.strings.iter() {
        let _ = writeln!(
            strings,
            "{:x}\t{}\t{}\t{}",
            e.va,
            refcount.get(&e.va).copied().unwrap_or(0),
            e.wide as u8,
            escape(&e.text)
        );
    }
    std::fs::write(out.join("strings.tsv"), strings)?;

    let mut string_refs = String::from("string_va\tref_va\tfunction_va\tfunction\ttext\n");
    for &(s, site, f) in &ix.string_refs {
        let func = if f == 0 { String::from("-") } else { p.name_of(f) };
        let text = p.strings.get(s).unwrap_or("");
        let _ = writeln!(string_refs, "{s:x}\t{site:x}\t{f:x}\t{func}\t{}", escape(&short(text, 200)));
    }
    std::fs::write(out.join("string_refs.tsv"), string_refs)?;

    let mut imports = String::from("iat_va\tmodule\tname\tcall_sites\n");
    for imp in &p.bin.imports {
        let name = imp
            .display_name()
            .unwrap_or_else(|| format!("#{}", imp.ordinal.unwrap_or(0)));
        let _ = writeln!(
            imports,
            "{:x}\t{}\t{}\t{}",
            imp.iat_va,
            imp.module,
            name,
            p.xref.ref_count(imp.iat_va)
        );
    }
    std::fs::write(out.join("imports.tsv"), imports)?;

    let mut info = String::new();
    let _ = writeln!(info, "file        {}", binary.display());
    let _ = writeln!(info, "arch        {}", p.bin.arch.as_str());
    let _ = writeln!(info, "image base  {:#x}", p.bin.image_base);
    let _ = writeln!(info, "entry       {:#x}", p.bin.entry);
    let _ = writeln!(info, "functions   {}", p.funcs.len());
    let _ = writeln!(info, "strings     {}", p.strings.len());
    let _ = writeln!(info, "imports     {}", p.bin.imports.len());
    let _ = writeln!(info, "xrefs       {}", p.xref.src.len());
    let _ = writeln!(info, "call edges  {edges}");
    let _ = writeln!(info, "names file  {applied} applied");
    info.push_str("\nsections:\n");
    for s in &p.bin.sections {
        let _ = writeln!(
            info,
            "  {:<10} va={:#012x} size={:>10}  {}",
            s.name,
            s.va,
            s.size,
            if s.executable { "X" } else { "-" }
        );
    }
    std::fs::write(out.join("info.txt"), info)?;

    println!("load + index     {:.2}s", load_s);
    println!(
        "decompile + write {:.2}s  ({} functions, {:.0} fns/sec)",
        decomp_s,
        rows.len(),
        rows.len() as f64 / decomp_s.max(1e-9)
    );
    println!(
        "structured       {:.1} MB   pseudo {:.1} MB",
        structured_bytes as f64 / 1e6,
        pseudo_bytes as f64 / 1e6
    );
    println!(
        "indexes          {} call edges, {} string refs, {} names applied",
        edges,
        ix.string_refs.len(),
        applied
    );
    println!("wrote            {}", out.display());
    Ok(())
}
