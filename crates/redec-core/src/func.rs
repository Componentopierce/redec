use crate::loader::Binary;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Range searched when a function has no known end.
const UNKNOWN_FN_CAP: u64 = 0x4000;

/// Longest extent given to a function found without a .pdata entry in a binary
/// that has an exception table (see `discover_with`).
const INFERRED_FN_CAP: u64 = 0x10000;

#[derive(Clone, Debug, Serialize)]
pub struct Function {
    pub va: u64,
    /// Best-effort end of the primary chunk (exclusive). 0 when unknown.
    pub end: u64,
    pub name: Option<String>,
    /// Where the function boundary came from.
    pub source: FuncSource,
    /// Every [start, end) range the function owns, sorted. Includes the primary
    /// chunk and any chained .pdata tails. Empty when the bounds are unknown.
    pub chunks: Vec<(u64, u64)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum FuncSource {
    Pdata,
    Symbol,
    Entry,
    CallTarget,
    /// Address taken in data (vtables, function tables) or by a RIP-relative
    /// reference in code, outside every .pdata range.
    DataRef,
}

impl Function {
    pub fn display_name(&self) -> String {
        match &self.name {
            Some(n) => n.clone(),
            None => format!("sub_{:x}", self.va),
        }
    }

    /// Does this function own `va`?
    pub fn contains(&self, va: u64) -> bool {
        if self.chunks.is_empty() {
            let end = if self.end > self.va {
                self.end
            } else {
                self.va + UNKNOWN_FN_CAP
            };
            return va >= self.va && va < end;
        }
        let i = self.chunks.partition_point(|&(s, _)| s <= va);
        i > 0 && va < self.chunks[i - 1].1
    }
}

/// Discover functions from every available signal: the PE exception table,
/// the symbol table, the entry point, and (optionally) direct call targets.
/// Chained .pdata entries are tails of their root function, not functions.
pub fn discover(bin: &Binary, call_targets: Option<&[u64]>) -> Vec<Function> {
    discover_with(bin, call_targets, None)
}

/// [`discover`] plus code addresses taken as data (see [`code_pointer_targets`]).
pub fn discover_with(
    bin: &Binary,
    call_targets: Option<&[u64]>,
    data_targets: Option<&[u64]>,
) -> Vec<Function> {
    let mut fns: BTreeMap<u64, Function> = BTreeMap::new();
    let is_tail = |va: u64| bin.chunk_roots.contains_key(&va);
    let new_fn = |va, end, name, source| Function {
        va,
        end,
        name,
        source,
        chunks: Vec::new(),
    };

    // 1. .pdata gives authoritative [start, end) on x64.
    for &(start, end) in &bin.pdata {
        if !is_tail(start) {
            fns.entry(start)
                .or_insert_with(|| new_fn(start, end, None, FuncSource::Pdata));
        }
    }

    // 2. Symbols inside executable sections.
    for sym in &bin.symbols {
        if !is_tail(sym.va) && bin.section_at(sym.va).map_or(false, |s| s.executable) {
            fns.entry(sym.va)
                .and_modify(|f| {
                    if f.name.is_none() {
                        f.name = Some(sym.name.clone());
                    }
                })
                .or_insert_with(|| {
                    new_fn(sym.va, 0, Some(sym.name.clone()), FuncSource::Symbol)
                });
        }
    }

    // 3. Entry point.
    if bin.entry != 0
        && !is_tail(bin.entry)
        && bin.section_at(bin.entry).map_or(false, |s| s.executable)
    {
        fns.entry(bin.entry)
            .or_insert_with(|| new_fn(bin.entry, 0, Some("entry".into()), FuncSource::Entry));
    }

    // 4. Direct call targets that are not already known functions.
    if let Some(targets) = call_targets {
        for &t in targets {
            if !is_tail(t) && bin.section_at(t).map_or(false, |s| s.executable) {
                fns.entry(t)
                    .or_insert_with(|| new_fn(t, 0, None, FuncSource::CallTarget));
            }
        }
    }

    // 5. Code addresses taken as data: leaf virtual methods and callbacks that
    //    have no unwind data and are never called directly.
    if let Some(targets) = data_targets {
        for &t in targets {
            if !is_tail(t) {
                fns.entry(t)
                    .or_insert_with(|| new_fn(t, 0, None, FuncSource::DataRef));
            }
        }
    }

    // Fill unknown ends from the next function or chunk start in the section.
    // With an exception table, a function that has no entry in it never moves
    // the stack pointer (x64 requires unwind data for that), so it is a leaf or
    // protector code and not megabytes long: cap it. Without the cap, a stub in
    // a region with no other known starts swallowed everything up to the next
    // one (3.5 MB in a ModernWarfare dump) and stalled decompilation.
    let cap_inferred = !bin.pdata.is_empty();
    let mut bounds: BTreeSet<u64> = fns.keys().copied().collect();
    bounds.extend(bin.pdata.iter().map(|&(s, _)| s));
    for (&va, f) in fns.iter_mut() {
        if f.end == 0 {
            let next = bounds.range(va + 1..).next().copied();
            let sec_end = bin.section_at(va).map(|s| s.va + s.data.len() as u64);
            f.end = match (next, sec_end) {
                (Some(n), Some(e)) => n.min(e),
                (Some(n), None) => n,
                (None, Some(e)) => e,
                (None, None) => 0,
            };
            if cap_inferred && f.end > va + INFERRED_FN_CAP {
                f.end = va + INFERRED_FN_CAP;
            }
        }
    }

    // Attach chained tails to their owning function.
    let mut tails: HashMap<u64, Vec<(u64, u64)>> = HashMap::new();
    for &(start, end) in &bin.pdata {
        if let Some(&root) = bin.chunk_roots.get(&start) {
            tails.entry(root).or_default().push((start, end));
        }
    }
    for (&va, f) in fns.iter_mut() {
        if f.end > va {
            f.chunks.push((va, f.end));
        }
        if let Some(t) = tails.remove(&va) {
            f.chunks.extend(t);
        }
        f.chunks.sort_unstable();
    }

    fns.into_values().collect()
}

/// Executable sections that look like a protector's code rather than the
/// program's: in a binary with an exception table, a code section whose
/// density of .pdata function starts is under 1% of the binary's average.
/// Calls and jumps inside such a section are mostly obfuscation (a `push`
/// split into `mov` + `lea` + `jmp`, junk bytes), so their targets are not
/// function starts.
pub fn protector_ranges(bin: &Binary) -> Vec<(u64, u64)> {
    let pdata = &bin.pdata;
    if pdata.is_empty() {
        return Vec::new();
    }
    let secs: Vec<(u64, u64, usize)> = bin
        .text_sections()
        .map(|s| {
            let (lo, hi) = (s.va, s.va + s.data.len() as u64);
            let a = pdata.partition_point(|&(st, _)| st < lo);
            let b = pdata.partition_point(|&(st, _)| st < hi);
            (lo, hi, b - a)
        })
        .collect();
    let bytes: u64 = secs.iter().map(|&(lo, hi, _)| hi - lo).sum();
    let starts: usize = secs.iter().map(|&(_, _, n)| n).sum();
    if bytes == 0 || starts == 0 {
        return Vec::new();
    }
    let avg = starts as f64 / bytes as f64;
    secs.into_iter()
        .filter(|&(lo, hi, n)| (n as f64 / (hi - lo).max(1) as f64) < avg * 0.01)
        .map(|(lo, hi, _)| (lo, hi))
        .collect()
}

/// Direct call targets, minus calls made from inside a protector section to
/// that same section (see [`protector_ranges`]).
pub fn call_targets_outside_protector(xref: &crate::xref::XrefIndex, protector: &[(u64, u64)]) -> Vec<u64> {
    let range_of = |v: u64| protector.iter().position(|&(lo, hi)| v >= lo && v < hi);
    let mut t: Vec<u64> = xref
        .kind
        .iter()
        .zip(&xref.dst)
        .zip(&xref.src)
        .filter(|((k, d), s)| {
            **k == 2 && match range_of(**d) {
                Some(r) => range_of(**s) != Some(r),
                None => true,
            }
        })
        .map(|((_, d), _)| *d)
        .collect();
    t.sort_unstable();
    t.dedup();
    t
}

/// Function starts known only by their address: pointer-sized values in data
/// sections (vtables, function tables) and RIP-relative references from code
/// (`lea rcx, [callback]`) that land in executable code.
///
/// A target strictly inside a .pdata range is the middle of a function, not a
/// start, so it is dropped; leaf functions have no .pdata entry and sit outside
/// every range. Targets on int3 padding or zero bytes are dropped too.
pub fn code_pointer_targets(bin: &Binary, xref: &crate::xref::XrefIndex) -> Vec<u64> {
    use iced_x86::{Code, Decoder, DecoderOptions};
    use rayon::prelude::*;

    let exec: Vec<(u64, u64)> = bin
        .text_sections()
        .map(|s| (s.va, s.va + s.data.len() as u64))
        .collect();
    let in_exec = |v: u64| exec.iter().any(|&(lo, hi)| v >= lo && v < hi);

    // Every .pdata range, chained tails included, sorted by start.
    let pdata = &bin.pdata;
    let inside_pdata = |v: u64| {
        let i = pdata.partition_point(|&(s, _)| s <= v);
        i > 0 && v != pdata[i - 1].0 && v < pdata[i - 1].1
    };

    let width = (bin.arch.bitness() / 8) as usize;
    let mut cand: Vec<u64> = bin
        .sections
        .iter()
        .filter(|s| !s.executable)
        .flat_map(|s| s.data.chunks_exact(width))
        .collect::<Vec<_>>()
        .par_iter()
        .filter_map(|c| {
            let v = if width == 8 {
                u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]])
            } else {
                u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u64
            };
            in_exec(v).then_some(v)
        })
        .collect();

    // RIP-relative references from code into code.
    for (d, k) in xref.dst.iter().zip(&xref.kind) {
        if *k == 0 && in_exec(*d) {
            cand.push(*d);
        }
    }

    cand.par_sort_unstable();
    cand.dedup();
    let bitness = bin.arch.bitness();
    let protector = protector_ranges(bin);
    cand.into_par_iter()
        .filter(|&v| {
            if inside_pdata(v) || protector.iter().any(|&(lo, hi)| v >= lo && v < hi) {
                return false;
            }
            let Some(bytes) = bin.bytes_at(v, 16) else {
                return false;
            };
            if bytes.is_empty() || bytes[0] == 0xCC || bytes.starts_with(&[0, 0]) {
                return false;
            }
            let mut dec = Decoder::with_ip(bitness, bytes, v, DecoderOptions::NONE);
            dec.decode().code() != Code::INVALID
        })
        .collect()
}
