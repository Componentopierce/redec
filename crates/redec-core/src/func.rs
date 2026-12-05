use crate::loader::Binary;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Range searched when a function has no known end.
const UNKNOWN_FN_CAP: u64 = 0x4000;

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

    // Fill unknown ends from the next function or chunk start in the section.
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
