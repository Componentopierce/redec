//! Binary diffing: match functions between two programs by a structural
//! fingerprint (block / instruction / call counts) to find what is identical,
//! added, or removed between two builds. Fingerprinting is parallel.

use crate::disasm::Flow;
use crate::program::Program;
use crate::{cfg, Function};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fp {
    pub blocks: u32,
    pub insns: u32,
    pub calls: u32,
}

impl Fp {
    /// Trivial functions (tiny thunks) match too easily; skip them when diffing.
    fn trivial(&self) -> bool {
        self.insns <= 3 && self.calls == 0
    }
}

pub fn fingerprint(prog: &Program, f: &Function) -> Fp {
    let g = cfg::build_fast(&prog.bin, f);
    let insns: u32 = g.blocks.iter().map(|b| b.insns.len() as u32).sum();
    let calls: u32 = g
        .blocks
        .iter()
        .flat_map(|b| &b.insns)
        .filter(|i| i.flow == Flow::Call)
        .count() as u32;
    Fp {
        blocks: g.blocks.len() as u32,
        insns,
        calls,
    }
}

pub fn fingerprints(prog: &Program) -> Vec<(u64, Fp)> {
    prog.funcs
        .par_iter()
        .map(|f| (f.va, fingerprint(prog, f)))
        .collect()
}

pub struct DiffReport {
    pub total_a: usize,
    pub total_b: usize,
    pub identical: usize,
    pub only_a: Vec<u64>,
    pub only_b: Vec<u64>,
}

pub fn diff(a: &Program, b: &Program) -> DiffReport {
    let fa = fingerprints(a);
    let fb = fingerprints(b);

    let mut map_b: HashMap<Fp, Vec<u64>> = HashMap::new();
    for (va, fp) in &fb {
        if !fp.trivial() {
            map_b.entry(*fp).or_default().push(*va);
        }
    }

    let mut only_a = Vec::new();
    let mut matched_b: HashSet<u64> = HashSet::new();
    let mut identical = 0;
    for (va, fp) in &fa {
        if fp.trivial() {
            continue;
        }
        match map_b.get_mut(fp).and_then(|l| l.pop()) {
            Some(bva) => {
                identical += 1;
                matched_b.insert(bva);
            }
            None => only_a.push(*va),
        }
    }

    let only_b: Vec<u64> = fb
        .iter()
        .filter(|(va, fp)| !fp.trivial() && !matched_b.contains(va))
        .map(|(va, _)| *va)
        .collect();

    only_a.sort_unstable();
    DiffReport {
        total_a: fa.len(),
        total_b: fb.len(),
        identical,
        only_a,
        only_b,
    }
}
