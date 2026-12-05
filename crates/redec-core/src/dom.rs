//! Dominator and post-dominator trees plus natural-loop detection, computed with
//! simple iterative set algorithms. Per-function CFGs are small, so clarity beats
//! the asymptotically faster Lengauer-Tarjan here.

use crate::lift::LiftedFunction;
use std::collections::{BTreeSet, HashMap, HashSet};

pub const EXIT: u64 = u64::MAX;

pub struct Cfg {
    pub nodes: Vec<u64>,
    pub succ: HashMap<u64, Vec<u64>>,
    pub pred: HashMap<u64, Vec<u64>>,
    pub entry: u64,
}

impl Cfg {
    pub fn from_func(func: &LiftedFunction) -> Cfg {
        let nodes: Vec<u64> = func.blocks.iter().map(|b| b.start).collect();
        let valid: HashSet<u64> = nodes.iter().copied().collect();
        let mut succ: HashMap<u64, Vec<u64>> = HashMap::new();
        let mut pred: HashMap<u64, Vec<u64>> = HashMap::new();
        for n in &nodes {
            succ.entry(*n).or_default();
            pred.entry(*n).or_default();
        }
        for b in &func.blocks {
            for s in &b.succ {
                if valid.contains(s) {
                    succ.get_mut(&b.start).unwrap().push(*s);
                    pred.get_mut(s).unwrap().push(b.start);
                }
            }
        }
        let entry = nodes.first().copied().unwrap_or(0);
        Cfg {
            nodes,
            succ,
            pred,
            entry,
        }
    }
}

/// Dominator tree. `idom[n]` is n's immediate dominator.
pub struct Doms {
    pub dom: HashMap<u64, BTreeSet<u64>>,
    pub idom: HashMap<u64, u64>,
}

impl Doms {
    pub fn dominates(&self, a: u64, b: u64) -> bool {
        self.dom.get(&b).map_or(false, |s| s.contains(&a))
    }
}

pub fn dominators(cfg: &Cfg) -> Doms {
    let all: BTreeSet<u64> = cfg.nodes.iter().copied().collect();
    let mut dom: HashMap<u64, BTreeSet<u64>> = HashMap::new();
    for &n in &cfg.nodes {
        dom.insert(n, all.clone());
    }
    dom.insert(cfg.entry, BTreeSet::from([cfg.entry]));

    let mut changed = true;
    while changed {
        changed = false;
        for &n in &cfg.nodes {
            if n == cfg.entry {
                continue;
            }
            let preds = &cfg.pred[&n];
            let mut inter: Option<BTreeSet<u64>> = None;
            for p in preds {
                let set = dom[p].clone();
                inter = Some(match inter {
                    Some(acc) => acc.intersection(&set).copied().collect(),
                    None => set,
                });
            }
            let mut new = inter.unwrap_or_default();
            new.insert(n);
            if dom[&n] != new {
                dom.insert(n, new);
                changed = true;
            }
        }
    }

    // idom = strict dominator with the largest dominator set (closest).
    let mut idom = HashMap::new();
    for &n in &cfg.nodes {
        if n == cfg.entry {
            continue;
        }
        if let Some(&d) = dom[&n]
            .iter()
            .filter(|&&d| d != n)
            .max_by_key(|&&d| dom.get(&d).map(|s| s.len()).unwrap_or(0))
        {
            idom.insert(n, d);
        }
    }
    Doms { dom, idom }
}

/// Immediate post-dominators (`ipdom[n]`), with a virtual EXIT node for all
/// returns / sinks.
pub fn post_dominators(func: &LiftedFunction) -> HashMap<u64, u64> {
    let nodes: Vec<u64> = func.blocks.iter().map(|b| b.start).collect();
    let valid: HashSet<u64> = nodes.iter().copied().collect();
    let succ: HashMap<u64, Vec<u64>> = func
        .blocks
        .iter()
        .map(|b| {
            let mut s: Vec<u64> = b.succ.iter().copied().filter(|x| valid.contains(x)).collect();
            if s.is_empty() {
                s.push(EXIT);
            }
            (b.start, s)
        })
        .collect();

    let mut universe: BTreeSet<u64> = nodes.iter().copied().collect();
    universe.insert(EXIT);

    let mut pd: HashMap<u64, BTreeSet<u64>> = HashMap::new();
    pd.insert(EXIT, BTreeSet::from([EXIT]));
    for &n in &nodes {
        pd.insert(n, universe.clone());
    }

    let mut changed = true;
    while changed {
        changed = false;
        for &n in nodes.iter().rev() {
            let mut inter: Option<BTreeSet<u64>> = None;
            for s in &succ[&n] {
                let set = pd.get(s).cloned().unwrap_or_else(|| BTreeSet::from([EXIT]));
                inter = Some(match inter {
                    Some(acc) => acc.intersection(&set).copied().collect(),
                    None => set,
                });
            }
            let mut new = inter.unwrap_or_default();
            new.insert(n);
            if pd.get(&n) != Some(&new) {
                pd.insert(n, new);
                changed = true;
            }
        }
    }

    let mut ipd = HashMap::new();
    for &n in &nodes {
        let set = &pd[&n];
        if let Some(&d) = set
            .iter()
            .filter(|&&d| d != n)
            .max_by_key(|&&d| pd.get(&d).map(|s| s.len()).unwrap_or(0))
        {
            ipd.insert(n, d);
        }
    }
    ipd
}

#[derive(Clone, Debug)]
pub struct Loop {
    pub header: u64,
    pub body: HashSet<u64>,
    pub latches: Vec<u64>,
    /// Loop-exit target nodes (first node outside the loop reached from inside).
    pub exits: BTreeSet<u64>,
}

/// Natural loops keyed by header. Back edge u->h where h dominates u.
pub fn find_loops(cfg: &Cfg, doms: &Doms) -> HashMap<u64, Loop> {
    let mut loops: HashMap<u64, Loop> = HashMap::new();

    for &u in &cfg.nodes {
        for &s in &cfg.succ[&u] {
            // back edge: successor dominates the current node (or is itself).
            if doms.dominates(s, u) {
                let body = natural_loop_body(cfg, s, u);
                let entry = loops.entry(s).or_insert_with(|| Loop {
                    header: s,
                    body: HashSet::new(),
                    latches: Vec::new(),
                    exits: BTreeSet::new(),
                });
                entry.body.extend(body.iter().copied());
                entry.latches.push(u);
            }
        }
    }

    // Compute exit targets: successors of loop nodes that fall outside the loop.
    for lp in loops.values_mut() {
        for &n in &lp.body {
            for &s in &cfg.succ[&n] {
                if !lp.body.contains(&s) {
                    lp.exits.insert(s);
                }
            }
        }
    }
    loops
}

fn natural_loop_body(cfg: &Cfg, header: u64, latch: u64) -> HashSet<u64> {
    let mut body = HashSet::new();
    body.insert(header);
    if latch == header {
        return body;
    }
    let mut stack = vec![latch];
    body.insert(latch);
    while let Some(n) = stack.pop() {
        for &p in &cfg.pred[&n] {
            if body.insert(p) {
                stack.push(p);
            }
        }
    }
    body
}
