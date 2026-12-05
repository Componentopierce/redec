//! Whole-binary self-check: decompile every function and verify invariants that
//! must hold regardless of the target, and report what stayed unresolved. The
//! JSON form carries chunks and jump tables for comparison with another tool.

use crate::disasm::Flow;
use crate::ir::{Expr, Stmt};
use crate::loader::Binary;
use crate::program::Program;
use crate::stack::{self, SpState};
use crate::DecompiledFunction;
use iced_x86::{Decoder, DecoderOptions, Instruction, InstructionInfoFactory};
use rayon::prelude::*;
use serde::Serialize;
use std::collections::HashSet;

const MAX_EXAMPLES: usize = 20;

#[derive(Clone, Debug, Default, Serialize)]
pub struct AuditStats {
    pub functions: usize,
    pub multi_chunk_functions: usize,
    pub blocks: usize,
    pub instructions: usize,
    pub calls: usize,
    pub tail_calls: usize,
    pub switches: usize,
    pub switch_cases: usize,
    /// Tables sized from their contents rather than a proven bound.
    pub inferred_switches: usize,
    pub unresolved_jumps: usize,
    pub unplaced_blocks: usize,
    /// Conditions left as a raw jcc because the compared values changed.
    pub raw_conditions: usize,
    /// Functions whose IR does not contain exactly one call per call site.
    pub call_mismatches: usize,
    pub functions_with_limitations: usize,
    pub seconds: f64,
    pub functions_per_sec: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditSwitch {
    pub function: u64,
    pub dispatch: u64,
    pub table: u64,
    pub targets: Vec<u64>,
    pub inferred: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditChunks {
    pub function: u64,
    pub chunks: Vec<(u64, u64)>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct AuditReport {
    pub stats: AuditStats,
    pub call_mismatch_examples: Vec<u64>,
    pub unresolved_examples: Vec<u64>,
    pub unplaced_examples: Vec<u64>,
    pub switches: Vec<AuditSwitch>,
    pub chunks: Vec<AuditChunks>,
    /// (call instruction, rsp relative to function entry), where known.
    pub call_sp: Vec<(u64, i64)>,
}

struct FnAudit {
    va: u64,
    blocks: usize,
    instructions: usize,
    calls: usize,
    tail_calls: usize,
    unresolved: usize,
    unplaced: usize,
    raw_conditions: usize,
    mismatch: bool,
    limited: bool,
    switches: Vec<AuditSwitch>,
    call_sp: Vec<(u64, i64)>,
}

/// Stack pointer at each call, from the same analysis the lifter uses.
fn call_stack_offsets(bin: &Binary, d: &DecompiledFunction) -> Vec<(u64, i64)> {
    let entry = stack::analyze(bin, &d.cfg);
    let mut factory = InstructionInfoFactory::new();
    let mut out = Vec::new();
    for b in d.cfg.blocks.iter().filter(|b| !b.insns.is_empty()) {
        let mut st = entry.get(&b.start).cloned().unwrap_or_else(SpState::unknown);
        let Some(bytes) = bin.bytes_at(b.start, (b.end - b.start) as usize) else {
            continue;
        };
        let mut dec = Decoder::with_ip(bin.arch.bitness(), bytes, b.start, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        while dec.can_decode() && dec.ip() < b.end {
            dec.decode_out(&mut insn);
            if insn.is_call_near() || insn.is_call_near_indirect() {
                if let Some(sp) = st.sp {
                    out.push((insn.ip(), sp));
                }
            }
            st.step(&insn, &mut factory);
        }
    }
    out
}

fn audit_one(bin: &Binary, va: u64, d: &DecompiledFunction) -> FnAudit {
    let inside: HashSet<u64> = d
        .cfg
        .blocks
        .iter()
        .filter(|b| !b.insns.is_empty())
        .map(|b| b.start)
        .collect();
    let dispatches: HashSet<u64> = d.cfg.switches.iter().map(|s| s.dispatch).collect();
    let unresolved = d
        .limitations
        .iter()
        .filter(|l| l.starts_with("unresolved indirect jump"))
        .count();
    let unplaced = d
        .limitations
        .iter()
        .find_map(|l| l.strip_suffix(" block(s) placed outside the structure"))
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);

    let (mut calls, mut tail_calls, mut indirect) = (0, 0, 0usize);
    for b in &d.cfg.blocks {
        if b.insns.is_empty() {
            tail_calls += 1;
        }
        for i in &b.insns {
            match (i.flow, i.target) {
                (Flow::Call, _) => calls += 1,
                (Flow::Jump, Some(t)) if !inside.contains(&t) => tail_calls += 1,
                (Flow::Jump, None) if !dispatches.contains(&i.va) => indirect += 1,
                _ => {}
            }
        }
    }
    tail_calls += indirect.saturating_sub(unresolved);

    // Inline `rep` string operations are modeled as calls with no return value.
    let lifted_calls = d
        .lifted
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter(|s| matches!(s, Stmt::Call { ret: Some(_), .. }))
        .count();

    let raw_conditions = d
        .lifted
        .blocks
        .iter()
        .flat_map(|b| &b.stmts)
        .filter(|s| matches!(s, Stmt::Branch { cond: Expr::Raw(_), .. }))
        .count();

    FnAudit {
        va,
        raw_conditions,
        call_sp: call_stack_offsets(bin, d),
        blocks: d.cfg.blocks.len(),
        instructions: d.cfg.instruction_count(),
        calls,
        tail_calls,
        unresolved,
        unplaced,
        mismatch: lifted_calls != calls + tail_calls,
        limited: !d.limitations.is_empty(),
        switches: d
            .cfg
            .switches
            .iter()
            .map(|s| AuditSwitch {
                function: va,
                dispatch: s.dispatch,
                table: s.table,
                targets: s.targets.clone(),
                inferred: s.inferred,
            })
            .collect(),
    }
}

/// Decompile every function in parallel and check it.
pub fn run(prog: &Program) -> AuditReport {
    let t0 = std::time::Instant::now();
    let results: Vec<FnAudit> = prog
        .funcs
        .par_iter()
        .map(|f| audit_one(&prog.bin, f.va, &prog.decompile(f)))
        .collect();
    let seconds = t0.elapsed().as_secs_f64();

    let mut r = AuditReport::default();
    for a in results {
        let s = &mut r.stats;
        s.functions += 1;
        s.blocks += a.blocks;
        s.instructions += a.instructions;
        s.calls += a.calls;
        s.tail_calls += a.tail_calls;
        s.unresolved_jumps += a.unresolved;
        s.unplaced_blocks += a.unplaced;
        s.raw_conditions += a.raw_conditions;
        s.call_mismatches += a.mismatch as usize;
        s.functions_with_limitations += a.limited as usize;
        s.switches += a.switches.len();
        s.inferred_switches += a.switches.iter().filter(|x| x.inferred).count();
        s.switch_cases += a.switches.iter().map(|x| x.targets.len()).sum::<usize>();
        if a.mismatch && r.call_mismatch_examples.len() < MAX_EXAMPLES {
            r.call_mismatch_examples.push(a.va);
        }
        if a.unresolved > 0 && r.unresolved_examples.len() < MAX_EXAMPLES {
            r.unresolved_examples.push(a.va);
        }
        if a.unplaced > 0 && r.unplaced_examples.len() < MAX_EXAMPLES {
            r.unplaced_examples.push(a.va);
        }
        r.switches.extend(a.switches);
        r.call_sp.extend(a.call_sp);
    }
    for f in &prog.funcs {
        if f.chunks.len() > 1 {
            r.stats.multi_chunk_functions += 1;
        }
        r.chunks.push(AuditChunks {
            function: f.va,
            chunks: f.chunks.clone(),
        });
    }
    r.stats.seconds = seconds;
    r.stats.functions_per_sec = if seconds > 0.0 {
        r.stats.functions as f64 / seconds
    } else {
        0.0
    };
    r
}
