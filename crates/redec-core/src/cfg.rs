use crate::disasm::{Disassembler, Flow, Insn};
use crate::func::Function;
use crate::loader::Binary;
use crate::switch;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Upper bound on one function, so corrupt code cannot run away.
const MAX_FN_INSNS: usize = 500_000;

#[derive(Clone, Debug, Serialize)]
pub struct BasicBlock {
    pub start: u64,
    /// One past the last instruction.
    pub end: u64,
    /// Empty for a synthetic block standing in for a conditional tail call.
    pub insns: Vec<Insn>,
    /// Successor block start addresses.
    pub succ: Vec<u64>,
}

/// A jump table whose bound and targets were proven from the code.
#[derive(Clone, Debug, Serialize)]
pub struct SwitchTable {
    /// The indirect jump.
    pub dispatch: u64,
    /// The instruction that reads the table. `index` holds the table index here.
    pub load: u64,
    pub index: String,
    pub table: u64,
    /// Target for each table index.
    pub targets: Vec<u64>,
    /// The size came from the table's contents rather than a compare.
    pub inferred: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Cfg {
    pub func_va: u64,
    /// Entry block first.
    pub blocks: Vec<BasicBlock>,
    pub switches: Vec<SwitchTable>,
    /// What this graph could not determine.
    pub limitations: Vec<String>,
}

impl Cfg {
    pub fn block_at(&self, start: u64) -> Option<&BasicBlock> {
        self.blocks.iter().find(|b| b.start == start)
    }

    pub fn instruction_count(&self) -> usize {
        self.blocks.iter().map(|b| b.insns.len()).sum()
    }
}

/// Follow control flow from the function entry (with formatted text). Used by
/// disassembly/CFG views.
pub fn build(bin: &Binary, dis: &dyn Disassembler, func: &Function) -> Cfg {
    walk(bin, func, &mut |va| {
        let bytes = bin.bytes_at(va, 16)?;
        let mut ins = dis.disasm_one(bytes, va)?;
        if ins.flow == Flow::Interrupt && !stops_execution(&ins) {
            ins.flow = Flow::Normal;
        }
        Some(ins)
    })
}

/// Fast CFG for the decompile path: no text formatting (the structured output
/// works off the IR, not the disassembly text).
pub fn build_fast(bin: &Binary, func: &Function) -> Cfg {
    let bitness = bin.arch.bitness();
    walk(bin, func, &mut |va| decode_fast(bin, va, bitness))
}

fn stops_execution(ins: &Insn) -> bool {
    matches!(ins.mnemonic.as_str(), "int3" | "int1" | "ud0" | "ud1" | "ud2")
        || matches!(ins.text.as_str(), "int 29h" | "int 0x29")
}

fn decode_fast(bin: &Binary, va: u64, bitness: u32) -> Option<Insn> {
    use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind};
    let bytes = bin.bytes_at(va, 15)?;
    let mut dec = Decoder::with_ip(bitness, bytes, va, DecoderOptions::NONE);
    let insn = dec.decode();
    let len = insn.len() as u8;
    if insn.code() == Code::INVALID || len == 0 {
        return Some(Insn {
            va,
            len: len.max(1),
            mnemonic: String::new(),
            text: String::new(),
            flow: Flow::Invalid,
            target: None,
            mem_ref: None,
        });
    }
    let flow = match insn.flow_control() {
        FlowControl::Call | FlowControl::IndirectCall => Flow::Call,
        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => Flow::Jump,
        FlowControl::ConditionalBranch => Flow::CondJump,
        FlowControl::Return => Flow::Return,
        FlowControl::Exception => Flow::Interrupt,
        FlowControl::Interrupt => match insn.mnemonic() {
            Mnemonic::Int3 | Mnemonic::Int1 => Flow::Interrupt,
            Mnemonic::Int if insn.immediate8() == 0x29 => Flow::Interrupt,
            _ => Flow::Normal,
        },
        _ => Flow::Normal,
    };
    let target = match insn.op0_kind() {
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
            Some(insn.near_branch_target())
        }
        _ => None,
    };
    let mem_ref = insn
        .is_ip_rel_memory_operand()
        .then(|| insn.ip_rel_memory_address());
    Some(Insn {
        va,
        len,
        mnemonic: String::new(),
        text: String::new(),
        flow,
        target,
        mem_ref,
    })
}

/// Recursive-descent walk over the ranges the function owns. A jump that leaves
/// them is a tail call, and a conditional one gets a synthetic target block.
fn walk(bin: &Binary, func: &Function, decode: &mut dyn FnMut(u64) -> Option<Insn>) -> Cfg {
    let mut insns: BTreeMap<u64, Insn> = BTreeMap::new();
    let mut leaders: BTreeSet<u64> = BTreeSet::from([func.va]);
    let mut prev: HashMap<u64, u64> = HashMap::new();
    let mut noreturn: HashSet<u64> = HashSet::new();
    let mut external: BTreeSet<u64> = BTreeSet::new();
    let mut switches: HashMap<u64, SwitchTable> = HashMap::new();
    let mut limitations: Vec<String> = Vec::new();
    let mut work = vec![func.va];

    'work: while let Some(mut va) = work.pop() {
        loop {
            if insns.contains_key(&va) || !func.contains(va) {
                continue 'work;
            }
            if insns.len() >= MAX_FN_INSNS {
                limitations.push(format!("stopped after {MAX_FN_INSNS} instructions"));
                break 'work;
            }
            let Some(ins) = decode(va) else {
                limitations.push(format!("could not read code at {va:#x}"));
                continue 'work;
            };
            if ins.flow == Flow::Invalid || ins.len == 0 {
                limitations.push(format!("invalid instruction at {va:#x}"));
                continue 'work;
            }
            let next = va + ins.len as u64;
            let (flow, target, mem_ref) = (ins.flow, ins.target, ins.mem_ref);
            insns.insert(va, ins);

            match flow {
                Flow::Normal => {}
                Flow::Call => {
                    if mem_ref.is_some_and(|m| bin.noreturn_slots.contains(&m)) {
                        noreturn.insert(va);
                        continue 'work;
                    }
                }
                Flow::CondJump => {
                    if let Some(t) = target {
                        if func.contains(t) {
                            leaders.insert(t);
                            prev.entry(t).or_insert(va);
                            work.push(t);
                        } else {
                            external.insert(t);
                        }
                    }
                    leaders.insert(next);
                }
                Flow::Jump => {
                    match target {
                        Some(t) if func.contains(t) => {
                            leaders.insert(t);
                            prev.entry(t).or_insert(va);
                            work.push(t);
                        }
                        Some(_) => {}
                        None => {
                            if let Some(sw) = switch::recover(bin, func, va, &prev) {
                                for &t in &sw.targets {
                                    leaders.insert(t);
                                    prev.entry(t).or_insert(va);
                                    work.push(t);
                                }
                                if sw.inferred {
                                    limitations.push(format!(
                                        "jump table at {va:#x} sized from its contents, not a compare"
                                    ));
                                }
                                switches.insert(va, sw);
                            }
                        }
                    }
                    continue 'work;
                }
                Flow::Return | Flow::Interrupt | Flow::Invalid => continue 'work,
            }
            prev.entry(next).or_insert(va);
            va = next;
        }
    }

    let mut blocks = Vec::with_capacity(leaders.len() + external.len());
    for &start in &leaders {
        if !insns.contains_key(&start) {
            continue;
        }
        let mut body = Vec::new();
        let mut cur = start;
        let last = loop {
            let i = &insns[&cur];
            body.push(i.clone());
            let n = cur + i.len as u64;
            let ends = matches!(
                i.flow,
                Flow::Jump | Flow::CondJump | Flow::Return | Flow::Interrupt
            ) || noreturn.contains(&cur);
            if ends || leaders.contains(&n) || !insns.contains_key(&n) {
                break i;
            }
            cur = n;
        };
        let next = last.va + last.len as u64;
        let mut succ: Vec<u64> = Vec::new();
        let mut add = |t: u64| {
            if !succ.contains(&t) {
                succ.push(t);
            }
        };
        match last.flow {
            Flow::CondJump => {
                if let Some(t) = last.target {
                    if insns.contains_key(&t) || external.contains(&t) {
                        add(t);
                    }
                }
                if insns.contains_key(&next) {
                    add(next);
                }
            }
            Flow::Jump => match last.target {
                Some(t) if func.contains(t) && insns.contains_key(&t) => add(t),
                Some(_) => {}
                None => {
                    if let Some(sw) = switches.get(&last.va) {
                        sw.targets
                            .iter()
                            .filter(|t| insns.contains_key(t))
                            .for_each(|&t| add(t));
                    }
                }
            },
            Flow::Return | Flow::Interrupt | Flow::Invalid => {}
            _ => {
                if !noreturn.contains(&last.va) && insns.contains_key(&next) {
                    add(next);
                }
            }
        }
        blocks.push(BasicBlock {
            start,
            end: next,
            insns: body,
            succ,
        });
    }

    // Chunks can sit below the entry address, but consumers expect entry first.
    if let Some(i) = blocks.iter().position(|b| b.start == func.va) {
        blocks[..=i].rotate_right(1);
    }
    for &t in &external {
        blocks.push(BasicBlock {
            start: t,
            end: t,
            insns: Vec::new(),
            succ: Vec::new(),
        });
    }

    let mut switches: Vec<SwitchTable> = switches.into_values().collect();
    switches.sort_by_key(|s| s.dispatch);
    limitations.sort();
    limitations.dedup();
    Cfg {
        func_va: func.va,
        blocks,
        switches,
        limitations,
    }
}
