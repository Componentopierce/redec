//! Jump table recovery. A table is accepted when the code proves its base, entry
//! format, and bound, and every entry lands inside the function. One exception:
//! an index loaded from a signed byte, which compilers dispatch on without a
//! compare, is bounded by the table's contents and reported as inferred. Anything
//! else stays an unresolved indirect jump rather than a guessed set of cases.

use crate::cfg::SwitchTable;
use crate::func::Function;
use crate::loader::Binary;
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess,
    OpKind, Register,
};
use std::collections::HashMap;

const MAX_PATH: usize = 64;
const MAX_CASES: u64 = 4096;
/// Non-negative values of a signed byte index.
const MAX_BYTE_INDEX_CASES: u64 = 128;

struct Path {
    /// Instructions walking backward from the dispatch (`insns[0]`).
    insns: Vec<Instruction>,
    /// For each instruction, the full registers it writes.
    writes: Vec<Vec<Register>>,
}

impl Path {
    fn build(bin: &Binary, dispatch: u64, prev: &HashMap<u64, u64>) -> Option<Path> {
        let bitness = bin.arch.bitness();
        let mut factory = InstructionInfoFactory::new();
        let (mut insns, mut writes) = (Vec::new(), Vec::new());
        let mut va = Some(dispatch);
        while let Some(cur) = va {
            if insns.len() >= MAX_PATH {
                break;
            }
            let bytes = bin.bytes_at(cur, 15)?;
            let insn = Decoder::with_ip(bitness, bytes, cur, DecoderOptions::NONE).decode();
            if insn.is_invalid() {
                break;
            }
            let w = factory
                .info(&insn)
                .used_registers()
                .iter()
                .filter(|u| {
                    matches!(
                        u.access(),
                        OpAccess::Write
                            | OpAccess::CondWrite
                            | OpAccess::ReadWrite
                            | OpAccess::ReadCondWrite
                    )
                })
                .map(|u| u.register().full_register())
                .collect();
            insns.push(insn);
            writes.push(w);
            va = prev.get(&cur).copied();
        }
        Some(Path { insns, writes })
    }

    /// Index of the nearest write to `reg` at or after `from` (walking backward).
    fn def(&self, from: usize, reg: Register) -> Option<usize> {
        (from..self.insns.len()).find(|&k| self.writes[k].contains(&reg))
    }

    /// The constant held by `reg` just before position `from - 1` executes.
    fn constant(&self, from: usize, reg: Register, depth: u32) -> Option<u64> {
        if depth > 4 {
            return None;
        }
        let k = self.def(from, reg.full_register())?;
        let i = &self.insns[k];
        match i.mnemonic() {
            Mnemonic::Lea if i.is_ip_rel_memory_operand() => Some(i.ip_rel_memory_address()),
            Mnemonic::Lea if i.memory_base() == Register::None && i.memory_index() == Register::None => {
                Some(i.memory_displacement64())
            }
            Mnemonic::Mov => match i.op1_kind() {
                OpKind::Register => self.constant(k + 1, i.op1_register(), depth + 1),
                OpKind::Memory => None,
                _ => Some(i.immediate(1)),
            },
            _ => None,
        }
    }

    /// Base + displacement of a memory operand, when the base is constant.
    /// `known` supplies a base register's value proven by the dispatch idiom.
    fn mem_constant(&self, k: usize, known: Option<(Register, u64)>) -> Option<u64> {
        let i = &self.insns[k];
        let disp = i.memory_displacement64();
        match i.memory_base() {
            Register::None => Some(disp),
            b => self
                .constant(k + 1, b, 0)
                .or_else(|| known.filter(|(r, _)| *r == b.full_register()).map(|(_, v)| v))
                .map(|v| v.wrapping_add(disp)),
        }
    }
}

enum Entry {
    /// `base + (u32)entry`
    Rva(u64),
    /// `base + (i32)entry`
    Relative(u64),
    Absolute,
}

/// Is this a `mov/movsxd r, dword [base + index*4 + disp]`?
fn is_table_load(i: &Instruction) -> bool {
    matches!(i.mnemonic(), Mnemonic::Mov | Mnemonic::Movsxd)
        && i.op1_kind() == OpKind::Memory
        && i.memory_index() != Register::None
        && i.memory_index_scale() == 4
        && i.memory_size().size() == 4
}

pub fn recover(
    bin: &Binary,
    func: &Function,
    dispatch: u64,
    prev: &HashMap<u64, u64>,
) -> Option<SwitchTable> {
    let path = Path::build(bin, dispatch, prev)?;
    let jmp = path.insns.first()?;
    let ptr = bin.arch.pointer_size() as u32;

    let mut known_base = None;
    let (load, entry, entry_size) = match jmp.op0_kind() {
        OpKind::Register => {
            let r = jmp.op0_register().full_register();
            let add = path.def(1, r)?;
            let a = &path.insns[add];
            if a.mnemonic() != Mnemonic::Add
                || a.op0_kind() != OpKind::Register
                || a.op1_kind() != OpKind::Register
                || a.op0_register().full_register() != r
            {
                return None;
            }
            let other = a.op1_register().full_register();
            let table_load = |reg| path.def(add + 1, reg).filter(|&k| is_table_load(&path.insns[k]));
            let (load, base_reg) = if let Some(k) = table_load(r) {
                (k, other)
            } else if let Some(k) = table_load(other) {
                (k, r)
            } else {
                return None;
            };
            // `mov ecx, [rbx+rax*4+rva]; add rcx, rbx` with rbx set far away: the
            // register that scales an RVA table is the image base.
            let l = &path.insns[load];
            let rva_idiom =
                l.mnemonic() == Mnemonic::Mov && l.memory_base().full_register() == base_reg;
            let base = match path.constant(add + 1, base_reg, 0) {
                Some(v) => v,
                None if rva_idiom => {
                    known_base = Some((base_reg, bin.image_base));
                    bin.image_base
                }
                None => return None,
            };
            let entry = if path.insns[load].mnemonic() == Mnemonic::Movsxd {
                Entry::Relative(base)
            } else {
                Entry::Rva(base)
            };
            (load, entry, 4usize)
        }
        OpKind::Memory
            if !jmp.is_ip_rel_memory_operand()
                && jmp.memory_index() != Register::None
                && jmp.memory_index_scale() == ptr =>
        {
            (0, Entry::Absolute, ptr as usize)
        }
        _ => return None,
    };

    let load_insn = &path.insns[load];
    let table = path.mem_constant(load, known_base)?;
    let index = load_insn.memory_index().full_register();

    // Proven bound, or a signed-byte index bounded by the table's contents.
    let (count, inferred) = match index_bound(&path, load + 1, index, known_base) {
        // With a byte map, the table index is the largest mapped value.
        Some((bound, Some(m))) => {
            let bytes = bin.bytes_at(m, bound as usize + 1)?;
            if bytes.len() != bound as usize + 1 {
                return None;
            }
            (*bytes.iter().max()? as u64 + 1, false)
        }
        Some((bound, None)) => (bound + 1, false),
        None => {
            let map = byte_index(&path, load + 1, index, known_base)?;
            // The table ends where the next table this function reads begins.
            let room = [map.filter(|m| *m > table), next_table_start(bin, func, table)]
                .into_iter()
                .flatten()
                .min()
                .map_or(MAX_BYTE_INDEX_CASES, |m| (m - table) / entry_size as u64);
            (room.min(MAX_BYTE_INDEX_CASES), true)
        }
    };

    let mut targets = Vec::with_capacity(count as usize);
    for n in 0..count {
        let at = table.wrapping_add(n * entry_size as u64);
        let read = bin.bytes_at(at, entry_size).filter(|b| b.len() == entry_size);
        let Some(b) = read else {
            if inferred {
                break;
            }
            return None;
        };
        let t = match entry {
            Entry::Rva(base) => {
                base.wrapping_add(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64)
            }
            Entry::Relative(base) => {
                base.wrapping_add(i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as i64 as u64)
            }
            Entry::Absolute if entry_size == 8 => {
                u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
            }
            Entry::Absolute => u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64,
        };
        if !func.contains(t) {
            if inferred {
                break;
            }
            return None;
        }
        targets.push(t);
    }
    if inferred && targets.len() < 2 {
        return None;
    }

    let mut name = format!("{:?}", index);
    name.make_ascii_lowercase();
    Some(SwitchTable {
        dispatch,
        load: load_insn.ip(),
        index: name,
        table,
        targets,
        inferred,
    })
}

/// The lowest indexed-table address above `table` used by this function's code.
fn next_table_start(bin: &Binary, func: &Function, table: u64) -> Option<u64> {
    let mut best: Option<u64> = None;
    let mut insn = Instruction::default();
    for &(start, end) in &func.chunks {
        // Tables sit after the code, so stop before decoding them as instructions.
        let stop = if table > start && table < end { table } else { end };
        let Some(bytes) = bin.bytes_at(start, (stop - start) as usize) else {
            continue;
        };
        let mut dec = Decoder::with_ip(bin.arch.bitness(), bytes, start, DecoderOptions::NONE);
        while dec.can_decode() {
            dec.decode_out(&mut insn);
            if insn.is_invalid()
                || insn.memory_index() == Register::None
                || !matches!(insn.memory_index_scale(), 1 | 4 | 8)
            {
                continue;
            }
            let disp = insn.memory_displacement64();
            let at = if disp >= bin.image_base {
                disp
            } else {
                bin.image_base.wrapping_add(disp)
            };
            if at > table && best.map_or(true, |b| at < b) {
                best = Some(at);
            }
        }
    }
    best
}

/// Is the table index loaded from a signed byte (optionally through a byte map)?
/// Returns the map's address, if there is one.
fn byte_index(
    path: &Path,
    from: usize,
    index: Register,
    known: Option<(Register, u64)>,
) -> Option<Option<u64>> {
    let mut want = index;
    let mut map = None;
    let mut k = from;
    loop {
        k = path.def(k, want)?;
        let i = &path.insns[k];
        match (i.mnemonic(), i.op1_kind()) {
            (Mnemonic::Movsx, OpKind::Memory) if i.memory_size().size() == 1 => {
                return Some(map);
            }
            (Mnemonic::Movzx, OpKind::Memory)
                if map.is_none()
                    && i.memory_size().size() == 1
                    && i.memory_index() != Register::None
                    && i.memory_index_scale() == 1 =>
            {
                map = Some(path.mem_constant(k, known)?);
                want = i.memory_index().full_register();
            }
            _ => return None,
        }
        k += 1;
    }
}

/// Find the unsigned compare that bounds `index`. Returns the largest allowed
/// value and, when the index passes through a byte map, that map's address.
fn index_bound(
    path: &Path,
    from: usize,
    index: Register,
    known: Option<(Register, u64)>,
) -> Option<(u64, Option<u64>)> {
    let mut want = index;
    let mut map = None;
    let mut pending: Option<usize> = None;

    for k in from..path.insns.len() {
        let i = &path.insns[k];
        if i.flow_control() == FlowControl::ConditionalBranch {
            if pending.is_none() {
                pending = Some(k);
            }
            continue;
        }
        if let Some(j) = pending {
            if i.rflags_modified() != 0 {
                if i.mnemonic() == Mnemonic::Cmp
                    && i.op0_kind() == OpKind::Register
                    && i.op0_register().full_register() == want
                    && !matches!(i.op1_kind(), OpKind::Register | OpKind::Memory)
                {
                    let bound = bound_from(path, j, i.immediate(1))?;
                    return (bound < MAX_CASES).then_some((bound, map));
                }
                pending = None;
            }
        }
        if !path.writes[k].contains(&want) {
            continue;
        }
        // Widening the accumulator keeps a small bounded value unchanged.
        if want == Register::RAX && matches!(i.mnemonic(), Mnemonic::Cdqe | Mnemonic::Cwde) {
            continue;
        }
        // A write to the index before its compare: follow copies and one byte
        // map, and give up on anything else.
        match (i.mnemonic(), i.op1_kind()) {
            (Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd, OpKind::Register) => {
                want = i.op1_register().full_register();
            }
            (Mnemonic::Movzx, OpKind::Memory)
                if map.is_none()
                    && i.memory_size().size() == 1
                    && i.memory_index() != Register::None
                    && i.memory_index_scale() == 1 =>
            {
                map = Some(path.mem_constant(k, known)?);
                want = i.memory_index().full_register();
            }
            _ => return None,
        }
    }
    None
}

/// The inclusive bound a conditional jump proves on the path to the dispatch.
fn bound_from(path: &Path, jcc: usize, imm: u64) -> Option<u64> {
    let j = &path.insns[jcc];
    let fell_through = path.insns[jcc - 1].ip() == j.next_ip();
    match (j.mnemonic(), fell_through) {
        (Mnemonic::Ja, true) | (Mnemonic::Jbe, false) => Some(imm),
        (Mnemonic::Jae, true) | (Mnemonic::Jb, false) => imm.checked_sub(1),
        _ => None,
    }
}
