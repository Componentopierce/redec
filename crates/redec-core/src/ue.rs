//! Static Unreal Engine reflection, read from the file without running the game.
//!
//! UnrealHeaderTool compiles each class's reflection data into constant tables:
//! property records (name, type, flags, offset), class and struct records that
//! point at lists of them, registration entries that pair a class's
//! `StaticClass` with its name, and name -> native thunk pairs for UFunctions.
//! A runtime dumper reads the objects the engine builds from these tables; this
//! module reads the tables themselves. Layouts are those of UE 5.3 and later.
//!
//! What is not in the executable is not found: Blueprint-only classes live in the
//! game's .pak/.uasset files.

use crate::loader::Binary;
use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};
use rayon::prelude::*;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, Serialize)]
pub struct UeProperty {
    pub name: String,
    /// C++-style type, e.g. `TArray<FVector>` or `APlayerState*`.
    pub type_name: String,
    /// Byte offset in the owning object. None when the table does not hold it.
    pub offset: Option<u32>,
    /// Bit mask of a bitfield bool.
    pub bit_mask: Option<u8>,
    pub array_dim: u16,
    /// EPropertyFlags.
    pub flags: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct UeType {
    /// Prefixed C++ name: `APlayerController`, `UObject`, `FVector`.
    pub name: String,
    pub is_struct: bool,
    /// sizeof for structs; classes do not store it in these tables.
    pub size: Option<u32>,
    /// Address of the class or struct record.
    pub record: u64,
    pub properties: Vec<UeProperty>,
}

#[derive(Default, Serialize)]
pub struct UeInfo {
    pub classes: Vec<UeType>,
    pub structs: Vec<UeType>,
    /// (thunk address, `exec<Name>`) from the name -> native function tables.
    pub native_functions: Vec<(u64, String)>,
    pub property_records: usize,
    /// (structs whose bool SizeOfOuter matched their SizeOf, structs checked):
    /// how far the class sizes taken from bool records can be trusted.
    pub size_checks: (usize, usize),
}

impl UeInfo {
    pub fn find(&self, name: &str) -> Vec<&UeType> {
        let lower = name.to_ascii_lowercase();
        self.classes
            .iter()
            .chain(&self.structs)
            .filter(|t| t.name.to_ascii_lowercase().contains(&lower))
            .collect()
    }

    /// One type as C++-like text, properties in offset order.
    pub fn render(t: &UeType) -> String {
        let kind = if t.is_struct { "struct" } else { "class" };
        let size = t.size.map(|s| format!(", size {s:#x}")).unwrap_or_default();
        let mut s = format!(
            "{kind} {} {{  // {} properties{size}, record {:#x}\n",
            t.name,
            t.properties.len(),
            t.record
        );
        for p in &t.properties {
            let off = p.offset.map(|o| format!("{o:#06x}")).unwrap_or_else(|| "  ?   ".into());
            let dim = if p.array_dim > 1 { format!("[{}]", p.array_dim) } else { String::new() };
            let bit = p.bit_mask.map(|m| format!(" : 1;  // mask {m:#04x}")).unwrap_or_else(|| ";".into());
            s.push_str(&format!("    /* {off} */ {} {}{dim}{bit}\n", p.type_name, p.name));
        }
        s.push_str("};\n");
        s
    }
}

struct RawProp {
    name: String,
    gen: u8,
    offset: u16,
    array_dim: u16,
    flags: u64,
    /// The qwords after the base record: class/struct/enum/setter function.
    tail: [u64; 2],
    /// Bool records only: SizeOfOuter (u32 at +52), the owner's sizeof.
    outer_size: u32,
}

struct Mem<'a> {
    bin: &'a Binary,
    exec: Vec<(u64, u64)>,
}

impl<'a> Mem<'a> {
    fn new(bin: &'a Binary) -> Self {
        let exec = bin
            .text_sections()
            .map(|s| (s.va, s.va + s.data.len() as u64))
            .collect();
        Mem { bin, exec }
    }
    fn is_code(&self, v: u64) -> bool {
        self.exec.iter().any(|&(lo, hi)| v >= lo && v < hi)
    }
    fn is_data(&self, v: u64) -> bool {
        self.bin
            .section_at(v)
            .is_some_and(|s| !s.executable && v < s.va + s.data.len() as u64)
    }
    fn u64(&self, v: u64) -> Option<u64> {
        let b = self.bin.bytes_at(v, 8)?;
        (b.len() == 8).then(|| u64::from_le_bytes(b.try_into().unwrap()))
    }
    fn ident(&self, v: u64) -> Option<String> {
        let b = self.bin.bytes_at(v, 128)?;
        let n = b.iter().position(|&c| c == 0)?;
        valid_ident(&b[..n]).then(|| String::from_utf8_lossy(&b[..n]).into_owned())
    }
    fn wide_ident(&self, v: u64) -> Option<String> {
        let b = self.bin.bytes_at(v, 256)?;
        let mut out = Vec::new();
        for c in b.chunks_exact(2) {
            let ch = u16::from_le_bytes([c[0], c[1]]);
            if ch == 0 {
                return valid_ident(&out).then(|| String::from_utf8_lossy(&out).into_owned());
            }
            if ch > 0x7f {
                return None;
            }
            out.push(ch as u8);
        }
        None
    }
    /// RIP-relative operand targets of the first `span` bytes of code at `va`.
    fn rip_targets(&self, va: u64, span: usize) -> Vec<u64> {
        let Some(bytes) = self.bin.bytes_at(va, span) else {
            return Vec::new();
        };
        let mut dec = Decoder::with_ip(self.bin.arch.bitness(), bytes, va, DecoderOptions::NONE);
        let mut out = Vec::new();
        while dec.can_decode() {
            let i = dec.decode();
            if i.is_ip_rel_memory_operand() {
                out.push(i.ip_rel_memory_address());
            }
            // Stop at the function's end: these helpers are tiny and sit back
            // to back, so reading on would pick up the next one's references.
            if matches!(i.mnemonic(), Mnemonic::Ret | Mnemonic::Jmp | Mnemonic::Int3) {
                break;
            }
        }
        out
    }
}

fn valid_ident(b: &[u8]) -> bool {
    !b.is_empty()
        && b.len() <= 120
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_')
}

/// Every aligned qword slot in the non-executable sections, as (va, data offset).
fn data_slots(bin: &Binary) -> Vec<(u64, &[u8])> {
    bin.sections
        .iter()
        .filter(|s| !s.executable && !s.data.is_empty())
        .map(|s| (s.va, s.data.as_slice()))
        .collect()
}

fn rd(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}

/// Read every UE 5.3+ reflection table in `bin`. None when the binary has no
/// such tables. `func_starts` filters the native-function pairs to real
/// function starts.
pub fn analyze(bin: &Binary, func_starts: &HashSet<u64>) -> Option<UeInfo> {
    let mem = Mem::new(bin);
    let slots = data_slots(bin);

    // 1. Property records (FPropertyParamsBase, 5.3+):
    //    +0 NameUTF8  +8 RepNotifyFuncUTF8|0  +16 PropertyFlags  +24 GenFlags u8
    //    +28 ObjectFlags  +32 SetterFunc  +40 GetterFunc  +48 ArrayDim u16  +50 Offset u16
    let props: HashMap<u64, RawProp> = slots
        .par_iter()
        .flat_map_iter(|&(base, d)| {
            let mem = &mem;
            (0..d.len().saturating_sub(72)).step_by(8).filter_map(move |o| {
                let gen = rd(d, o + 24);
                // Low 6 bits are the property type; 0x40 is a "native" flag, so
                // mask it off before the range check or Object/Bool properties on
                // native classes (gen 0x52, 0x4c) are wrongly dropped.
                if gen & !0x7f_0000_007f != 0 || gen & 0x3f > 0x30 {
                    return None;
                }
                let array_dim = u16::from_le_bytes([d[o + 48], d[o + 49]]);
                if array_dim == 0 || array_dim > 4096 {
                    return None;
                }
                let (n, rep) = (rd(d, o), rd(d, o + 8));
                if !mem.is_data(n) || (rep != 0 && !mem.is_data(rep)) {
                    return None;
                }
                let name = mem.ident(n)?;
                if rep != 0 && mem.ident(rep).is_none() {
                    return None;
                }
                Some((
                    base + o as u64,
                    RawProp {
                        name,
                        gen: (gen & 0x7f) as u8,
                        offset: u16::from_le_bytes([d[o + 50], d[o + 51]]),
                        array_dim,
                        flags: rd(d, o + 16),
                        tail: [rd(d, o + 56), rd(d, o + 64)],
                        outer_size: if gen & 0x3f == BOOL as u64 {
                            u32::from_le_bytes(d[o + 52..o + 56].try_into().unwrap())
                        } else {
                            0
                        },
                    },
                ))
            })
        })
        .collect();
    if props.len() < 64 {
        return None;
    }
    let is_list = |pa: u64, n: usize| (0..n).all(|k| mem.u64(pa + 8 * k as u64).is_some_and(|p| props.contains_key(&p)));

    // 2. Class records (FClassParams, 5.3+):
    //    +0 ClassNoRegisterFunc  +8 ConfigName|0  +16 CppClassInfo  +24 Dependencies
    //    +32 FunctionLinkArray|0  +40 PropertyArray|0  +48 Interfaces|0
    //    +56 bits: deps:4 funcs:11 props:11 ifaces:6   +60 ClassFlags
    struct RawClass {
        record: u64,
        no_register: u64,
        props: (u64, usize),
    }
    let classes: Vec<RawClass> = slots
        .par_iter()
        .flat_map_iter(|&(base, d)| {
            let (mem, is_list) = (&mem, &is_list);
            (0..d.len().saturating_sub(64)).step_by(8).filter_map(move |o| {
                let nr = rd(d, o);
                if !mem.is_code(nr) || !mem.is_data(rd(d, o + 16)) {
                    return None;
                }
                let cfg = rd(d, o + 8);
                if cfg != 0 && mem.ident(cfg).is_none() {
                    return None;
                }
                let (fl, pa, ifc) = (rd(d, o + 32), rd(d, o + 40), rd(d, o + 48));
                let bits = u32::from_le_bytes(d[o + 56..o + 60].try_into().unwrap());
                let (nf, np, ni) = ((bits >> 4) & 0x7ff, (bits >> 15) & 0x7ff, bits >> 26);
                if (np == 0) != (pa == 0) || (nf == 0) != (fl == 0) || (ni == 0) != (ifc == 0) {
                    return None;
                }
                if np > 0 && !is_list(pa, np as usize) {
                    return None;
                }
                Some(RawClass {
                    record: base + o as u64,
                    no_register: nr,
                    props: (pa, np as usize),
                })
            })
        })
        .collect();

    // 3. Struct records (FStructParams, 5.3+):
    //    +0 Outer  +8 Super|0  +16 StructOps|0  +24 NameUTF8  +32 PropertyArray|0
    //    +40 NumProperties u16  +42 SizeOf u16  +44 AlignOf u16  +48 ObjectFlags  +52 StructFlags
    //    The record starts at Outer: Z_Construct_UScriptStruct_X loads that
    //    address, so struct properties resolve their type through it.
    struct RawStruct {
        record: u64,
        name: String,
        size: u32,
        props: (u64, usize),
    }
    let structs: Vec<RawStruct> = slots
        .par_iter()
        .flat_map_iter(|&(base, d)| {
            let (mem, is_list) = (&mem, &is_list);
            (0..d.len().saturating_sub(56)).step_by(8).filter_map(move |o| {
                let (outer, sup, ops) = (rd(d, o), rd(d, o + 8), rd(d, o + 16));
                if !mem.is_code(outer) || (sup != 0 && !mem.is_code(sup)) || (ops != 0 && !mem.is_code(ops)) {
                    return None;
                }
                let align = u16::from_le_bytes([d[o + 44], d[o + 45]]);
                if !matches!(align, 1 | 2 | 4 | 8 | 16 | 32 | 64) {
                    return None;
                }
                let pa = rd(d, o + 32);
                let np = u16::from_le_bytes([d[o + 40], d[o + 41]]) as usize;
                if (np == 0) != (pa == 0) || (np > 0 && !is_list(pa, np)) {
                    return None;
                }
                let name = mem.ident(rd(d, o + 24))?;
                Some(RawStruct {
                    record: base + o as u64,
                    name,
                    size: u16::from_le_bytes([d[o + 42], d[o + 43]]) as u32,
                    props: (pa, np),
                })
            })
        })
        .collect();
    if classes.is_empty() && structs.is_empty() {
        return None;
    }

    // 4. Class names. Registration entries (FClassRegisterCompiledInInfo) are
    //    { OuterRegister = Z_Construct_UClass_X, InnerRegister = StaticClass,
    //      Name (wide, prefixed), Info = &Z_Registration_Info_UClass_X, Version }.
    //    Z_Construct_UClass_X loads its own class record, so the record -> name
    //    link is read from code, not guessed. Info is the fallback key: each
    //    class's StaticClass reads its own registration-info block.
    let records: HashSet<u64> = classes.iter().map(|c| c.record).collect();
    let entries: Vec<(u64, u64, String)> = slots
        .par_iter()
        .flat_map_iter(|&(_, d)| {
            let mem = &mem;
            (0..d.len().saturating_sub(32)).step_by(8).filter_map(move |o| {
                let (outer, inner, nm, info) = (rd(d, o), rd(d, o + 8), rd(d, o + 16), rd(d, o + 24));
                if !mem.is_code(outer) || !mem.is_code(inner) || mem.is_code(info) || mem.bin.section_at(info).is_none() {
                    return None;
                }
                mem.wide_ident(nm).map(|w| (outer, info, w))
            })
        })
        .collect();
    let mut rec_name: HashMap<u64, String> = HashMap::new();
    let mut info_name: HashMap<u64, String> = HashMap::new();
    for (outer, info, w) in &entries {
        info_name.entry(*info).or_insert_with(|| w.clone());
        if let Some(r) = mem.rip_targets(*outer, 256).into_iter().find(|t| records.contains(t)) {
            rec_name.entry(r).or_insert_with(|| w.clone());
        }
    }
    // Fallback for records no Z_Construct pointed at: the registration-info
    // block NoRegister reads (it inlines StaticClass), or the one read by the
    // StaticClass it jumps to. Info is a struct, so a read may land 0..16 in.
    let by_info = |f: u64| -> Option<String> {
        mem.rip_targets(f, 256).into_iter().find_map(|t| {
            (0..=16u64).step_by(8).find_map(|k| info_name.get(&t.wrapping_sub(k)).cloned())
        })
    };
    let class_name = |c: &RawClass| -> Option<String> {
        if let Some(n) = rec_name.get(&c.record) {
            return Some(n.clone());
        }
        by_info(c.no_register).or_else(|| branch_targets(&mem, c.no_register, 32).into_iter().take(2).find_map(by_info))
    };
    let named_classes: Vec<(RawClass, String)> = classes
        .into_par_iter()
        .map(|c| {
            let n = class_name(&c).unwrap_or_else(|| format!("UClass_{:x}", c.record));
            (c, n)
        })
        .collect();

    // Type names for object and struct properties: a class property points at
    // the class's NoRegister; a struct property at a function that references
    // the struct record.
    let nr_name: HashMap<u64, String> = named_classes.iter().map(|(c, n)| (c.no_register, n.clone())).collect();
    let struct_at: HashMap<u64, String> = structs.iter().map(|s| (s.record, format!("F{}", s.name))).collect();
    let type_of_func = |f: u64| -> Option<String> {
        if let Some(n) = nr_name.get(&f) {
            return Some(n.clone());
        }
        // A struct's Z_Construct loads its struct record; a class's NoRegister
        // or StaticClass reads its registration-info block.
        mem.rip_targets(f, 256)
            .into_iter()
            .find_map(|t| struct_at.get(&t).cloned())
            .or_else(|| by_info(f))
    };

    let build = |pa: u64, np: usize| -> Vec<UeProperty> {
        let raw: Vec<&RawProp> = (0..np)
            .filter_map(|k| mem.u64(pa + 8 * k as u64).and_then(|p| props.get(&p)))
            .collect();
        fold_properties(&raw, &mem, &type_of_func)
    };

    let mut out = UeInfo {
        property_records: props.len(),
        ..Default::default()
    };
    // Classes do not store their size, but every bool record stores its owner's
    // (SizeOfOuter): take the most common non-zero value in the class's own list.
    let outer_size = |pa: u64, np: usize| -> Option<u32> {
        let mut seen: HashMap<u32, usize> = HashMap::new();
        for k in 0..np {
            if let Some(p) = mem.u64(pa + 8 * k as u64).and_then(|p| props.get(&p)) {
                if p.outer_size != 0 {
                    *seen.entry(p.outer_size).or_default() += 1;
                }
            }
        }
        seen.into_iter().max_by_key(|&(_, n)| n).map(|(s, _)| s)
    };
    out.classes = named_classes
        .par_iter()
        .map(|(c, n)| UeType {
            name: n.clone(),
            is_struct: false,
            size: outer_size(c.props.0, c.props.1),
            record: c.record,
            properties: build(c.props.0, c.props.1),
        })
        .collect();
    // Cross-check: for structs the bool records' SizeOfOuter must match SizeOf.
    out.size_checks = structs
        .iter()
        .filter_map(|s| outer_size(s.props.0, s.props.1).map(|o| (o == s.size) as usize))
        .fold((0, 0), |(ok, n), m| (ok + m, n + 1));
    out.structs = structs
        .par_iter()
        .map(|s| UeType {
            name: format!("F{}", s.name),
            is_struct: true,
            size: Some(s.size),
            record: s.record,
            properties: build(s.props.0, s.props.1),
        })
        .collect();
    out.classes.sort_by(|a, b| a.name.cmp(&b.name));
    out.structs.sort_by(|a, b| a.name.cmp(&b.name));

    out.native_functions = native_functions(bin, func_starts);
    Some(out)
}

/// Does the binary look like an Unreal Engine build? (a `/Script/` package name)
pub fn is_unreal(strings: &crate::strings::StringTable) -> bool {
    strings.iter().any(|s| s.text.starts_with("/Script/"))
}

/// UFunction native thunks from the `{ NameUTF8, &execName }` tables, as
/// (thunk address, `exec<Name>`). Only pairs whose code pointer is a known
/// function start are kept.
pub fn native_functions(bin: &Binary, func_starts: &HashSet<u64>) -> Vec<(u64, String)> {
    let mem = Mem::new(bin);
    let slots = data_slots(bin);
    let mut natives: Vec<(u64, String)> = slots
        .par_iter()
        .flat_map_iter(|&(_, d)| {
            let mem = &mem;
            (0..d.len().saturating_sub(16)).step_by(8).filter_map(move |o| {
                let (n, f) = (rd(d, o), rd(d, o + 8));
                if !func_starts.contains(&f) || !mem.is_data(n) {
                    return None;
                }
                // `FClassFunctionLinkInfo` arrays are `{ &Z_Construct_UFunction_X, "X" }`,
                // so entry i's name sits right before entry i+1's pointer and reads as a
                // `{ name, fn }` pair. The pointer is then a lazy UFunction getter, which
                // an exec thunk never is.
                if is_lazy_getter(mem, f) {
                    return None;
                }
                mem.ident(n).map(|name| (f, format!("exec{name}")))
            })
        })
        .collect();
    natives.sort_unstable();
    natives.dedup_by_key(|(f, _)| *f);
    natives
}

/// `static T* P; if (!P) Construct(&P, ...); return P;` opens with
/// `mov rax, [rip+P]` then `test rax, rax`, after an optional `sub rsp, N`.
/// Every `Z_Construct_*` getter UHT emits has that shape.
fn is_lazy_getter(mem: &Mem, va: u64) -> bool {
    let Some(bytes) = mem.bin.bytes_at(va, 24) else {
        return false;
    };
    let mut dec = Decoder::with_ip(mem.bin.arch.bitness(), bytes, va, DecoderOptions::NONE);
    let mut a = dec.decode();
    if a.mnemonic() == Mnemonic::Sub && a.op0_register() == Register::RSP {
        a = dec.decode();
    }
    let b = dec.decode();
    a.mnemonic() == Mnemonic::Mov
        && a.op0_register() == Register::RAX
        && a.is_ip_rel_memory_operand()
        && b.mnemonic() == Mnemonic::Test
        && b.op0_register() == Register::RAX
        && b.op1_register() == Register::RAX
}

/// Direct jmp/call targets in the first `span` bytes of code at `va`.
fn branch_targets(mem: &Mem, va: u64, span: usize) -> Vec<u64> {
    let Some(bytes) = mem.bin.bytes_at(va, span) else {
        return Vec::new();
    };
    let mut dec = Decoder::with_ip(mem.bin.arch.bitness(), bytes, va, DecoderOptions::NONE);
    let mut out = Vec::new();
    while dec.can_decode() {
        let i = dec.decode();
        if matches!(i.op0_kind(), OpKind::NearBranch32 | OpKind::NearBranch64) {
            out.push(i.near_branch_target());
        }
        if matches!(i.mnemonic(), Mnemonic::Ret | Mnemonic::Jmp) {
            break;
        }
    }
    out
}

const ARRAY: u8 = 0x16;
const MAP: u8 = 0x17;
const SET: u8 = 0x18;
const STRUCT: u8 = 0x19;
const BOOL: u8 = 0x0c;
const OPTIONAL: u8 = 0x21;

/// Turn a property list into members: container inner records (listed just
/// before their container) fold into the container's type.
fn fold_properties(raw: &[&RawProp], mem: &Mem, type_of_func: &dyn Fn(u64) -> Option<String>) -> Vec<UeProperty> {
    let base = |p: &RawProp| p.gen & 0x3f;
    let mut inner = vec![false; raw.len()];
    for i in 0..raw.len() {
        let want = match base(raw[i]) {
            MAP => 2,
            ARRAY | SET | OPTIONAL => 1,
            _ => 0,
        };
        let mut j = i;
        for _ in 0..want {
            if j == 0 {
                break;
            }
            let cand = &raw[j - 1];
            if cand.name == raw[i].name || cand.name == format!("{}_Key", raw[i].name) {
                inner[j - 1] = true;
                j -= 1;
            }
        }
    }
    let mut out = Vec::new();
    for i in 0..raw.len() {
        if inner[i] {
            continue;
        }
        let p = raw[i];
        // UHT emits a hidden byte property called UnderlyingType for every enum
        // property; it is never a user field, so drop it from the member list.
        if p.name == "UnderlyingType" {
            continue;
        }
        let type_name = match base(p) {
            MAP => {
                let (v, k) = (i.checked_sub(2).map(|j| raw[j]), i.checked_sub(1).map(|j| raw[j]));
                format!(
                    "TMap<{}, {}>",
                    k.map(|k| scalar_type(k, type_of_func)).unwrap_or_default(),
                    v.map(|v| scalar_type(v, type_of_func)).unwrap_or_default()
                )
            }
            ARRAY | SET | OPTIONAL => {
                let wrap = match base(p) {
                    ARRAY => "TArray",
                    SET => "TSet",
                    _ => "TOptional",
                };
                let e = i.checked_sub(1).map(|j| scalar_type(raw[j], type_of_func)).unwrap_or_default();
                format!("{wrap}<{e}>")
            }
            _ => scalar_type(p, type_of_func),
        };
        let (offset, bit_mask) = if base(p) == BOOL {
            bool_location(p, mem)
        } else {
            (Some(p.offset as u32), None)
        };
        out.push(UeProperty {
            name: p.name.clone(),
            type_name,
            offset,
            bit_mask,
            array_dim: p.array_dim,
            flags: p.flags,
        });
    }
    out.sort_by_key(|p| (p.offset.unwrap_or(u32::MAX), p.bit_mask.unwrap_or(0)));
    out
}

/// Offset and mask of a bool: from its SetBit function when it has one
/// (`or byte [rcx+off], mask` / `mov byte [rcx+off], 1`), else the stored offset.
fn bool_location(p: &RawProp, mem: &Mem) -> (Option<u32>, Option<u8>) {
    for &f in &p.tail {
        if !mem.is_code(f) {
            continue;
        }
        let Some(bytes) = mem.bin.bytes_at(f, 32) else { continue };
        let mut dec = Decoder::with_ip(mem.bin.arch.bitness(), bytes, f, DecoderOptions::NONE);
        // Immediates loaded into registers, for `mov eax, 80h; or [rcx+20h], ax`.
        let mut regs: HashMap<Register, u64> = HashMap::new();
        while dec.can_decode() {
            let i = dec.decode();
            if i.mnemonic() == Mnemonic::Mov && i.op0_kind() == OpKind::Register && i.op1_kind() != OpKind::Register && i.op1_kind() != OpKind::Memory {
                regs.insert(i.op0_register().full_register(), i.immediate(1));
                continue;
            }
            if i.mnemonic() == Mnemonic::Or
                && i.op0_kind() == OpKind::Memory
                && i.memory_base() == Register::RCX
                && i.memory_index() == Register::None
                && i.op1_kind() == OpKind::Register
            {
                if let Some(&v) = regs.get(&i.op1_register().full_register()) {
                    let width = i.memory_size().size() as u32;
                    let value = v & if width >= 8 { u64::MAX } else { (1u64 << (width * 8)) - 1 };
                    if value != 0 {
                        let byte = value.trailing_zeros() / 8;
                        let off = i.memory_displacement64() as u32;
                        return (Some(off + byte), Some((value >> (byte * 8)) as u8));
                    }
                }
            }
            // `or byte [rcx+off], mask` for a bitfield, `mov byte [rcx+off], 1` for
            // a plain bool. The compiler also widens bitfield writes to a word or
            // dword (`or dword [rcx+380h], 4`), so take any width and turn the
            // mask into the byte that holds the bit.
            let imm = matches!(
                i.op1_kind(),
                OpKind::Immediate8
                    | OpKind::Immediate8to16
                    | OpKind::Immediate8to32
                    | OpKind::Immediate8to64
                    | OpKind::Immediate16
                    | OpKind::Immediate32
                    | OpKind::Immediate32to64
            );
            if matches!(i.mnemonic(), Mnemonic::Or | Mnemonic::Mov)
                && i.op0_kind() == OpKind::Memory
                && i.memory_base() == Register::RCX
                && i.memory_index() == Register::None
                && matches!(i.memory_size().size(), 1 | 2 | 4 | 8)
                && imm
            {
                let off = i.memory_displacement64() as u32;
                let width = i.memory_size().size() as u32;
                let value = i.immediate(1) & if width == 8 { u64::MAX } else { (1u64 << (width * 8)) - 1 };
                if i.mnemonic() == Mnemonic::Mov {
                    return (Some(off), None);
                }
                if value == 0 {
                    break;
                }
                let byte = value.trailing_zeros() / 8;
                let mask = (value >> (byte * 8)) as u8;
                return (Some(off + byte), Some(mask));
            }
            if i.mnemonic() == Mnemonic::Ret {
                break;
            }
        }
    }
    let native = p.gen & 0x40 != 0;
    (native.then_some(p.offset as u32), None)
}

fn scalar_type(p: &RawProp, type_of_func: &dyn Fn(u64) -> Option<String>) -> String {
    let named = || p.tail.iter().find_map(|&f| type_of_func(f));
    let obj = || named().unwrap_or_else(|| "UObject".into());
    match p.gen & 0x3f {
        0x00 => "uint8".into(),
        0x01 => "int8".into(),
        0x02 => "int16".into(),
        0x03 | 0x08 => "int32".into(),
        0x04 => "int64".into(),
        0x05 => "uint16".into(),
        0x06 | 0x09 => "uint32".into(),
        0x07 => "uint64".into(),
        0x0a => "float".into(),
        0x0b | 0x20 => "double".into(),
        BOOL => "bool".into(),
        0x0d => format!("TSoftClassPtr<{}>", obj()),
        0x0e => format!("TWeakObjectPtr<{}>", obj()),
        0x0f => format!("TLazyObjectPtr<{}>", obj()),
        0x10 => format!("TSoftObjectPtr<{}>", obj()),
        0x11 => format!("TSubclassOf<{}>", obj()),
        0x12 => format!("{}*", obj()),
        0x13 => format!("TScriptInterface<{}>", obj()),
        0x14 => "FName".into(),
        0x15 => "FString".into(),
        STRUCT => named().unwrap_or_else(|| "struct".into()),
        0x1a => "FScriptDelegate".into(),
        0x1b => "FMulticastInlineDelegate".into(),
        0x1c => "FMulticastSparseDelegate".into(),
        0x1d => "FText".into(),
        0x1e => "enum".into(),
        0x1f => "TFieldPath<FField>".into(),
        g => format!("prop_{g:#x}"),
    }
}
