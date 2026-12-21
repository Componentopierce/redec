//! A fully-loaded program: the binary plus the analysis built once (strings,
//! names, xref index, function list). Front-ends hold one `Program` and get
//! string/name resolution and xrefs for free, and the parallel whole-binary
//! decompile reuses all of it.

use crate::func::{self, FuncSource, Function};
use crate::loader::Binary;
use crate::resolve::Resolver;
use crate::strings::StringTable;
use crate::xref::XrefIndex;
use crate::{decompile_function, DecompileAllStats, DecompiledFunction};
use anyhow::{Context, Result};
use rayon::prelude::*;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;

pub struct Program {
    pub bin: Binary,
    pub strings: StringTable,
    pub names: HashMap<u64, String>,
    pub xref: XrefIndex,
    /// Functions, sorted by address.
    pub funcs: Vec<Function>,
    /// (start, end, owning function) for every chunk, sorted by start.
    chunks: Vec<(u64, u64, u64)>,
}

impl Program {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Program> {
        let p = path.as_ref();
        let bin = Binary::load(p).with_context(|| format!("loading {}", p.display()))?;
        Ok(Program::from_binary(bin))
    }

    /// Load a file as a process dump (see [`Binary::load_dump`]) and analyze it.
    pub fn load_dump<P: AsRef<Path>>(path: P, opts: &crate::loader::DumpOptions) -> Result<Program> {
        let p = path.as_ref();
        let bin =
            Binary::load_dump(p, opts).with_context(|| format!("loading dump {}", p.display()))?;
        Ok(Program::from_binary(bin))
    }

    /// Build the full analysis (strings, xrefs, functions, names) over a binary.
    pub fn from_binary(bin: Binary) -> Program {
        let strings = StringTable::build(&bin);
        let xref = XrefIndex::build(&bin);
        let protector = func::protector_ranges(&bin);
        let call_targets = func::call_targets_outside_protector(&xref, &protector);
        let data_targets = func::code_pointer_targets(&bin, &xref);
        let funcs = func::discover_with(&bin, Some(&call_targets), Some(&data_targets));

        let mut names = HashMap::new();
        for sym in &bin.symbols {
            names.insert(sym.va, sym.name.clone());
        }
        for f in &funcs {
            names.entry(f.va).or_insert_with(|| f.display_name());
        }
        // Unreal Engine builds: name UFunction native thunks (`execGetHealth`).
        if crate::ue::is_unreal(&strings) {
            let starts: std::collections::HashSet<u64> = funcs.iter().map(|f| f.va).collect();
            for (va, n) in crate::ue::native_functions(&bin, &starts) {
                let e = names.entry(va).or_insert_with(String::new);
                if e.is_empty() || e.starts_with("sub_") {
                    *e = n;
                }
            }
        }
        // Import IAT slots resolve to the imported function's name, so an
        // indirect call through a slot renders as a named call.
        for imp in &bin.imports {
            if let Some(n) = imp.display_name() {
                names.insert(imp.iat_va, n);
            }
        }

        let mut chunks: Vec<(u64, u64, u64)> = funcs
            .iter()
            .flat_map(|f| f.chunks.iter().map(move |&(s, e)| (s, e, f.va)))
            .collect();
        chunks.sort_unstable();

        Program {
            bin,
            strings,
            names,
            xref,
            funcs,
            chunks,
        }
    }

    pub fn resolver(&self) -> Resolver<'_> {
        Resolver {
            strings: Some(&self.strings),
            names: Some(&self.names),
            image_base: self.bin.image_base,
        }
    }

    pub fn find_function(&self, va: u64) -> Function {
        let owner = self.containing(va).unwrap_or(va);
        let i = self.funcs.partition_point(|f| f.va < owner);
        self.funcs
            .get(i)
            .filter(|f| f.va == owner)
            .cloned()
            .unwrap_or(Function {
                va,
                end: 0,
                name: None,
                source: FuncSource::CallTarget,
                chunks: Vec::new(),
            })
    }

    pub fn decompile(&self, f: &Function) -> DecompiledFunction {
        decompile_function(&self.bin, f, &self.resolver())
    }

    /// Decompile every function in parallel, reusing the shared resolver.
    pub fn decompile_all(&self) -> (Vec<(u64, String)>, DecompileAllStats) {
        let res = self.resolver();
        let t0 = std::time::Instant::now();
        let mut out: Vec<(u64, String)> = self
            .funcs
            .par_iter()
            .map(|f| (f.va, decompile_function(&self.bin, f, &res).structured_c))
            .collect();
        out.sort_by_key(|(va, _)| *va);
        let seconds = t0.elapsed().as_secs_f64();
        let n = out.len();
        let bytes = out.iter().map(|(_, s)| s.len()).sum();
        (
            out,
            DecompileAllStats {
                functions: n,
                seconds,
                per_sec: if seconds > 0.0 { n as f64 / seconds } else { 0.0 },
                bytes,
            },
        )
    }

    /// Functions that call into `va`.
    pub fn callers(&self, va: u64) -> Vec<u64> {
        let mut set = BTreeSet::new();
        for (src, kind) in self.xref.refs_to(va) {
            if kind == 2 {
                let f = self.enclosing(src);
                if f != 0 {
                    set.insert(f);
                }
            }
        }
        set.into_iter().collect()
    }

    /// Direct call targets inside function `f`.
    pub fn callees(&self, f: &Function) -> Vec<u64> {
        let mut set = BTreeSet::new();
        for i in 0..self.xref.src.len() {
            if self.xref.kind[i] == 2 {
                let src = self.xref.src[i];
                if f.contains(src) {
                    set.insert(self.xref.dst[i]);
                }
            }
        }
        set.into_iter().collect()
    }

    pub fn name_of(&self, va: u64) -> String {
        self.names
            .get(&va)
            .cloned()
            .unwrap_or_else(|| format!("sub_{:x}", va))
    }

    /// Start of the function owning `addr`, following chained chunks.
    pub fn containing(&self, addr: u64) -> Option<u64> {
        let i = self.chunks.partition_point(|&(s, _, _)| s <= addr);
        if i == 0 {
            return None;
        }
        let (_, end, owner) = self.chunks[i - 1];
        (addr < end).then_some(owner)
    }

    /// Start address of the function containing `addr` (nearest preceding), or 0.
    pub fn enclosing(&self, addr: u64) -> u64 {
        if let Some(owner) = self.containing(addr) {
            return owner;
        }
        let i = self.funcs.partition_point(|f| f.va <= addr);
        if i == 0 {
            return 0;
        }
        self.funcs[i - 1].va
    }
}
