//! redec-core: a multithreaded binary-analysis / decompilation engine.
//!
//! Pipeline: loader -> disasm -> function discovery -> CFG -> lift to IR ->
//! structural analysis -> pseudo-C emission. Each stage is a plain module so the
//! CLI, GUI and MCP front-ends all share one engine.

pub mod arch;
pub mod audit;
pub mod bindiff;
pub mod cfg;
pub mod dataflow;
pub mod disasm;
pub mod dom;
pub mod emit;
pub mod export;
pub mod func;
pub mod ir;
pub mod lift;
pub mod loader;
pub mod program;
pub mod resolve;
pub mod stack;
pub mod strings;
pub mod structure;
pub mod switch;
pub mod types;
pub mod ue;
pub mod xref;

pub use arch::Arch;
pub use cfg::{BasicBlock, Cfg, SwitchTable};
pub use disasm::{Disassembler, Flow, IcedBackend, Insn};
pub use func::Function;
pub use lift::LiftedFunction;
pub use loader::{parse_iat_map, Binary, DumpOptions, Layout};
pub use program::Program;
pub use resolve::Resolver;
pub use strings::StringTable;
pub use xref::XrefIndex;

/// Build the default disassembler backend for a binary's architecture.
pub fn default_backend(arch: Arch) -> Box<dyn Disassembler> {
    Box::new(IcedBackend::new(arch))
}

/// Full single-function decompile: CFG -> IR -> dataflow -> structured pseudo-C.
/// Pass `&Resolver::none()` to skip string/name resolution.
/// Above this many basic blocks a function gets goto-form C only: dataflow
/// cleanup and structuring grow much faster than linearly, and obfuscated
/// code (flattened or jump-chained functions of 0x100000+ bytes) would stall a
/// whole-binary run on one function.
pub const MAX_STRUCTURED_BLOCKS: usize = 5000;

pub fn decompile_function(bin: &Binary, f: &Function, res: &resolve::Resolver) -> DecompiledFunction {
    let cfg = cfg::build_fast(bin, f);
    let huge = cfg.blocks.len() > MAX_STRUCTURED_BLOCKS;
    let mut lifted = lift::lift_function(bin, &cfg, res);
    if !huge {
        dataflow::optimize(&mut lifted);
    }
    let tinfo = types::analyze(&mut lifted);
    let name = res
        .name_at(f.va)
        .map(|s| s.to_string())
        .unwrap_or_else(|| f.display_name());
    let pseudo = emit::pseudo_c(&name, &lifted, &tinfo);
    let (structured, unplaced) = if huge {
        (pseudo.clone(), 0)
    } else {
        structure::structured_c(&name, &lifted, &tinfo)
    };
    let signature = tinfo.signature(&name);
    let mut limitations = lifted.limitations.clone();
    if huge {
        limitations.push(format!(
            "{} blocks (over {MAX_STRUCTURED_BLOCKS}): dataflow cleanup and structuring skipped, goto form shown",
            cfg.blocks.len()
        ));
    }
    if unplaced > 0 {
        limitations.push(format!("{unplaced} block(s) placed outside the structure"));
    }
    let notes: String = limitations
        .iter()
        .map(|l| format!("// redec: {l}\n"))
        .collect();
    DecompiledFunction {
        va: f.va,
        cfg,
        lifted,
        pseudo_c: format!("{notes}{pseudo}"),
        structured_c: format!("{notes}{structured}"),
        signature,
        limitations,
    }
}

pub struct DecompiledFunction {
    pub va: u64,
    pub cfg: Cfg,
    pub lifted: LiftedFunction,
    /// goto-form pseudo-C (always valid).
    pub pseudo_c: String,
    /// structured pseudo-C (if/else + while recovered; goto fallback).
    pub structured_c: String,
    /// The recovered C signature, e.g. `int64_t sub_140001000(void *rcx)`.
    pub signature: String,
    /// What could not be determined. Emitted as `// redec:` lines in the output.
    pub limitations: Vec<String>,
}

pub struct DecompileAllStats {
    pub functions: usize,
    pub seconds: f64,
    pub per_sec: f64,
    pub bytes: usize,
}
