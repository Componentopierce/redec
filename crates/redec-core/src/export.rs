//! Interop exports: a C header of recovered prototypes, and scripts that apply
//! redec's names and signatures to an IDA or Ghidra database. The per-function
//! signatures are computed in parallel.

use crate::func::FuncSource;
use crate::program::Program;
use rayon::prelude::*;
use serde_json::json;

const PRELOAD_BOUNDED: u8 = 0;
const PRELOAD_FLOW: u8 = 1;
const PRELOAD_CHUNK: u8 = 2;

/// (va, name, signature) for every function, sorted by address.
fn signatures(prog: &Program) -> Vec<(u64, String, String)> {
    let mut v: Vec<(u64, String, String)> = prog
        .funcs
        .par_iter()
        .map(|f| {
            let d = prog.decompile(f);
            (f.va, prog.name_of(f.va), d.signature)
        })
        .collect();
    v.sort_by_key(|(va, _, _)| *va);
    v
}

/// A C header of recovered function prototypes, parseable by IDA (File > Load
/// file > Parse C header file) or clang.
pub fn headers(prog: &Program) -> String {
    let mut s = String::from("/* redec-exported prototypes */\n#include <stdint.h>\n\n");
    for (va, _name, sig) in signatures(prog) {
        s.push_str(&format!("{};  /* {:#x} */\n", sig, va));
    }
    s
}

/// An IDAPython script that names every discovered function and applies its
/// recovered prototype. Run via File > Script file in IDA.
pub fn ida_script(prog: &Program) -> String {
    let mut s = String::from(
        "# redec -> IDA. Run in IDA (Alt+F7 / File > Script file).\n\
         import ida_name, ida_typeinf, idc\n\n\
         def apply(ea, name, proto):\n\
         \x20   ida_name.set_name(ea, name, ida_name.SN_NOCHECK | ida_name.SN_FORCE)\n\
         \x20   try:\n\
         \x20       ida_typeinf.apply_cdecl(None, ea, proto + ';')\n\
         \x20   except Exception:\n\
         \x20       pass\n\n",
    );
    for (va, name, sig) in signatures(prog) {
        let proto = sig.replace('"', "'");
        s.push_str(&format!("apply({:#x}, {:?}, {:?})\n", va, name, proto));
    }
    s.push_str("print('redec: applied %d functions' % ");
    s.push_str(&format!("{})\n", prog.funcs.len()));
    s
}

const IDA_PRELOAD_HEADER: &str = r#"
import json, time
import ida_auto, ida_funcs, ida_ida, ida_idaapi, ida_name, ida_typeinf, ida_ua

# Prototypes are redec's inference. They slow analysis and change most Hex-Rays
# output, so they are off by default. Set True to apply them.
APPLY_PROTOTYPES = False
# Skip IDA's full stack-pointer verification pass, which shortens auto-analysis.
# Saved in the database. Set False to keep the pass.
SKIP_SP_VERIFICATION = True
BOUNDED, FLOW, CHUNK = 0, 1, 2

def redec_preload(records):
    t0 = time.time()
    created = existing = seeded = failed = named = typed = 0
    ready = []
    if SKIP_SP_VERIFICATION:
        ida_ida.inf_set_af(ida_ida.inf_get_af() & ~ida_ida.AF_VERSP)
    was_auto = ida_auto.enable_auto(False)
    try:
        for line in records.splitlines():
            if not line:
                continue
            va, end, kind, name, proto = json.loads(line)
            ea = int(va, 16)
            f = ida_funcs.get_func(ea)
            if kind == CHUNK:
                if f is None and ida_ua.create_insn(ea):
                    seeded += 1
                continue
            if f is not None:
                if f.start_ea != ea:
                    failed += 1
                    continue
                existing += 1
            else:
                ida_ua.create_insn(ea)
                limit = int(end, 16) if kind == BOUNDED else ida_idaapi.BADADDR
                if not ida_funcs.add_func(ea, limit):
                    failed += 1
                    continue
                created += 1
            ready.append((ea, name, proto))
        flags = ida_name.SN_NOCHECK | ida_name.SN_FORCE | ida_name.SN_NOWARN
        for ea, name, proto in ready:
            if name and ida_name.set_name(ea, name, flags):
                named += 1
            if APPLY_PROTOTYPES and proto and ida_typeinf.apply_cdecl(None, ea, proto + ';'):
                typed += 1
    finally:
        ida_auto.enable_auto(was_auto)
    print('redec preload: created=%d existing=%d chunks=%d failed=%d named=%d typed=%d sp_verify=%s in %.1fs'
          % (created, existing, seeded, failed, named, typed,
             'off' if SKIP_SP_VERIFICATION else 'on', time.time() - t0))

"#;

/// An IDAPython script for a cold database: creates every function redec found,
/// then names it and applies its prototype. .pdata functions are created first
/// with exact bounds. Chained .pdata entries are only seeded as code so IDA can
/// attach them to their parent, and other addresses inside a .pdata range are
/// skipped because they are not function starts.
pub fn ida_preload_script(prog: &Program) -> String {
    let pdata = &prog.bin.pdata;
    let inside_pdata = |va: u64| {
        let i = pdata.partition_point(|&(start, _)| start <= va);
        i > 0 && va < pdata[i - 1].1
    };

    let mut rows = Vec::with_capacity(prog.funcs.len());
    let mut skipped = 0usize;
    for (f, (va, name, sig)) in prog.funcs.iter().zip(signatures(prog)) {
        let kind = if f.source == FuncSource::Pdata {
            PRELOAD_BOUNDED
        } else if inside_pdata(va) {
            skipped += 1;
            continue;
        } else {
            PRELOAD_FLOW
        };
        let real_name = (name != format!("sub_{:x}", va)).then_some(name);
        let row = json!([format!("{:x}", va), format!("{:x}", f.end), kind, real_name, sig]);
        rows.push((kind, va, row.to_string().replace('\'', "\\u0027")));
    }
    for &(start, end) in pdata {
        if prog.bin.chunk_roots.contains_key(&start) {
            let row = json!([format!("{:x}", start), format!("{:x}", end), PRELOAD_CHUNK, null, null]);
            rows.push((PRELOAD_CHUNK, start, row.to_string()));
        }
    }
    rows.sort_unstable_by_key(|&(kind, va, _)| (kind, va));

    let count = |k: u8| rows.iter().filter(|r| r.0 == k).count();
    let mut s = format!(
        "# redec -> IDA preload. Open the binary in IDA, then run this file (Alt+F7).\n\
         # {} functions with exact bounds, {} from code flow, {} chained tails, {} skipped.",
        count(PRELOAD_BOUNDED),
        count(PRELOAD_FLOW),
        count(PRELOAD_CHUNK),
        skipped
    );
    s.push_str(IDA_PRELOAD_HEADER);
    s.push_str("REDEC_RECORDS = r'''\n");
    for (_, _, row) in &rows {
        s.push_str(row);
        s.push('\n');
    }
    s.push_str("'''\n\nredec_preload(REDEC_RECORDS)\n");
    s
}

/// A Ghidra Python script (Script Manager, analyzeHeadless, or PyGhidra) that
/// creates any function Ghidra has not found and names every function. The
/// recovered signature is kept as a comment on each line. Works on an analyzed
/// or a cold program; an address Ghidra refuses is counted and skipped.
pub fn ghidra_script(prog: &Program) -> String {
    let mut s = String::from(
        "# redec -> Ghidra. Run in Ghidra's Script Manager, analyzeHeadless -postScript,\n\
         # or a headless MCP's script tool. Jython and PyGhidra both work.\n\
         from ghidra.program.model.symbol import SourceType\n\
         fm = currentProgram.getFunctionManager()\n\
         st = currentProgram.getAddressFactory().getDefaultAddressSpace()\n\
         stats = {'named': 0, 'created': 0, 'failed': 0}\n\n\
         def apply(va, name):\n\
         \x20   a = st.getAddress(va)\n\
         \x20   try:\n\
         \x20       f = fm.getFunctionAt(a)\n\
         \x20       if f is None:\n\
         \x20           disassemble(a)\n\
         \x20           f = createFunction(a, name)\n\
         \x20           if f is not None:\n\
         \x20               stats['created'] += 1\n\
         \x20       if f is None:\n\
         \x20           stats['failed'] += 1\n\
         \x20           return\n\
         \x20       f.setName(name, SourceType.USER_DEFINED)\n\
         \x20       stats['named'] += 1\n\
         \x20   except Exception:\n\
         \x20       stats['failed'] += 1\n\n",
    );
    for (va, name, sig) in signatures(prog) {
        s.push_str(&format!("apply({:#x}, {:?})  # {}\n", va, name, sig));
    }
    s.push_str(
        "print('redec: named %d functions (%d created, %d failed)' % \
         (stats['named'], stats['created'], stats['failed']))\n",
    );
    s
}
