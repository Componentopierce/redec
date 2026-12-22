use anyhow::{anyhow, Context, Result};
use clap::{Args, Parser, Subcommand};
use redec_core::{cfg, parse_iat_map, DumpOptions, Layout, Program};
use std::path::PathBuf;

mod dump;

/// Flags for loading a file as a process dump of a packed or protected image.
/// Shared by the commands used to triage dumps.
#[derive(Args, Clone, Default)]
pub struct DumpArgs {
    /// Treat the file as a process dump (reconstructed, not an on-disk PE).
    /// Implied by --image-base, --layout or --iat-map.
    #[arg(long)]
    dump: bool,
    /// Runtime image base the dump was captured at, hex (e.g. 0x7ff6a0000000).
    /// Overrides the header base; IAT-map addresses are read against it.
    #[arg(long, value_name = "HEX")]
    image_base: Option<String>,
    /// Section layout: `virtual` (memory image) or `file` (on-disk). Default: auto-detect.
    #[arg(long, value_name = "virtual|file")]
    layout: Option<String>,
    /// Reconstructed IAT map (redec text or JSON) that names indirect calls.
    #[arg(long, value_name = "FILE")]
    iat_map: Option<PathBuf>,
}

impl DumpArgs {
    fn is_dump(&self) -> bool {
        self.dump || self.image_base.is_some() || self.layout.is_some() || self.iat_map.is_some()
    }

    fn options(&self) -> Result<DumpOptions> {
        let image_base = match &self.image_base {
            Some(s) => {
                let hex = s.trim().trim_start_matches("0x").trim_start_matches("0X");
                Some(u64::from_str_radix(hex, 16).with_context(|| format!("bad --image-base {s}"))?)
            }
            None => None,
        };
        let layout = match self.layout.as_deref() {
            None => None,
            Some("virtual") | Some("mem") | Some("memory") => Some(Layout::Virtual),
            Some("file") | Some("disk") => Some(Layout::File),
            Some(other) => return Err(anyhow!("bad --layout {other}, expected virtual or file")),
        };
        let iat_map = match &self.iat_map {
            Some(path) => {
                let text = std::fs::read_to_string(path)
                    .with_context(|| format!("reading IAT map {}", path.display()))?;
                parse_iat_map(&text)?
            }
            None => Vec::new(),
        };
        Ok(DumpOptions { image_base, layout, iat_map })
    }
}

/// Open a binary, as a dump when the dump flags ask for it, else normally.
fn open(binary: &PathBuf, args: &DumpArgs) -> Result<Program> {
    if args.is_dump() {
        Program::load_dump(binary, &args.options()?)
    } else {
        Program::load(binary)
    }
}

#[derive(Parser)]
#[command(name = "redec", about = "redec - a fast multithreaded Rust decompiler")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Binary overview: arch, sections, counts.
    Info {
        binary: PathBuf,
        #[command(flatten)]
        dump: DumpArgs,
    },
    /// List discovered functions.
    Functions {
        binary: PathBuf,
        #[arg(long, default_value_t = 40)]
        limit: usize,
        #[command(flatten)]
        dump: DumpArgs,
    },
    /// Disassemble the function at an address or symbol.
    Disasm {
        binary: PathBuf,
        target: String,
        #[command(flatten)]
        dump: DumpArgs,
    },
    /// Decompile to goto-form pseudo-C.
    Pseudo {
        binary: PathBuf,
        target: String,
        #[command(flatten)]
        dump: DumpArgs,
    },
    /// Decompile to C. Uses zword; --native uses redec's own lifter.
    Decomp {
        binary: PathBuf,
        target: String,
        /// redec's structured pseudo-C (implied by --dump).
        #[arg(long)]
        native: bool,
        #[command(flatten)]
        dump: DumpArgs,
    },
    /// Dump and unpack a program with MemPE. A <file> argument RUNS it.
    /// Arguments go to mempe: `redec unpack -- -p 1234 -o out`.
    Unpack {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<std::ffi::OsString>,
    },
    /// List extracted strings.
    Strings {
        binary: PathBuf,
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// List PE imports: module, name-or-ordinal, IAT slot VA.
    Imports {
        binary: PathBuf,
        #[command(flatten)]
        dump: DumpArgs,
    },
    /// Search for a numeric value as a 32-bit and 64-bit LE immediate.
    Constants { binary: PathBuf, value: String },
    /// Code references to an address.
    Xref { binary: PathBuf, target: String },
    /// Functions that call a function.
    Callers { binary: PathBuf, target: String },
    /// Functions called by a function.
    Callees { binary: PathBuf, target: String },
    /// Decompile everything, check invariants, and report what stayed unresolved.
    Audit {
        binary: PathBuf,
        /// Write the full report (chunks, jump tables) as JSON.
        #[arg(long)]
        json: Option<PathBuf>,
    },
    /// Benchmark the parallel xref sweep.
    Bench { binary: PathBuf },
    /// Decompile every function in parallel; report throughput.
    DecompAll {
        binary: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Lay the whole binary out on disk: structured C, pseudo-C, and disassembly
    /// per function, plus function, call, string, and import indexes.
    Dump {
        binary: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// File of `address name` lines to apply before decompiling.
        #[arg(long)]
        names: Option<PathBuf>,
        #[command(flatten)]
        dump: DumpArgs,
    },
    /// Diff two binaries: identical / added / removed functions.
    Bindiff { a: PathBuf, b: PathBuf },
    /// Export recovered prototypes as a C header (IDA-parseable).
    ExportHeaders {
        binary: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Export an IDAPython script that names functions and applies prototypes.
    ExportIda {
        binary: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Export an IDAPython script that creates, names, and types every function in a cold database.
    ExportIdaPreload {
        binary: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Export a Ghidra Python script that names functions and applies signatures.
    ExportGhidra {
        binary: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Unreal Engine 5.3+ reflection read from the file: classes, structs, property
    /// offsets, native function names. No game process needed.
    Ue {
        binary: PathBuf,
        /// Print the classes and structs whose name contains this text.
        #[arg(long)]
        class: Option<String>,
        /// Write every class and struct as a C++-like SDK header.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Write everything as JSON.
        #[arg(long)]
        json: Option<PathBuf>,
    },
}

fn main() -> Result<()> {
    // Exit quietly when a downstream pipe (e.g. `| head`) closes early.
    std::panic::set_hook(Box::new(|info| {
        let msg = info.to_string();
        if msg.contains("pipe is being closed") || msg.contains("Broken pipe") {
            std::process::exit(0);
        }
        eprintln!("{info}");
    }));
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Info { binary, dump } => info(&binary, &dump),
        Cmd::Functions { binary, limit, dump } => functions(&binary, limit, &dump),
        Cmd::Disasm { binary, target, dump } => disasm(&binary, &target, &dump),
        Cmd::Pseudo { binary, target, dump } => pseudo(&binary, &target, false, &dump),
        Cmd::Decomp { binary, target, native, dump } => {
            if native || dump.is_dump() {
                pseudo(&binary, &target, true, &dump)
            } else {
                decomp_zword(&binary, &target)
            }
        }
        Cmd::Unpack { args } => unpack(&args),
        Cmd::Strings { binary, limit } => strings(&binary, limit),
        Cmd::Imports { binary, dump } => imports(&binary, &dump),
        Cmd::Ue { binary, class, out, json } => ue(&binary, class, out, json),
        Cmd::Constants { binary, value } => constants(&binary, &value),
        Cmd::Xref { binary, target } => xref(&binary, &target),
        Cmd::Callers { binary, target } => callers(&binary, &target),
        Cmd::Callees { binary, target } => callees(&binary, &target),
        Cmd::Audit { binary, json } => audit(&binary, json),
        Cmd::Bench { binary } => bench(&binary),
        Cmd::DecompAll { binary, out } => decomp_all(&binary, out),
        Cmd::Dump { binary, out, names, dump } => {
            dump::dump(open(&binary, &dump)?, &out, names)
        }
        Cmd::Bindiff { a, b } => bindiff(&a, &b),
        Cmd::ExportHeaders { binary, out } => export(&binary, &out, redec_core::export::headers),
        Cmd::ExportIda { binary, out } => export(&binary, &out, redec_core::export::ida_script),
        Cmd::ExportIdaPreload { binary, out } => {
            export(&binary, &out, redec_core::export::ida_preload_script)
        }
        Cmd::ExportGhidra { binary, out } => export(&binary, &out, redec_core::export::ghidra_script),
    }
}

fn bindiff(a: &PathBuf, b: &PathBuf) -> Result<()> {
    let pa = Program::load(a)?;
    let pb = Program::load(b)?;
    let r = redec_core::bindiff::diff(&pa, &pb);
    println!("A: {}  ({} functions)", a.display(), r.total_a);
    println!("B: {}  ({} functions)", b.display(), r.total_b);
    println!("identical   {}", r.identical);
    println!("only in A   {}  (removed)", r.only_a.len());
    println!("only in B   {}  (added)", r.only_b.len());
    println!("\nsample only-in-A:");
    for va in r.only_a.iter().take(20) {
        println!("  {:#012x}  {}", va, pa.name_of(*va));
    }
    println!("sample only-in-B:");
    for va in r.only_b.iter().take(20) {
        println!("  {:#012x}  {}", va, pb.name_of(*va));
    }
    Ok(())
}

fn export(binary: &PathBuf, out: &PathBuf, f: fn(&Program) -> String) -> Result<()> {
    let p = Program::load(binary)?;
    let text = f(&p);
    std::fs::write(out, &text)?;
    println!("wrote {} ({} bytes) for {} functions", out.display(), text.len(), p.funcs.len());
    Ok(())
}

fn resolve(prog: &Program, target: &str) -> Result<u64> {
    let t = target.trim();
    let hex = t.strip_prefix("0x").unwrap_or(t);
    if let Ok(v) = u64::from_str_radix(hex, 16) {
        return Ok(v);
    }
    if let Some(sym) = prog.bin.symbols.iter().find(|s| s.name == t) {
        return Ok(sym.va);
    }
    if let Some(f) = prog.funcs.iter().find(|f| f.display_name() == t || prog.name_of(f.va) == t) {
        return Ok(f.va);
    }
    Err(anyhow!("could not resolve '{target}'"))
}

fn info(binary: &PathBuf, dump: &DumpArgs) -> Result<()> {
    let p = open(binary, dump)?;
    println!("file        {}", p.bin.path);
    println!("arch        {}", p.bin.arch.as_str());
    println!("image base  {:#x}", p.bin.image_base);
    println!("entry       {:#x}", p.bin.entry);
    if dump.is_dump() {
        let opts = dump.options()?;
        let layout = match redec_core::loader::dump_layout_of(binary, &opts)? {
            Layout::Virtual => "virtual (memory image)",
            Layout::File => "file (on-disk)",
        };
        println!("mode        dump, {layout} layout");
        println!("imports     {} ({} from IAT map)", p.bin.imports.len(), opts.iat_map.len());
    }
    println!("functions   {}", p.funcs.len());
    println!("strings     {}", p.strings.len());
    println!("xrefs       {}", p.xref.stats.refs);
    println!("\nsections:");
    for s in &p.bin.sections {
        println!(
            "  {:<10} va={:#012x} size={:>9}  {}",
            s.name,
            s.va,
            s.size,
            if s.executable { "X" } else { "-" }
        );
    }
    Ok(())
}

fn functions(binary: &PathBuf, limit: usize, dump: &DumpArgs) -> Result<()> {
    let p = open(binary, dump)?;
    println!("{} functions (showing {}):", p.funcs.len(), p.funcs.len().min(limit));
    for f in p.funcs.iter().take(limit) {
        let size = if f.end > f.va { f.end - f.va } else { 0 };
        println!("  {:#012x}  {:>7}  {}", f.va, size, p.name_of(f.va));
    }
    Ok(())
}

fn disasm(binary: &PathBuf, target: &str, dump: &DumpArgs) -> Result<()> {
    let p = open(binary, dump)?;
    let va = resolve(&p, target)?;
    let f = p.find_function(va);
    let dis = redec_core::default_backend(p.bin.arch);
    let graph = cfg::build(&p.bin, dis.as_ref(), &f);
    println!("; {} @ {:#x}  ({} blocks)", p.name_of(f.va), f.va, graph.blocks.len());
    for b in &graph.blocks {
        for ins in &b.insns {
            println!("  {:#012x}  {}", ins.va, ins.text);
        }
    }
    Ok(())
}

fn pseudo(binary: &PathBuf, target: &str, structured: bool, dump: &DumpArgs) -> Result<()> {
    let p = open(binary, dump)?;
    let va = resolve(&p, target)?;
    let f = p.find_function(va);
    let d = p.decompile(&f);
    println!(
        "// {} @ {:#x}  ({} blocks, {} insns)",
        p.name_of(f.va),
        f.va,
        d.cfg.blocks.len(),
        d.cfg.instruction_count()
    );
    print!("{}", if structured { &d.structured_c } else { &d.pseudo_c });
    Ok(())
}

fn decomp_zword(binary: &PathBuf, target: &str) -> Result<()> {
    let d = redec_zword::decompile(binary, target)?;
    println!("// zword: {}", d.status);
    if let Some(w) = d.warning {
        eprintln!("warning: {w}");
    }
    print!("{}", d.text);
    Ok(())
}

/// Run the mempe that was built beside this executable and exit with its code.
fn unpack(args: &[std::ffi::OsString]) -> Result<()> {
    let exe = std::env::current_exe()?.with_file_name("mempe.exe");
    if !exe.is_file() {
        return Err(anyhow!("{} not found: cargo build --release -p mempe", exe.display()));
    }
    let status = std::process::Command::new(exe).args(args).status()?;
    std::process::exit(status.code().unwrap_or(2));
}

fn strings(binary: &PathBuf, limit: usize) -> Result<()> {
    let p = Program::load(binary)?;
    println!("{} strings (showing {}):", p.strings.len(), p.strings.len().min(limit));
    for e in p.strings.iter().take(limit) {
        let w = if e.wide { "L" } else { " " };
        println!("  {:#012x} {} {:?}", e.va, w, e.text);
    }
    Ok(())
}

fn xref(binary: &PathBuf, target: &str) -> Result<()> {
    let p = Program::load(binary)?;
    let va = resolve(&p, target)?;
    let refs = p.xref.refs_to(va);
    println!("{} references to {:#x}:", refs.len(), va);
    for (src, kind) in refs.iter().take(200) {
        let k = match kind {
            0 => "data",
            1 => "jump",
            2 => "call",
            _ => "?",
        };
        println!("  {:#012x}  {}  (in {})", src, k, p.name_of(enclosing(&p, *src)));
    }
    Ok(())
}

fn ue(binary: &PathBuf, class: Option<String>, out: Option<PathBuf>, json: Option<PathBuf>) -> Result<()> {
    let p = Program::load(binary)?;
    let starts: std::collections::HashSet<u64> = p.funcs.iter().map(|f| f.va).collect();
    let t = std::time::Instant::now();
    let Some(info) = redec_core::ue::analyze(&p.bin, &starts) else {
        println!("no Unreal Engine 5.3+ reflection tables found");
        return Ok(());
    };
    let props: usize = info.classes.iter().chain(&info.structs).map(|c| c.properties.len()).sum();
    println!(
        "{} classes, {} structs, {} properties, {} native functions ({} property records) in {:.2}s",
        info.classes.len(),
        info.structs.len(),
        props,
        info.native_functions.len(),
        info.property_records,
        t.elapsed().as_secs_f64()
    );
    let sized = info.classes.iter().filter(|c| c.size.is_some()).count();
    println!(
        "class sizes: {sized} of {} (from bool records; checked on structs: {} of {} match SizeOf)",
        info.classes.len(),
        info.size_checks.0,
        info.size_checks.1
    );
    if let Some(q) = class {
        let hits = info.find(&q);
        println!("{} matching \"{q}\"", hits.len());
        for c in hits.iter().take(20) {
            print!("\n{}", redec_core::ue::UeInfo::render(c));
        }
    }
    if let Some(path) = out {
        let mut s = String::from("// redec: Unreal Engine reflection read statically from the executable.\n// Offsets are bytes from the start of the object.\n\n");
        for c in info.structs.iter().chain(&info.classes) {
            s.push_str(&redec_core::ue::UeInfo::render(c));
            s.push('\n');
        }
        std::fs::write(&path, s)?;
        println!("wrote {}", path.display());
    }
    if let Some(path) = json {
        std::fs::write(&path, serde_json::to_string(&info)?)?;
        println!("wrote {}", path.display());
    }
    Ok(())
}

fn imports(binary: &PathBuf, dump: &DumpArgs) -> Result<()> {
    let p = open(binary, dump)?;
    println!("{} imports:", p.bin.imports.len());
    for imp in &p.bin.imports {
        let what = match (imp.display_name(), imp.ordinal) {
            (Some(n), Some(o)) if !n.contains('#') => format!("{n} (ordinal {o})"),
            (Some(n), _) => n,
            (None, _) => "<unknown>".into(),
        };
        println!("  {:#012x}  {:<16}  {}", imp.iat_va, imp.module, what);
    }
    Ok(())
}

fn parse_value(s: &str) -> Result<u64> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(h, 16).map_err(|e| anyhow!("bad hex value '{s}': {e}"));
    }
    t.parse::<u64>().map_err(|e| anyhow!("bad value '{s}': {e}"))
}

fn constants(binary: &PathBuf, value: &str) -> Result<()> {
    let p = Program::load(binary)?;
    let v = parse_value(value)?;
    println!("searching for {:#x} ({}):", v, v);
    // A value that fits in 32 bits is matched once per address: its 64-bit form
    // is the same four bytes followed by a zero dword.
    let le32 = (v as u32).to_le_bytes();
    let le64 = v.to_le_bytes();
    let needle: &[u8] = if v <= u32::MAX as u64 { &le32 } else { &le64 };
    let mut hits = 0usize;
    for s in &p.bin.sections {
        for (i, w) in s.data.windows(needle.len()).enumerate() {
            if w != needle {
                continue;
            }
            let va = s.va + i as u64;
            let width = match needle.len() {
                8 => "64-bit",
                _ if s.data[i + 4..].starts_with(&[0; 4]) => "32/64-bit",
                _ => "32-bit",
            };
            let loc = if s.executable {
                enclosing_func(&p, va).map(|f| p.name_of(f))
            } else {
                None
            };
            println!(
                "  {:#012x}  {:<9}  {:<8}  (in {})",
                va,
                width,
                s.name,
                loc.as_deref().unwrap_or(&s.name)
            );
            hits += 1;
        }
    }
    println!("{} hits", hits);
    Ok(())
}

/// Start address of the function containing `addr`, or None.
fn enclosing_func(p: &Program, addr: u64) -> Option<u64> {
    p.containing(addr).or_else(|| {
        let i = p.funcs.partition_point(|f| f.va <= addr);
        p.funcs[..i]
            .iter()
            .rev()
            .find(|f| f.end == 0 || addr < f.end)
            .map(|f| f.va)
    })
}

fn callers(binary: &PathBuf, target: &str) -> Result<()> {
    let p = Program::load(binary)?;
    let va = resolve(&p, target)?;
    let c = p.callers(va);
    println!("{} callers of {}:", c.len(), p.name_of(va));
    for caller in c {
        println!("  {:#012x}  {}", caller, p.name_of(caller));
    }
    Ok(())
}

fn callees(binary: &PathBuf, target: &str) -> Result<()> {
    let p = Program::load(binary)?;
    let va = resolve(&p, target)?;
    let f = p.find_function(va);
    let c = p.callees(&f);
    println!("{} callees of {}:", c.len(), p.name_of(f.va));
    for callee in c {
        println!("  {:#012x}  {}", callee, p.name_of(callee));
    }
    Ok(())
}

fn enclosing(p: &Program, addr: u64) -> u64 {
    enclosing_func(p, addr).unwrap_or(addr)
}

fn audit(binary: &PathBuf, json: Option<PathBuf>) -> Result<()> {
    let p = Program::load(binary)?;
    let r = redec_core::audit::run(&p);
    let s = &r.stats;
    println!("functions            {}", s.functions);
    println!("  multi-chunk        {}", s.multi_chunk_functions);
    println!("blocks               {}", s.blocks);
    println!("instructions         {}", s.instructions);
    println!("calls                {}", s.calls);
    println!("tail calls           {}", s.tail_calls);
    println!("jump tables          {} ({} cases)", s.switches, s.switch_cases);
    println!("  sized by contents  {}", s.inferred_switches);
    println!("unresolved jumps     {}", s.unresolved_jumps);
    println!("unplaced blocks      {}", s.unplaced_blocks);
    println!("raw conditions       {}", s.raw_conditions);
    println!("call mismatches      {}", s.call_mismatches);
    println!("with limitations     {}", s.functions_with_limitations);
    println!("time                 {:.2}s ({:.0} fns/sec)", s.seconds, s.functions_per_sec);
    let hex = |v: &[u64]| v.iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>().join(" ");
    if !r.call_mismatch_examples.is_empty() {
        println!("call mismatch e.g.   {}", hex(&r.call_mismatch_examples));
    }
    if !r.unplaced_examples.is_empty() {
        println!("unplaced e.g.        {}", hex(&r.unplaced_examples));
    }
    if !r.unresolved_examples.is_empty() {
        println!("unresolved e.g.      {}", hex(&r.unresolved_examples));
    }
    if let Some(path) = json {
        std::fs::write(&path, serde_json::to_vec(&r)?)?;
        println!("wrote {}", path.display());
    }
    Ok(())
}

fn bench(binary: &PathBuf) -> Result<()> {
    let t0 = std::time::Instant::now();
    let p = Program::load(binary)?;
    let load_s = t0.elapsed().as_secs_f64();
    println!("load + analyze   {:.2}s", load_s);
    println!(
        "xref sweep       {:.2}s   {} insns   {:.1}M insn/s   {} refs",
        p.xref.stats.seconds,
        p.xref.stats.instructions,
        p.xref.stats.insns_per_sec / 1e6,
        p.xref.stats.refs
    );
    println!("functions        {}", p.funcs.len());
    println!("strings          {}", p.strings.len());
    Ok(())
}

fn decomp_all(binary: &PathBuf, out: Option<PathBuf>) -> Result<()> {
    let p = Program::load(binary)?;
    let (results, stats) = p.decompile_all();
    println!(
        "decompiled {} functions in {:.2}s = {:.0} fns/sec   ({:.1} MB of pseudo-C)",
        stats.functions,
        stats.seconds,
        stats.per_sec,
        stats.bytes as f64 / 1e6
    );
    if let Some(dir) = out {
        std::fs::create_dir_all(&dir)?;
        for (va, code) in &results {
            std::fs::write(dir.join(format!("sub_{:x}.c", va)), code)?;
        }
        println!("wrote {} files to {}", results.len(), dir.display());
    }
    Ok(())
}
