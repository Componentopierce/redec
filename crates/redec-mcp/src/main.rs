//! redec-mcp: a headless Model Context Protocol server over stdio (newline-framed
//! JSON-RPC 2.0). Exposes the redec engine as tools an agent can call. Loaded
//! binaries are cached by path so repeated queries are cheap.

use redec_core::{cfg, Program};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, BufRead, Write};

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut cache: HashMap<String, Program> = HashMap::new();

    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(req): Result<Value, _> = serde_json::from_str(&line) else {
            continue;
        };
        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");

        // Notifications (no id) get no response.
        let response = match method {
            "initialize" => Some(ok(id, initialize_result())),
            "tools/list" => Some(ok(id, json!({ "tools": tool_list() }))),
            "tools/call" => Some(handle_call(id, &req, &mut cache)),
            "ping" => Some(ok(id, json!({}))),
            "notifications/initialized" | "notifications/cancelled" => None,
            _ if id.is_some() => Some(err(id, -32601, "method not found")),
            _ => None,
        };

        if let Some(resp) = response {
            let mut out = stdout.lock();
            let _ = writeln!(out, "{}", resp);
            let _ = out.flush();
        }
    }
}

fn initialize_result() -> Value {
    json!({
        "protocolVersion": "2024-11-05",
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "redec", "version": env!("CARGO_PKG_VERSION") }
    })
}

fn tool_list() -> Value {
    let path = json!({ "type": "string", "description": "path to the binary" });
    let target = json!({ "type": "string", "description": "hex address (0x..) or symbol name" });
    json!([
        {
            "name": "redec_info",
            "description": "Binary overview: arch, sections, function count.",
            "inputSchema": { "type": "object", "properties": { "path": path }, "required": ["path"] }
        },
        {
            "name": "redec_functions",
            "description": "List discovered functions (address, size, name).",
            "inputSchema": { "type": "object", "properties": { "path": path, "limit": { "type": "integer" } }, "required": ["path"] }
        },
        {
            "name": "redec_disasm",
            "description": "Disassemble the function at an address or symbol.",
            "inputSchema": { "type": "object", "properties": { "path": path, "target": target }, "required": ["path", "target"] }
        },
        {
            "name": "redec_decompile",
            "description": "Decompile a function to C with zword; the first line says complete or partial. Falls back to redec's own lifter, which has known bugs.",
            "inputSchema": { "type": "object", "properties": { "path": path, "target": target }, "required": ["path", "target"] }
        },
        {
            "name": "redec_xref",
            "description": "List code references to an address.",
            "inputSchema": { "type": "object", "properties": { "path": path, "target": target }, "required": ["path", "target"] }
        },
        {
            "name": "redec_strings",
            "description": "List extracted strings with addresses. Pass filter to keep only strings containing that text (case-insensitive), then redec_xref an address to find the code that uses it.",
            "inputSchema": { "type": "object", "properties": { "path": path, "filter": { "type": "string", "description": "Keep only strings containing this text, case-insensitive" }, "limit": { "type": "integer" } }, "required": ["path"] }
        },
        {
            "name": "redec_callers",
            "description": "Functions that call a given function.",
            "inputSchema": { "type": "object", "properties": { "path": path, "target": target }, "required": ["path", "target"] }
        },
        {
            "name": "redec_callees",
            "description": "Functions called by a given function.",
            "inputSchema": { "type": "object", "properties": { "path": path, "target": target }, "required": ["path", "target"] }
        },
        {
            "name": "redec_imports",
            "description": "List PE imports: IAT slot VA, module, name or ordinal.",
            "inputSchema": { "type": "object", "properties": { "path": path }, "required": ["path"] }
        }
    ])
}

fn handle_call(id: Option<Value>, req: &Value, cache: &mut HashMap<String, Program>) -> Value {
    let params = req.get("params").cloned().unwrap_or(json!({}));
    let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
    let args = params.get("arguments").cloned().unwrap_or(json!({}));
    let path = args.get("path").and_then(|p| p.as_str()).unwrap_or("");

    let prog = match get_program(cache, path) {
        Ok(p) => p,
        Err(e) => return tool_text(id, format!("error loading {path}: {e}")),
    };

    let text = match name {
        "redec_info" => info_text(prog),
        "redec_functions" => {
            let limit = args.get("limit").and_then(|l| l.as_u64()).unwrap_or(50) as usize;
            functions_text(prog, limit)
        }
        "redec_disasm" => match resolve(prog, arg_target(&args)) {
            Some(va) => disasm_text(prog, va),
            None => "could not resolve target".into(),
        },
        "redec_decompile" => decompile_text(prog, arg_target(&args)),
        "redec_xref" => match resolve(prog, arg_target(&args)) {
            Some(va) => xref_text(prog, va),
            None => "could not resolve target".into(),
        },
        "redec_strings" => {
            let limit = args.get("limit").and_then(|l| l.as_u64()).unwrap_or(100) as usize;
            let filter = args.get("filter").and_then(|f| f.as_str()).unwrap_or("");
            strings_text(prog, filter, limit)
        }
        "redec_callers" => match resolve(prog, arg_target(&args)) {
            Some(va) => {
                let c = prog.callers(va);
                let mut s = format!("{} callers of {}:\n", c.len(), prog.name_of(va));
                for v in c {
                    s.push_str(&format!("{:#x}\t{}\n", v, prog.name_of(v)));
                }
                s
            }
            None => "could not resolve target".into(),
        },
        "redec_callees" => match resolve(prog, arg_target(&args)) {
            Some(va) => {
                let f = prog.find_function(va);
                let c = prog.callees(&f);
                let mut s = format!("{} callees of {}:\n", c.len(), prog.name_of(f.va));
                for v in c {
                    s.push_str(&format!("{:#x}\t{}\n", v, prog.name_of(v)));
                }
                s
            }
            None => "could not resolve target".into(),
        },
        "redec_imports" => imports_text(prog),
        other => format!("unknown tool: {other}"),
    };

    tool_text(id, text)
}

fn decompile_text(prog: &Program, target: &str) -> String {
    let va = resolve(prog, target);
    // zword also resolves names redec has no symbol for.
    let subject = va.map_or_else(|| target.to_string(), |va| format!("{va:#x}"));
    match redec_zword::decompile(std::path::Path::new(&prog.bin.path), &subject) {
        Ok(d) => {
            let warning = d.warning.map_or_else(String::new, |w| format!("// warning: {w}\n"));
            format!("// zword: {}\n{warning}{}", d.status, d.text)
        }
        Err(e) => match va {
            Some(va) => format!(
                "// zword failed ({e:#}); redec native output\n{}",
                prog.decompile(&prog.find_function(va)).structured_c
            ),
            None => format!("could not decompile: {e:#}"),
        },
    }
}

fn arg_target(args: &Value) -> &str {
    args.get("target").and_then(|t| t.as_str()).unwrap_or("")
}

fn get_program<'a>(
    cache: &'a mut HashMap<String, Program>,
    path: &str,
) -> anyhow::Result<&'a Program> {
    if !cache.contains_key(path) {
        cache.insert(path.to_string(), Program::load(path)?);
    }
    Ok(cache.get(path).unwrap())
}

fn resolve(prog: &Program, target: &str) -> Option<u64> {
    let t = target.trim();
    let hex = t.strip_prefix("0x").unwrap_or(t);
    if let Ok(v) = u64::from_str_radix(hex, 16) {
        return Some(v);
    }
    prog.bin.symbols.iter().find(|s| s.name == t).map(|s| s.va)
}

fn info_text(prog: &Program) -> String {
    format!(
        "arch {}\nimage_base {:#x}\nentry {:#x}\nfunctions {}\nstrings {}\nxrefs {}",
        prog.bin.arch.as_str(),
        prog.bin.image_base,
        prog.bin.entry,
        prog.funcs.len(),
        prog.strings.len(),
        prog.xref.stats.refs
    )
}

fn functions_text(prog: &Program, limit: usize) -> String {
    let mut s = format!("{} functions:\n", prog.funcs.len());
    for f in prog.funcs.iter().take(limit) {
        let size = if f.end > f.va { f.end - f.va } else { 0 };
        s.push_str(&format!("{:#x}\t{}\t{}\n", f.va, size, f.display_name()));
    }
    s
}

fn disasm_text(prog: &Program, va: u64) -> String {
    let f = prog.find_function(va);
    let dis = redec_core::default_backend(prog.bin.arch);
    let graph = cfg::build(&prog.bin, dis.as_ref(), &f);
    let mut s = format!("{} @ {:#x}\n", prog.name_of(f.va), f.va);
    for b in &graph.blocks {
        for ins in &b.insns {
            s.push_str(&format!("{:#x}\t{}\n", ins.va, ins.text));
        }
    }
    s
}

fn xref_text(prog: &Program, va: u64) -> String {
    let refs = prog.xref.refs_to(va);
    let mut s = format!("{} references to {:#x}\n", refs.len(), va);
    for (src, kind) in refs.iter().take(200) {
        let k = match kind {
            0 => "data",
            1 => "jump",
            2 => "call",
            _ => "?",
        };
        s.push_str(&format!("{:#x}\t{}\n", src, k));
    }
    s
}

fn strings_text(prog: &Program, filter: &str, limit: usize) -> String {
    let needle = filter.to_lowercase();
    let hits: Vec<_> = prog
        .strings
        .iter()
        .filter(|e| needle.is_empty() || e.text.to_lowercase().contains(&needle))
        .collect();
    let mut s = if needle.is_empty() {
        format!("{} strings:\n", prog.strings.len())
    } else {
        format!("{} of {} strings contain {:?}:\n", hits.len(), prog.strings.len(), filter)
    };
    for e in hits.into_iter().take(limit) {
        s.push_str(&format!("{:#x}\t{:?}\n", e.va, e.text));
    }
    s
}

fn imports_text(prog: &Program) -> String {
    let mut s = format!("{} imports:\n", prog.bin.imports.len());
    for imp in &prog.bin.imports {
        let what = match (imp.display_name(), imp.ordinal) {
            (Some(n), Some(o)) if !n.contains('#') => format!("{n} (ordinal {o})"),
            (Some(n), _) => n,
            (None, _) => "<unknown>".into(),
        };
        s.push_str(&format!("{:#x}\t{}\t{}\n", imp.iat_va, imp.module, what));
    }
    s
}

// --- JSON-RPC helpers ---

fn ok(id: Option<Value>, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn err(id: Option<Value>, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn tool_text(id: Option<Value>, text: String) -> Value {
    ok(id, json!({ "content": [ { "type": "text", "text": text } ] }))
}
