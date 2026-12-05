<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/wordmark-dark.svg">
    <img alt="redec" src="assets/wordmark-light.svg" width="520">
  </picture>
</p>

# redec

A fast, multithreaded decompiler engine written from scratch in Rust. It loads PE
binaries, discovers functions, builds control-flow graphs, lifts x86/x64 to an IR,
recovers structure (`if`/`else`, `while`/`do-while`), resolves strings and call
targets, and emits readable pseudo-C — from a CLI, a headless MCP server, or a GUI.

Built to be *extremely* fast: it decompiles a whole binary in parallel.

**Using it with Claude, Ghidra, or IDA?** See [docs/claude-mcp.md](docs/claude-mcp.md):
what it is for, how MCP works, setup for Claude Code and Claude Desktop, and
step-by-step handoff to the Ghidra and IDA headless MCP servers.

## Performance

Measured on a 16-core machine, release build (full decompile to pseudo-C of
*every* function, in parallel):

| Binary | Size | Functions | redec | Ghidra (same binary) |
|---|---|---|---|---|
| `halo3.dll` | 10.6 MB | 23,805 | **1.1 s (21,000 fns/s)** | ~2 min (171 fns/s) |
| Reclaimer client | 46 MB | 88,932 | **5.9 s (15,000 fns/s)** | ~7 hours |
| `msedge.dll` (Chromium) | 368 MB | 1,661,840 | **51 s (32,000 fns/s)** | days |

Load + full analysis (strings + xref sweep + function discovery) of the 368 MB,
1.66M-function `msedge.dll` takes **2.5 seconds**. The cross-reference sweep runs at
~120M instructions/sec.

A second run on 2026-12-04 (16 threads, Windows 11): `shell32.dll` (8 MB, 23,875
functions) loads in 0.16 s and fully decompiles in 2.7 s; IDA 9 took 121.5 s to
analyze the same file and Hex-Rays ran at 25 functions/s. `msedge.dll`
158.0.4370.45 (368 MB) found 907,859 functions and decompiled in 152 s. Details
in [docs/claude-mcp.md](docs/claude-mcp.md#speed).

## Workspace

- **`redec-core`** — the engine (loader, disassembly, CFG, IR lifter, dataflow,
  dominator analysis, structuring, string/name resolution, xref index).
- **`redec` (redec-cli)** — command-line front-end.
- **`redec-mcp`** — headless Model Context Protocol server (stdio JSON-RPC).
- **`redec-gui`** — iced-rs desktop app.

## Build

Requires a recent stable Rust toolchain.

```
cargo build --release
```

Binaries land in `target/release/` (`redec`, `redec-mcp`, `redec-gui`).

The optional Capstone disassembler backend is behind a feature flag:

```
cargo build --release -p redec-core --features capstone
```

## CLI

```
redec info <binary>                 # arch, sections, function/string/xref counts
redec functions <binary>            # list discovered functions
redec disasm <binary> <addr|name>   # disassemble a function
redec decomp <binary> <addr|name>   # structured pseudo-C (if/else + loops)
redec pseudo <binary> <addr|name>   # goto-form pseudo-C
redec strings <binary>              # extracted strings
redec imports <binary>              # PE imports: IAT slot, module, name/ordinal
redec constants <binary> <value>    # find a value used as a 32/64-bit immediate
redec xref <binary> <addr>          # code references to an address
redec callers <binary> <addr>       # functions that call a function
redec callees <binary> <addr>       # functions a function calls
redec audit <binary> [--json f]     # decompile everything, report what stayed unresolved
redec bench <binary>                # analysis throughput
redec decomp-all <binary> [--out d] # decompile every function in parallel
redec bindiff <a> <b>               # diff two binaries (identical/added/removed)
redec export-headers <bin> --out f  # C header of recovered prototypes (IDA-parseable)
redec export-ida <bin> --out f.py   # IDAPython: name functions + apply prototypes
redec export-ida-preload <bin> --out f.py  # IDAPython for a cold database: create + name + type
redec export-ghidra <bin> --out f.py# Ghidra Python: create + name functions
```

`<addr>` accepts hex (`0x140001000` or `140001000`), a symbol, or a `sub_xxxx` name.

## MCP server

`redec-mcp` speaks newline-delimited JSON-RPC 2.0 on stdio and exposes the tools
`redec_info`, `redec_functions`, `redec_disasm`, `redec_decompile`, `redec_xref`,
`redec_strings`, `redec_callers`, `redec_callees`, `redec_imports`. Loaded binaries
are cached, so repeated queries are instant.

Register it with Claude Code:

```
claude mcp add -s user redec -- C:/path/to/redec/target/release/redec-mcp.exe
```

`scripts/ida_apply.py` applies an `export-ida` script to a database headlessly with
idalib, for use with an IDA MCP server. Full walkthrough: [docs/claude-mcp.md](docs/claude-mcp.md).

## Dump a whole binary

```
redec dump <binary> --out <dir> [--names names.txt]
```

Writes one structured-C, goto-form pseudo-C, and disassembly file per function
(sharded by address), the same text as `all_structured.c` and `all_pseudo.c`,
and tab-separated indexes: `functions.tsv`, `calls.tsv`, `strings.tsv`,
`string_refs.tsv`, `imports.tsv`. Each function file starts with its callers,
callees, and referenced strings. `--names` takes `address name` lines and
applies them before decompiling.

## GUI

```
redec-gui [binary] [function address or name] [--view pseudo|disasm|cfg] [--names names.txt]
```

`--names` takes the same `address name` file as `redec dump`.

- Left: Functions, Strings, and Imports lists. Every row is reachable (the lists
  are virtualized) and the filter matches names and addresses. Enter opens the
  first hit.
- Right: highlighted pseudo-C, disassembly, or a CFG. Function names in the code
  are clickable. Strings and imports open a page of their references.
- CFG: drag to pan, wheel to zoom, right-click to fit. Edges are colored by
  taken, fallthrough, and jump.
- Back and forward history (Alt+Left/Right or the mouse side buttons), Ctrl+F
  for the filter, Ctrl+1/2/3 for the view, Copy for the current text.
- Open with the file dialog, a pasted path, or by dropping a file on the window.
- Loading and rendering run off the UI thread. Rendered views stay in memory, so
  going back to one is instant.

`cargo test -p redec-gui` runs headless UI tests against the real view.

## Pipeline

```
loader → disasm (iced-x86 / capstone) → function discovery → CFG
       → IR lift (condition recovery, scalar-float/SIMD ops) → dataflow (DCE,
         copy-prop, call-arg recovery) → dominators → structuring (if/else, while)
       → string/name resolution → type inference → typed pseudo-C
```

Type inference assigns each register-variable a type (int/uint with width,
`float`/`double`, pointer, `char *`) from how it is used, recovers x64 parameters
and the return type, and emits a typed signature with local declarations.

## Scope and limitations

- x86 / x64 only (the arch enum leaves room for ARM/MIPS/RISC-V).
- Type recovery is lightweight: scalar types and widths, not full struct/field
  reconstruction.
- Call-argument arity is heuristic (x64 integer convention registers).
- The Capstone backend is behind a feature flag; iced-x86 is the default.

## License

MIT — see [LICENSE](LICENSE).
