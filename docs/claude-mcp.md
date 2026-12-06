# redec with Claude, Ghidra, and IDA

This guide covers what redec is good for, how MCP connects it to Claude, how to run
it headless, and how to use it alongside the Ghidra and IDA headless MCP servers.

## What redec does

redec reads a Windows PE binary (`.exe`, `.dll`, x86 or x64) and turns its machine
code into readable pseudo-C. Along the way it builds the facts you need to find
your way around a binary:

- **Functions**: every function start, from `.pdata`, exports, and code flow.
- **Disassembly and control-flow graphs** for each function.
- **Pseudo-C** with `if`/`else` and loops recovered, strings and call targets
  resolved, and scalar types and x64 parameters inferred.
- **Cross-references**: who calls a function, what it calls, and every code
  reference to an address.
- **Strings and imports**, with the code that uses them.
- **Unreal Engine class layouts** (UE 5.3+): `redec ue` reads classes, structs,
  property offsets and UFunction names from the executable, with no game running.
  See the [README](../README.md#unreal-engine-reflection).

It does this for *every* function in parallel, so a whole binary takes seconds
rather than the minutes or hours a full Ghidra or IDA analysis takes. Results on
game binaries (Halo 3, Path of Exile 2, Kingdom Come: Deliverance II, a Unity
IL2CPP game) are in the [README](../README.md#game-binaries).

## Why it helps

Most reverse-engineering time goes into finding where to look. redec makes that
part fast:

- **Triage in seconds.** Load an 8 MB DLL and get every function, string, import,
  and xref in under a quarter of a second. Ask "which function uses this string,
  and what calls it?" without waiting for an analysis pass.
- **Grep the whole binary.** `redec dump` writes every function as pseudo-C to
  disk with call/string indexes, so `rg` or an agent can search all of it at once.
- **Diff patches.** `redec bindiff old.dll new.dll` lists identical, added, and
  removed functions, which is useful for re-finding offsets after a game update.
- **Work next to headless IDA and Ghidra.** Claude asks redec where to look, then
  hands those addresses to the IDA or Ghidra headless MCP server for the deep work.
  Addresses match across all three. Exporting redec's names into an IDA or Ghidra
  database is there if you want it, but optional.
- **Give an agent a fast decompiler.** Over MCP, Claude can ask redec questions
  about a binary and get answers back instantly. A 2 minute analysis per question
  breaks the conversation; a 0.1 s answer does not.

redec does not replace Ghidra or IDA. Their decompilers produce better output, and
they have struct recovery, debuggers, and years of heuristics. redec is the fast
search index you query next to them; they are the workbench.

## How MCP works

MCP (Model Context Protocol) is how Claude talks to local tools. An MCP server is
just a program; Claude starts it as a child process and exchanges JSON messages
with it over stdin and stdout.

```
 ┌──────────────┐  starts process   ┌──────────────┐
 │ Claude Code  │ ────────────────▶ │  redec-mcp   │
 │ (MCP client) │                   │ (MCP server) │
 │              │ ── JSON-RPC ───▶  │              │──▶ redec-core engine
 │              │ ◀── results ───── │  cache: one  │     (load, analyze,
 └──────────────┘   stdin/stdout    │  Program per │      decompile)
                                    │  binary path │
                                    └──────────────┘
```

One conversation looks like this:

1. **Handshake.** Claude sends `initialize`; redec answers with its name and
   version.
2. **Discovery.** Claude sends `tools/list`; redec answers with its tools, each
   with a description and a JSON schema for its arguments. This is how Claude
   knows `redec_decompile` exists and takes a `path` and a `target`.
3. **Calls.** When you ask something like "what does the entry point do?",
   Claude picks a tool and sends `tools/call` with arguments. redec runs it
   and returns text, which goes into Claude's context. Claude reads it and
   decides the next call: decompile a callee, list xrefs to a string, and so on.

The first call on a binary loads and analyzes it; redec keeps that `Program` in
memory, keyed by path, so every later call on the same binary is instant.

You can drive the protocol by hand to see it work. Each line is one message:

```powershell
@'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"redec_info","arguments":{"path":"C:/Windows/System32/notepad.exe"}}}
'@ | .\target\release\redec-mcp.exe
```

The third reply contains:

```
arch x86-64
image_base 0x140000000
entry 0x1400019c0
functions 518
strings 750
xrefs 10039
```

### Tools

| Tool | Arguments | Returns |
|---|---|---|
| `redec_info` | `path` | arch, image base, entry, function/string/xref counts |
| `redec_functions` | `path`, `limit` (50) | address, size, name per function |
| `redec_decompile` | `path`, `target` | structured pseudo-C |
| `redec_disasm` | `path`, `target` | disassembly |
| `redec_xref` | `path`, `target` | code references to an address (call/jump/data) |
| `redec_callers` | `path`, `target` | functions that call the target |
| `redec_callees` | `path`, `target` | functions the target calls |
| `redec_strings` | `path`, `filter`, `limit` (100) | strings with addresses; `filter` keeps those containing the text (case-insensitive) |
| `redec_imports` | `path` | IAT slot, module, import name or ordinal |

`target` is a hex address (`0x140001000` or `140001000`) or a symbol name.

## Running headless

Everything in redec runs without a window. Build once:

```powershell
cargo build --release
```

**CLI:** one command per question, plain text out, easy to script:

```powershell
.\target\release\redec.exe info    game.exe
.\target\release\redec.exe decomp  game.exe 0x1400019c0
.\target\release\redec.exe callers game.exe 0x140001260
.\target\release\redec.exe dump    game.exe --out game_dump
```

**MCP server:** `redec-mcp.exe` takes no arguments and waits for JSON-RPC on stdin.
It is meant to be started by an MCP client such as Claude Code, but anything that
can write lines to a process works.

## Connecting redec to Claude

### Claude Code

Register the server once for your user (available in every project):

```powershell
claude mcp add -s user redec -- C:/path/to/redec/target/release/redec-mcp.exe
```

Check it is connected with `claude mcp list`, or `/mcp` inside a session. Then
just ask in plain language:

> Load `D:/Games/Foo/foo.exe` with redec. Find the strings that mention "save",
> show which functions use them, and decompile the most likely save routine.

Claude will chain `redec_strings` → `redec_xref` → `redec_decompile` → `redec_callers`
on its own.

### Which model

| Work | Model | Model ID |
|---|---|---|
| Everyday triage, xrefs, reading decompiled functions | Claude Opus 5.5 or Claude Fable 5.2 | `claude-opus-5-5`, `claude-fable-5-2` |
| Hard dumps: large, packed, or IL2CPP binaries, long investigations | Claude Opus 4.7 | `claude-opus-4-7` |

Switch with `/model` inside Claude Code, or start a session with
`claude --model claude-opus-4-7`.

### Claude Desktop

Add redec to `claude_desktop_config.json` (Settings → Developer → Edit Config):

```json
{
  "mcpServers": {
    "redec": {
      "command": "C:/path/to/redec/target/release/redec-mcp.exe",
      "args": []
    }
  }
}
```

Restart Claude Desktop to load it.

### Rebuilding while Claude is running

Windows locks `redec-mcp.exe` while a Claude session is running it, so
`cargo build --release` fails with `Access is denied`. Either build into
another directory (`cargo build --release --target-dir target-dev`) and test
there, or close the session (or reconnect via `/mcp`) before rebuilding.

## Using redec with Ghidra and IDA headless MCP

Run all three as MCP servers and Claude can use each for what it does best. The
headless IDA server is [ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp) by
Duncan Ogilvie (mrexodia), can1357, and contributors, whose `idalib-mcp` runs IDA
through idalib with no window. The headless Ghidra server is
[ghidra-headless-mcp](https://github.com/mrphrazer/ghidra-headless-mcp) by Tim
Blazytko (mrphrazer), built on PyGhidra.

| Job | Use |
|---|---|
| Find functions, strings, xrefs, call paths across the whole binary | **redec**: seconds, no analysis wait |
| Decompile many functions quickly to read or search | **redec** (`redec_decompile`, `redec dump`) |
| High-quality decompile of the functions that matter | **IDA** (Hex-Rays) or **Ghidra** |
| Struct/type recovery, renaming, retyping, saved databases | **IDA** or **Ghidra** |
| Optional: bring redec's function list and names into a database | `redec export-*`, then the steps below |

A typical session: *"Use redec to find the function that reads `config.ini` and
its callers, then open the binary in the IDA headless MCP and decompile those with
Hex-Rays."*
redec narrows thousands of functions to a handful in a second; IDA spends its
time only on those.

Example registration (paths are yours):

```powershell
claude mcp add -s user redec -- C:/path/to/redec/target/release/redec-mcp.exe
claude mcp add -s user ghidra-headless-mcp -- C:/path/to/ghidra-headless-mcp/.venv/Scripts/python.exe C:/path/to/ghidra-headless-mcp/ghidra_headless_mcp.py
claude mcp add -s user ida-headless-mcp -- ida-pro-mcp --ida-rpc http://127.0.0.1:8745
```

The IDA entry is ida-pro-mcp's stdio front end talking to its headless server. Install
it with `pip install ida-pro-mcp` into the Python that has IDA 9's `idapro` package,
and start the headless side before Claude connects:

```powershell
idalib-mcp --host 127.0.0.1 --port 8745
```

Opening a binary is then the `idalib_open` tool. A small launcher script that starts
`idalib-mcp` when it is not running and then runs `ida-pro-mcp` saves the manual step.

The Ghidra server needs `GHIDRA_INSTALL_DIR` (and `JAVA_HOME`) in its environment;
add them with `-e NAME=value` on the `claude mcp add` line.

### Optional: apply redec's functions and names in Ghidra

1. Export a Ghidra script:

   ```powershell
   .\target\release\redec.exe export-ghidra game.exe --out redec_ghidra.py
   ```

2. In Claude, with the Ghidra headless MCP:
   - `program_open` the binary (`update_analysis: false` is enough; the script
     creates any function Ghidra has not found).
   - `ghidra.script` with `path` set to `redec_ghidra.py`, the `session_id`, and
     `write: true`.

   It prints `redec: named N functions (C created, F failed)`.

The same script runs in Ghidra's Script Manager or with
`analyzeHeadless <project> <name> -import game.exe -postScript redec_ghidra.py`.

On `notepad.exe` with no Ghidra analysis, the script named all 453 functions
(64 created, 0 failed).

### Optional: apply redec's functions, names, and prototypes in IDA

The IDA headless MCP has no tool for running a script unless its server is
started with `--unsafe`, so apply the export with idalib first and open the
resulting database:

1. Export an IDAPython script:

   ```powershell
   .\target\release\redec.exe export-ida game.exe --out redec_ida.py           # names + prototypes
   .\target\release\redec.exe export-ida-preload game.exe --out redec_ida.py   # also creates every function; for a cold database
   ```

2. Apply it headless (needs IDA 9 with idalib and its `idapro` Python package):

   ```powershell
   python scripts/ida_apply.py game.exe redec_ida.py
   ```

   This opens the binary with idalib, runs IDA's analysis, runs the script, and
   saves `game.exe.i64` beside it.

3. In Claude, `idalib_open` the `.i64` with `run_auto_analysis: false`.
   With `export-ida`, Hex-Rays output now uses redec's prototypes (the preload
   script leaves them off unless you set `APPLY_PROTOTYPES = True`).

In the GUI, the same script runs from File → Script file (Alt+F7).

On `notepad.exe`, IDA's open and analysis took 4.3 s and the redec script 0.7 s;
Hex-Rays then showed redec's signature (`void *sub_140001094(int64_t rcx, void *rdx)`),
and its callees used redec's argument types.

### Names back into redec

`redec dump --names` and `redec-gui --names` take a text file of `address name`
lines, so names from an IDA or Ghidra database can be exported as that file and
applied before redec decompiles.

## Prompting Claude

Give Claude the binary path, say which tool goes first, and say what you want back.
Short and direct works best. Templates:

**Triage a new dump**

> New dump at `D:/dumps/game.exe`. Use redec first: info, imports, strings. Find
> what handles save files and decompile the top candidates. Headless, no computer use.

**Find code from a string**

> With redec, find every function that uses the string `"config.ini"`, list their
> callers, and decompile the two most likely loaders.

**Narrow with redec, finish in headless IDA**

> Narrow it down with redec. Then open `game.exe` in the IDA headless MCP and give
> me Hex-Rays output for the candidates with their parameters typed.

**Narrow with redec, finish in headless Ghidra**

> Find the function with redec, then open `game.exe` in the Ghidra headless MCP,
> decompile it, and rename what it calls.

**Re-find an offset after a patch**

> The game updated. `redec bindiff old.exe new.exe`, then re-find the function at
> `0x1400A2F10` in the new build by its strings and callers. Give me the new
> offset and a byte signature, dated.

**Search the whole binary**

> `redec dump` the binary to `D:/dumps/game_redec`, then `rg` the structured C for
> every write to offset `0x2C8`.

**Unreal Engine game**

> `redec ue Game-Win64-Shipping.exe --out game_sdk.h`, then tell me which class has
> a property at offset `0x330` and what type it is, and decompile the native
> function behind `GetHealth`.

## Making redec the default

Claude follows `CLAUDE.md`. Add this to `~/.claude/CLAUDE.md` (every project) or a
project's own `CLAUDE.md`, and Claude asks redec first and uses the headless IDA
and Ghidra servers for the deep work, without being told each time:

```markdown
## Reverse engineering tools

- Default tool for questions about a binary or dump: the redec MCP (`redec_*`
  tools) or the `redec` CLI. Start with info, imports, strings, then xref, callers/callees, and
  decompile. It loads in seconds, so do not wait on an IDA or Ghidra analysis to
  find where to look.
- Deep work on what redec narrows down: ida-headless-mcp (Hex-Rays, types,
  renames) or ghidra-headless-mcp.
- redec works next to IDA and Ghidra, not as a pass into their databases. Only
  when asked, export to them: `redec export-ida-preload` plus
  `scripts/ida_apply.py` for IDA, `redec export-ghidra` plus `ghidra.script`
  (`write: true`) for Ghidra.
- Work headless. No computer use for reverse engineering.
- Binaries are read-only. Work on dumps or copies.
- Confirm anything load-bearing (offsets, struct layouts) in IDA or Ghidra before
  relying on it; redec's expressions are not validated against them.
```

The three servers must be registered (see
[Using redec with Ghidra and IDA headless MCP](#using-redec-with-ghidra-and-ida-headless-mcp)).
Check with `claude mcp list`.

## Speed

Measured 2026-12-05 on Windows 11, 16 threads, release build, after function
discovery started following code addresses in data. The `msedge.dll` row is from
2026-12-04, before that change. "Full decompile" is `redec decomp-all`: every
function to pseudo-C, in parallel.

| Binary | Size | Functions | Load + analysis | Full decompile |
|---|---|---|---|---|
| `notepad.exe` | 1 MB | 518 | 0.12 s | 0.59 s |
| `ntdll.dll` | 3 MB | 4,350 | 0.13 s | 1.11 s (3,935 fns/s) |
| `shell32.dll` | 8 MB | 31,732 | 0.20 s | 2.89 s (10,994 fns/s) |
| `msedge.dll` 158.0.4370.45 | 368 MB | 907,859 | | 152 s (5,967 fns/s) |

Small binaries are dominated by process start-up; throughput rises with size.

Against IDA on the same `shell32.dll` (IDA 9, idalib, headless):

| | redec | IDA |
|---|---|---|
| Load + analysis | 0.20 s | 121.5 s |
| Functions found | 31,732 | 34,062 |
| Decompile speed | 10,994 fns/s | 25 fns/s (Hex-Rays, 2,000-function sample) |
| Whole binary to C | 2.9 s | about 23 min (extrapolated) |

IDA finds a few more functions (mostly C++ exception-unwind stubs) and Hex-Rays
output is more polished; redec answers in
the time IDA takes to start. That gap is why the combination works: redec to
search and narrow, IDA or Ghidra to finish.
