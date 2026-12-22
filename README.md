<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/wordmark-dark.svg">
    <img alt="redec" src="assets/wordmark-light.svg" width="520">
  </picture>
</p>

<p align="center">
  <img alt="redec demo: a 31 MB game and Epic's UE 5.6 binary decompiled whole, a UE class layout read with no game running, and Claude driving redec over MCP" src="media/redec-demo.gif" width="860">
</p>
<p align="center"><sub>
  A 31 MB game and Epic's UE 5.6 binary decompiled whole, a UE class layout read with no
  game running, and a fresh Claude session driving redec over MCP. Real runs from 2026-12-06;
  the sped-up parts say so on screen. 66 s, also as an <a href="media/redec-demo.mp4">MP4</a>.
</sub></p>

redec decompiles x86 and x64 Windows binaries to pseudo-C, every function at once,
in seconds. It is written from scratch in Rust and built to run headless:

- **A helper next to headless IDA and Ghidra.** redec answers the fast questions
  (where a string is used, who calls a function, every function as C to search) in
  seconds. The IDA and Ghidra headless MCP servers then take the addresses it finds
  for Hex-Rays or Ghidra decompiles, types, and renames. redec never touches their
  databases.
- **A tool for Claude.** The MCP server lets Claude search, cross-reference, and
  decompile a binary without waiting on a full analysis.
- **A CLI for scripts.** One command per question, plain text out, or the whole
  binary dumped to disk for `rg`.
- **An Unreal Engine dumper that needs no running game.** `redec ue` reads class
  layouts, property offsets and UFunction names straight from a UE 5.3+ shipping
  executable. See [Unreal Engine reflection](#unreal-engine-reflection).

A small desktop GUI is included too, but it is optional.

It loads a PE file, finds its functions, builds control-flow graphs, lifts the
machine code to an IR, recovers `if`/`else` and loops, resolves strings and call
targets, infers scalar types and x64 parameters, and prints readable C. It also
exports its function list, names, and prototypes to Ghidra and IDA.

Using it with Claude, Ghidra, or IDA? [docs/claude-mcp.md](docs/claude-mcp.md)
covers what it is for, how MCP works, which Claude model to use, setup for Claude
Code and Claude Desktop, the handoff to the Ghidra and IDA headless MCP servers,
prompts that work, and how to make redec Claude's default helper next to IDA and Ghidra.

## Speed

Full decompile to pseudo-C of every function in the binary, in parallel, on 16
cores, release build.

| Binary | Size | Functions | redec | Ghidra or IDA, same binary |
|---|---|---|---|---|
| `halo3.dll` | 10.6 MB | 23,805 | 1.1 s (21,000 fns/s) | Ghidra about 2 min (171 fns/s) |
| Reclaimer client (Rust) | 46 MB | 88,932 | 5.9 s (15,000 fns/s) | Ghidra about 7 hours |
| `shell32.dll` | 8 MB | 31,732 | 2.9 s (10,994 fns/s) | IDA 9: 121.5 s analysis (34,062 functions), Hex-Rays 25 fns/s |
| `msedge.dll` (Chromium) | 368 MB | 1,661,840 | 51 s (32,000 fns/s) | not run |

The first, second, and last rows were measured 2026-11-22; `shell32.dll` on
2026-12-04. Loading and analyzing the 368 MB `msedge.dll` (strings, xref sweep,
function discovery) takes 2.5 s, and the cross-reference sweep runs at about 120M
instructions/s.

A rerun on 2026-12-04 against a newer Edge build (158.0.4370.45) found 907,859
functions and decompiled them in 152 s. The gap from the earlier run is not
explained yet. Details in [docs/claude-mcp.md](docs/claude-mcp.md#speed).

## Game binaries

On new game dumps, redec answers the first questions: strings, imports, constants,
and xrefs narrow a 100,000-function binary to a handful of candidates before IDA or
Ghidra finishes loading. Results from 2026-11-22 to 2026-11-23 unless dated, 16 cores:

| Game binary | Build | Size | Functions | Result |
|---|---|---|---|---|
| Halo 3, `halo3.dll` | MSVC C++ | 10.6 MB | 23,805 | full decompile 1.1 s |
| Path of Exile 2, `PathOfExile.exe` (Nov 17 client) | MSVC C++ | 78.4 MB | 129,368 | load and analysis 0.63 s, full decompile 23.6 s (5,480 fns/s), 365 MB of C; measured 2026-12-05 with another process using about half the CPU. IDA's cold analysis takes 12 to 16 min |
| Kingdom Come: Deliverance II, `WHGame.dll` | CryEngine, PGO | 85 MB | 307,574 | load and analysis 0.42 s, full decompile 44.9 s (6,853 fns/s), 469 MB of C |
| KCD2 multiplayer mod DLL | MinGW GCC | 13.9 MB | 18,056 | full decompile 8.4 s; `bindiff` of two builds showed the sync core unchanged and only the actor loader grown |
| Rob Run, `GameAssembly.dll` | Unity IL2CPP | 141 MB | 401,015 | full decompile in about 6 min (1,100 to 1,300 fns/s) |
| Dirt Town | | | 25,972 | `redec dump` to disk in about 1 min |

What the runs showed:

- **Speed depends on function shape, not size.** In the November runs native C++
  decompiled at 18,000 to 21,000 functions/s, CryEngine at about 6,800, and IL2CPP
  at about 1,100. IL2CPP code is full of GC write-barrier calls and null and bounds
  checks that split each function into many tiny blocks. A native C++ run in the
  same session still hit 18,600 functions/s, so the slowdown is the code, not
  contention. The 2026-12-05 Path of Exile 2 runs reached 4,900 to 7,000
  functions/s with other work on the machine; it has not been run on an idle
  machine yet.
- **Many functions are known only by address.** Small leaf methods with no
  unwind data are reached through vtables and function tables, never by a direct
  call. Scanning data and `lea` references for code addresses found 17,069 more
  functions in Path of Exile 2 and brought `shell32.dll` from 23,875 to 31,732
  (IDA: 34,062). Most of what is still not listed are C++ exception-unwind stubs
  of 16 bytes or less.
- **Writing to disk dominates big dumps.** KCD2 decompiled in 46 s, but writing
  307,000 per-function files took 7.4 min. Use `decomp-all` without `--out` to
  measure, and `dump` when you want the files.
- **Strings land inside calls.** Assert messages and source paths resolve into the
  call arguments, as in `sub_180621545("0 == dspsBlockSize % 2", "..\\src\\pl2_encode_subroutine.c", 0x6f6)`,
  which names functions by what they check.
- **Custom code sections are found by flag, not name.** The IL2CPP build keeps its
  code in a section called `il2cpp`; redec treats any executable section as code.

## Protected binaries

Game builds wrapped in a protector: renamed sections, the exception table moved
out of `.pdata`, a second code section full of obfuscation, and single functions
of 0x100000+ bytes threaded with jumps. Measured 2026-12-05 on 16 cores with other
work using 57 to 87% of the CPU. The files were only read, never run. The last
column is [fast-decomp](https://github.com/DimitriFourny/fast-decomp), run on the
same files for comparison.

| Binary | Size | Exception-table functions | redec functions | redec full decompile | fast-decomp full decompile |
|---|---|---|---|---|---|
| `Skate.exe` | 163 MB | 321,013 | 467,175 | 46.3 s, 902 MB of C | not run |
| Modern Warfare (2019) memory dump | 553 MB | 66,083 | 122,688 | 46.7 s, 620 MB of C | 102 s, 1,014,905 functions |
| Call of Duty memory dump (2022) | 331 MB | 108,334 | 172,573 | 65.9 s, 1.05 GB of C | 58 s, 1,406,692 functions |

What redec does on them:

- **Finds a moved exception table.** It reads the table through the PE exception
  directory, as Windows does. `Skate.exe` keeps its 543,450 entries in `.text1`.
- **Ignores protector code when finding functions.** A code section with almost no
  exception-table entries is treated as the protector's: calls inside it and
  pointers into it are obfuscation, not function starts. In the Modern Warfare
  dump this leaves 365 entry points in the protector's 108 MB section instead of
  419,102 fragments.
- **Bounds functions it found without unwind data.** On x64 any function that
  moves the stack pointer has an exception-table entry, so the others are capped
  at 64 KB. Before, a 103-byte stub absorbed 3.5 MB of following code.
- **Keeps huge functions from stalling a run.** Above 5,000 basic blocks a
  function gets goto-form C with a `// redec:` note instead of dataflow cleanup
  and structuring. The 2022 dump's largest is 3.1 MB: 853 inlined copies of a
  protector check.

fast-decomp decompiles every jump-chained fragment in the protector sections as a
function, which is most of its million-plus. Every exception-table function is in
redec's list for all three.

## Unreal Engine reflection

`redec ue` reads an Unreal Engine 5.3+ shipping executable's reflection data
straight from the file: every native class and struct, each property's type and
byte offset, struct sizes and the sizes of classes that have a bool property, and
the names of the native functions behind UFunctions. It is the
class and offset SDK a runtime dumper produces, without starting the game,
injecting anything, or touching its anti-cheat.

```
redec ue <binary>                    # counts
redec ue <binary> --class Character  # print matching classes and structs
redec ue <binary> --out sdk.h        # every class and struct as a C++-style header
redec ue <binary> --json ue.json     # everything as JSON
```

Measured 2026-12-05 on `Hunger-Win64-Shipping.exe` (182 MB, UE5): 6,078 classes
(1,222 with a size), 6,035 structs, 42,448 properties and 12,412 native functions
in 0.32 s (native count re-measured 2026-12-06 after a naming fix). From its header:

```c
class ACharacter {  // 40 properties, size 0x650, record 0x148778560
    /* 0x0330 */ USkeletalMeshComponent* Mesh;
    /* 0x0338 */ UCharacterMovementComponent* CharacterMovement;
    /* 0x0340 */ UCapsuleComponent* CapsuleComponent;
    ...
};

struct FTransform {  // 3 properties, size 0x60, record 0x14a1fee78
    /* 0x0000 */ FQuat Rotation;
    /* 0x0020 */ FVector Translation;
    /* 0x0040 */ FVector Scale3D;
};
```

How it works. Unreal's header tool compiles each class's reflection into constant
tables, which the engine turns into live objects at startup; a runtime dumper reads
those objects, redec reads the tables:

- **Property records** give the name, type, flags and offset. Container element
  records fold into the container's type (`TArray<AActor*>`, `TMap<FName, float>`),
  and bitfield bools get their offset and mask from their setter function
  (`AActor`'s replication flags: `0x60`, masks 1, 4, 8, 16, ...).
- **Class and struct records** point at their property lists.
- **Registration entries** pair each class's construct function with its name. The
  construct function loads that class's record, so the name is read from code, not
  guessed. Object and struct properties get their types the same way.
- **`{ name, &execName }` tables** name the native thunk behind every UFunction.
- **Class sizes.** Class records do not store one, but every bool property's
  record stores its owner's size (`SizeOfOuter`), so a class with a bool of its
  own gets an exact size. Checked on structs, where the size is known: it matched
  1,309 of 1,309. From Hunger:

  | Class | Size |
  |---|---|
  | `AActor` | `0x2b0` |
  | `APawn` | `0x330` |
  | `ACharacter` | `0x650` |
  | `AAIController` | `0x3d0` |
  | `APlayerController` | `0x740` |
  | `UCharacterMovementComponent` | `0xfe0` |

  The sizes line up with inheritance: `ACharacter`'s first own field, `Mesh`, sits
  at `0x330`, `APawn`'s size. No field in a sized class lies past its size.

On any binary with a `/Script/` package, the decompiler uses those tables too: the
thunks show up by name (`execSetMaxNumIterations` instead of `sub_142427f00`) in
`functions`, `disasm`, `decomp`, and through MCP.

Limits: only the UE 5.3+ table layouts are parsed so far. Blueprint-only classes
live in the game's `.pak` files, not the executable, so they are not listed. A
class with no bool property of its own has no size (4,856 of 6,078 on Hunger).

## Which Claude model

For everyday work with the redec MCP server (triage, xrefs, reading decompiled
functions), use **Claude Opus 5.5** or **Claude Fable 5.2**. For hard dumps (large,
packed, or IL2CPP binaries, long investigations across thousands of functions),
use **Claude Opus 4.7**. In Claude Code, pick the model with `/model` or start with
`claude --model claude-opus-4-7`.

## Unpacking and the zword engine

`redec decomp` and the MCP `redec_decompile` use [zword](https://github.com/sai2fast/zword) (Apache-2.0).
`--native` selects redec's own lifter; `--dump` always uses it. zword's store is
`%LOCALAPPDATA%\redec\zword`, or `REDEC_STORE`.

`redec unpack` runs [MemPE](https://github.com/techlinn/MemPE) (MIT, vendored in `crates/mempe`).
Build it with `cargo build --release`. **A file argument is executed**: use a VM for untrusted files.

```
redec unpack -- -i target.exe            # identify only, does not run it
redec unpack -- -o out target.exe        # run it and dump
redec unpack -- -p 1234 -o out           # dump a running process
redec decomp out/target.exe 0x140001000
```

## Workspace

- **`redec-core`**: the engine (loader, disassembly, CFG, IR lifter, dataflow,
  dominator analysis, structuring, string and name resolution, xref index).
- **`redec` (redec-cli)**: command-line front end.
- **`redec-mcp`**: headless Model Context Protocol server (stdio JSON-RPC).
- **`redec-gui`**: optional iced-rs desktop app.

## Build

Requires a recent stable Rust toolchain.

```
cargo build --release
```

Binaries land in `target/release/` (`redec`, `redec-mcp`, `redec-gui`). For headless
use only, `cargo build --release -p redec-cli -p redec-mcp` skips the GUI.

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
redec export-ida-preload <bin> --out f.py  # IDAPython for a cold database: create + name
redec export-ghidra <bin> --out f.py# Ghidra Python: create + name functions
redec ue <bin> [--class X] [--out sdk.h] [--json f]  # Unreal Engine classes, structs, offsets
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

## Next to headless IDA and Ghidra

Register redec beside the IDA and Ghidra headless MCP servers
([ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp) and
[ghidra-headless-mcp](https://github.com/mrphrazer/ghidra-headless-mcp)). Claude asks redec
where to look, then opens the binary in IDA (`idalib_open`) or Ghidra
(`program_open`) and spends their time only on those addresses:

> Find what loads save files in `D:/dumps/game.exe` with redec, then decompile the
> top candidates with the IDA headless MCP.

The same questions from a terminal:

```
redec strings game.exe --limit 1000000 | rg -i save   # where "save" is in the binary
redec xref    game.exe 0x1412a3f40     # code that references it, and the function it is in
redec callers game.exe 0x1405b2210     # who calls that function (use the function's address)
redec decomp  game.exe 0x1405b2210     # what it does, as C
```

Addresses are the same virtual addresses IDA and Ghidra use (redec keeps the PE
image base), so they pass straight from redec to either server. For questions
across the whole binary, `redec dump` writes every function as C to disk for `rg`.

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
- Unreal Engine reflection reads UE 5.3+ layouts only; earlier engines are not
  parsed yet.

## Exporting to IDA or Ghidra (optional)

Not needed for the usual workflow. If you do want redec's function list and names
inside an IDA database (IDA 9 with idalib), headless:

```
redec export-ida-preload game.exe --out redec_ida.py   # create and name every function
python scripts/ida_apply.py game.exe redec_ida.py       # apply it; saves game.exe.i64
```

Open the `.i64` with the IDA headless MCP (`idalib_open`). The preload script
leaves redec's prototypes off, since they slow analysis and change most Hex-Rays
output; set `APPLY_PROTOTYPES = True` at its top to apply them. `redec export-ida`
names functions and applies prototypes on a database IDA has already analyzed;
run it with File > Script file or the same `ida_apply.py`. Walkthrough, timings, and the Ghidra version:
[docs/claude-mcp.md](docs/claude-mcp.md#using-redec-with-ghidra-and-ida-headless-mcp).

## GUI (optional)

Included for browsing a binary by hand. redec is mostly used headless.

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

## Credits

### Headless IDA and Ghidra

The way redec is used, beside headless IDA and Ghidra, depends on these two
servers:

- **[ida-pro-mcp](https://github.com/mrexodia/ida-pro-mcp)** by Duncan Ogilvie
  (mrexodia), can1357, and contributors (MIT). Its `idalib-mcp` server runs IDA
  headless through idalib, with Hex-Rays decompiles, types, renames, and xrefs over
  MCP.
- **[ghidra-headless-mcp](https://github.com/mrphrazer/ghidra-headless-mcp)** by
  Tim Blazytko (mrphrazer), GPL-2.0. Headless Ghidra over MCP through PyGhidra:
  program sessions, decompiles, types, and scripts.

### fast-decomp

- **[fast-decomp](https://github.com/DimitriFourny/fast-decomp)** by Dimitri
  Fourny and contributors (MIT): a static decompiler for whole x86-64 PE and ELF
  programs, also in Rust, with its own MCP server. It is the decompiler redec is
  measured against. Its function counts and whole-program speed on the same game
  binaries set the targets for redec's function discovery, its handling of
  protected dumps, and the dataflow rework. The two run side by side over MCP. redec
  contains none of its code.

### Libraries

redec stands on these projects:

- **[iced-x86](https://github.com/icedland/iced)** (MIT): the x86/x64 decoder
  behind every instruction redec reads. It is the default disassembler backend and
  the reason the xref sweep reaches 120M instructions/s.
- **[iced](https://github.com/iced-rs/iced)** (MIT), by Héctor Ramón Jiménez and
  contributors: the GUI toolkit for `redec-gui`, including `iced_test` for its
  headless UI tests. Unrelated to iced-x86 despite the name.
- **[object](https://github.com/gimli-rs/object)** (MIT or Apache-2.0): PE parsing.
- **[rayon](https://github.com/rayon-rs/rayon)** (MIT or Apache-2.0): the parallel
  decompile and xref sweep.
- **[Capstone](https://www.capstone-engine.org/)** (BSD-3-Clause): the optional
  second disassembler backend.
- **[clap](https://github.com/clap-rs/clap)**, **[serde](https://github.com/serde-rs/serde)**,
  **[anyhow](https://github.com/dtolnay/anyhow)**, **[thiserror](https://github.com/dtolnay/thiserror)**
  (MIT or Apache-2.0), **[rfd](https://github.com/PolyMeilex/rfd)** and
  **[winresource](https://github.com/BenjaminRi/winresource)** (MIT): the CLI,
  JSON, errors, file dialogs, and the exe icon.

### Reference decompilers

- **[Ghidra](https://github.com/NationalSecurityAgency/ghidra)** (NSA, Apache-2.0)
  and **[IDA Pro](https://hex-rays.com/ida-pro)** with Hex-Rays and idalib: what
  redec is measured against and works beside.

## License

MIT, see [LICENSE](LICENSE).
