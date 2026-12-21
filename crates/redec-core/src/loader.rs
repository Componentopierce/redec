use crate::arch::Arch;
use anyhow::{anyhow, Context, Result};
use object::pe;
use object::read::pe::{ImageNtHeaders, ImportTable, PeFile32, PeFile64};
use object::{LittleEndian as LE, Object, ObjectSection, ObjectSymbol, SectionKind};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;

const UNW_FLAG_CHAININFO: u8 = 4;

/// Imports that never return to their caller.
const NORETURN_IMPORTS: &[&str] = &[
    "ExitProcess",
    "ExitThread",
    "FatalExit",
    "FatalAppExitA",
    "FatalAppExitW",
    "RaiseFailFastException",
    "RtlExitUserProcess",
    "RtlExitUserThread",
    "_CxxThrowException",
    "_Exit",
    "__std_terminate",
    "_exit",
    "_invalid_parameter_noinfo_noreturn",
    "_longjmp",
    "abort",
    "exit",
    "longjmp",
    "quick_exit",
    "terminate",
];

#[derive(Serialize)]
pub struct Section {
    pub name: String,
    /// Virtual address = image_base + RVA.
    pub va: u64,
    pub size: u64,
    pub executable: bool,
    #[serde(skip)]
    pub data: Vec<u8>,
}

#[derive(Serialize, Clone)]
pub struct Symbol {
    pub name: String,
    pub va: u64,
}

/// One imported function from the PE import table.
#[derive(Serialize, Deserialize, Clone)]
pub struct Import {
    /// Virtual address of the IAT slot, i.e. the pointer that a
    /// `call qword ptr [rip+x]` targets.
    pub iat_va: u64,
    /// Importing module, e.g. "WS2_32.dll".
    pub module: String,
    /// Function name, or None if imported by ordinal.
    #[serde(default)]
    pub name: Option<String>,
    /// Ordinal, if imported by ordinal.
    #[serde(default)]
    pub ordinal: Option<u16>,
}

impl Import {
    /// Name to show for this import: the PE name, else the well-known name for
    /// a WS2_32 ordinal, else `MODULE#ordinal`.
    pub fn display_name(&self) -> Option<String> {
        if let Some(n) = &self.name {
            return Some(n.clone());
        }
        let ord = self.ordinal?;
        let stem = self
            .module
            .rsplit_once('.')
            .map_or(self.module.as_str(), |(s, _)| s);
        if stem.eq_ignore_ascii_case("ws2_32") {
            if let Some(n) = ws2_32_ordinal_name(ord) {
                return Some(n.to_string());
            }
        }
        Some(format!("{stem}#{ord}"))
    }
}

/// WS2_32 exports its classic Winsock API at fixed ordinals, and ws2_32.lib links
/// many of them by ordinal, so the PE import table carries no name for them.
fn ws2_32_ordinal_name(ordinal: u16) -> Option<&'static str> {
    Some(match ordinal {
        1 => "accept",
        2 => "bind",
        3 => "closesocket",
        4 => "connect",
        5 => "getpeername",
        6 => "getsockname",
        7 => "getsockopt",
        8 => "htonl",
        9 => "htons",
        10 => "ioctlsocket",
        11 => "inet_addr",
        12 => "inet_ntoa",
        13 => "listen",
        14 => "ntohl",
        15 => "ntohs",
        16 => "recv",
        17 => "recvfrom",
        18 => "select",
        19 => "send",
        20 => "sendto",
        21 => "setsockopt",
        22 => "shutdown",
        23 => "socket",
        51 => "gethostbyaddr",
        52 => "gethostbyname",
        53 => "getprotobyname",
        54 => "getprotobynumber",
        55 => "getservbyname",
        56 => "getservbyport",
        57 => "gethostname",
        101 => "WSAAsyncSelect",
        102 => "WSAAsyncGetHostByAddr",
        103 => "WSAAsyncGetHostByName",
        104 => "WSAAsyncGetProtoByNumber",
        105 => "WSAAsyncGetProtoByName",
        106 => "WSAAsyncGetServByPort",
        107 => "WSAAsyncGetServByName",
        108 => "WSACancelAsyncRequest",
        109 => "WSASetBlockingHook",
        110 => "WSAUnhookBlockingHook",
        111 => "WSAGetLastError",
        112 => "WSASetLastError",
        113 => "WSACancelBlockingCall",
        114 => "WSAIsBlocking",
        115 => "WSAStartup",
        116 => "WSACleanup",
        151 => "__WSAFDIsSet",
        _ => return None,
    })
}

/// How a section's bytes sit in a file that is being loaded as a process dump.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Layout {
    /// A memory image: each section's bytes live at its RVA (file offset == RVA),
    /// as a runtime dumper writes them. This is the usual shape of a raw dump.
    Virtual,
    /// On-disk layout: bytes live at `PointerToRawData`, like an unmodified PE.
    File,
}

/// Options for loading a file as a process dump of a packed or protected image
/// (e.g. one captured from a running VMProtect'd binary). See [`Binary::load_dump`].
#[derive(Clone, Default)]
pub struct DumpOptions {
    /// The runtime base the dump was captured at. Overrides the header's
    /// `ImageBase` and is the base every VA is interpreted against, including the
    /// addresses in [`DumpOptions::iat_map`]. `None` keeps the header base.
    pub image_base: Option<u64>,
    /// Force a section layout. `None` auto-detects (see [`Layout`]).
    pub layout: Option<Layout>,
    /// A reconstructed import table: IAT slot VA -> module!function. These are
    /// folded into the binary's imports and win over anything parsed from the
    /// file's own (often destroyed) import directory, so indirect calls through
    /// those slots render as named calls. Build it with [`parse_iat_map`].
    pub iat_map: Vec<Import>,
}

impl DumpOptions {
    /// True when any dump-specific option is set, i.e. the file should be treated
    /// as a dump rather than an ordinary PE.
    pub fn is_dump(&self) -> bool {
        self.image_base.is_some() || self.layout.is_some() || !self.iat_map.is_empty()
    }
}

/// A loaded binary with its sections mapped at their virtual addresses.
pub struct Binary {
    pub path: String,
    pub arch: Arch,
    pub image_base: u64,
    pub entry: u64,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    /// (start_va, end_va) pairs from the PE exception table (.pdata). Authoritative
    /// function boundaries on x64 Windows.
    pub pdata: Vec<(u64, u64)>,
    /// Imported functions parsed from the PE import table.
    pub imports: Vec<Import>,
    /// Chained .pdata entries: tail chunk start VA -> owning function start VA.
    pub chunk_roots: HashMap<u64, u64>,
    /// IAT slots of imports that never return.
    pub noreturn_slots: HashSet<u64>,
}

impl Binary {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Binary> {
        let path = path.as_ref();
        let data = std::fs::read(path)?;
        let obj = object::File::parse(&*data)?;

        let arch = match obj.architecture() {
            object::Architecture::X86_64 => Arch::X64,
            object::Architecture::I386 => Arch::X86,
            a => return Err(anyhow!("unsupported architecture: {:?}", a)),
        };

        let image_base = obj.relative_address_base();
        let entry = obj.entry();

        let mut sections = Vec::new();
        for sec in obj.sections() {
            let name = sec.name().unwrap_or("<unnamed>").to_string();
            let data = sec.data().map(|d| d.to_vec()).unwrap_or_default();
            sections.push(Section {
                name,
                va: sec.address(),
                size: sec.size(),
                executable: sec.kind() == SectionKind::Text,
                data,
            });
        }

        let mut symbols = Vec::new();
        for sym in obj.symbols() {
            if let Ok(name) = sym.name() {
                if !name.is_empty() && sym.address() != 0 {
                    symbols.push(Symbol {
                        name: name.to_string(),
                        va: sym.address(),
                    });
                }
            }
        }

        let exceptions = exception_table(arch, &data, &sections, image_base);
        let pdata = parse_pdata(&exceptions, image_base);
        let imports = parse_imports(arch, &data, image_base);
        let chunk_roots = parse_chunk_roots(&exceptions, &sections, image_base);
        let noreturn_slots = imports
            .iter()
            .filter(|i| {
                i.display_name()
                    .is_some_and(|n| NORETURN_IMPORTS.contains(&n.as_str()))
            })
            .map(|i| i.iat_va)
            .collect();

        Ok(Binary {
            path: path.display().to_string(),
            arch,
            image_base,
            entry,
            sections,
            symbols,
            pdata,
            imports,
            chunk_roots,
            noreturn_slots,
        })
    }

    /// Load a file that is a process dump of a packed or protected image.
    ///
    /// Unlike [`Binary::load`], this does not go through the `object` file reader
    /// (whose RVA-to-file mapping is wrong for a memory image, and which rejects
    /// many dumps outright). It reads the PE headers directly, lays each section
    /// out at its virtual address per `opts.layout`, applies an optional runtime
    /// base, and folds in a reconstructed IAT so indirect calls are named even
    /// when the packer destroyed the original import directory.
    pub fn load_dump<P: AsRef<Path>>(path: P, opts: &DumpOptions) -> Result<Binary> {
        let path = path.as_ref();
        let data = std::fs::read(path)?;
        let (arch, hdr_base, entry_rva, headers) = parse_pe_headers(&data)?;
        let image_base = opts.image_base.unwrap_or(hdr_base);
        let layout = opts.layout.unwrap_or_else(|| detect_layout(&headers, data.len()));

        let mut sections = Vec::new();
        for h in &headers {
            let file_off = match layout {
                Layout::Virtual => h.rva as usize,
                Layout::File => h.ptr_raw as usize,
            };
            let avail = data.len().saturating_sub(file_off);
            // In a memory image a section occupies its full virtual size; on disk
            // only the raw bytes are present. Take what the file actually holds.
            let want = match layout {
                Layout::Virtual => h.vsize.max(h.raw_size) as usize,
                Layout::File => h.raw_size as usize,
            };
            let take = want.min(avail);
            let bytes = if take > 0 {
                data[file_off..file_off + take].to_vec()
            } else {
                Vec::new()
            };
            sections.push(Section {
                name: h.name.clone(),
                va: image_base + h.rva as u64,
                size: h.vsize.max(h.raw_size) as u64,
                executable: h.executable,
                data: bytes,
            });
        }

        let exceptions = exception_table(arch, &data, &sections, image_base);
        let pdata = parse_pdata(&exceptions, image_base);
        let chunk_roots = parse_chunk_roots(&exceptions, &sections, image_base);

        // Imports parsed from the file (valid only when the directory survived and
        // the layout is on-disk), then the reconstructed map, which overrides by
        // IAT slot. A dumped, protected image usually relies on the map alone.
        let mut by_slot: HashMap<u64, Import> = HashMap::new();
        if layout == Layout::File {
            for imp in parse_imports(arch, &data, image_base) {
                by_slot.insert(imp.iat_va, imp);
            }
        }
        for imp in &opts.iat_map {
            by_slot.insert(imp.iat_va, imp.clone());
        }
        let mut imports: Vec<Import> = by_slot.into_values().collect();
        imports.sort_by_key(|i| i.iat_va);

        let noreturn_slots = imports
            .iter()
            .filter(|i| {
                i.display_name()
                    .is_some_and(|n| NORETURN_IMPORTS.contains(&n.as_str()))
            })
            .map(|i| i.iat_va)
            .collect();

        Ok(Binary {
            path: path.display().to_string(),
            arch,
            image_base,
            entry: image_base + entry_rva as u64,
            sections,
            // A dump carries no COFF symbol table; names come from the IAT map.
            symbols: Vec::new(),
            pdata,
            imports,
            chunk_roots,
            noreturn_slots,
        })
    }

    pub fn section_at(&self, va: u64) -> Option<&Section> {
        self.sections
            .iter()
            .find(|s| va >= s.va && va < s.va + s.size.max(s.data.len() as u64))
    }

    /// Up to `len` bytes starting at `va`, clamped to the end of the owning section.
    pub fn bytes_at(&self, va: u64, len: usize) -> Option<&[u8]> {
        let s = self.section_at(va)?;
        let off = (va - s.va) as usize;
        if off >= s.data.len() {
            return None;
        }
        let end = (off + len).min(s.data.len());
        Some(&s.data[off..end])
    }

    pub fn text_sections(&self) -> impl Iterator<Item = &Section> {
        self.sections.iter().filter(|s| s.executable)
    }

    pub fn symbol_name(&self, va: u64) -> Option<&str> {
        self.symbols
            .iter()
            .find(|s| s.va == va)
            .map(|s| s.name.as_str())
    }
}

/// Bytes of the PE exception table, found the way the loader finds it: through
/// the exception data directory, wherever the section holding it is named.
/// Protected builds often move it out of `.pdata`. Falls back to a `.pdata`
/// section when the directory is missing or unreadable.
fn exception_table(arch: Arch, data: &[u8], sections: &[Section], image_base: u64) -> Vec<u8> {
    if arch == Arch::X64 {
        if let Ok(pe) = PeFile64::parse(data) {
            if let Some(dir) = pe.data_directory(pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
                let (rva, size) = dir.address_range();
                let va = image_base + rva as u64;
                if size > 0 {
                    if let Some(s) = sections
                        .iter()
                        .find(|s| va >= s.va && va < s.va + s.data.len() as u64)
                    {
                        let off = (va - s.va) as usize;
                        if let Some(b) = s.data.get(off..off + size as usize) {
                            return b.to_vec();
                        }
                    }
                }
            }
        }
    }
    sections
        .iter()
        .find(|s| s.name == ".pdata")
        .map(|s| s.data.clone())
        .unwrap_or_default()
}

/// Parse the PE exception table. Each IMAGE_RUNTIME_FUNCTION_ENTRY is 12 bytes:
/// BeginAddress (RVA u32), EndAddress (RVA u32), UnwindInfoAddress (RVA u32).
fn parse_pdata(table: &[u8], image_base: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let d = table;
    let mut i = 0;
    while i + 12 <= d.len() {
        let begin = u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]) as u64;
        let end = u32::from_le_bytes([d[i + 4], d[i + 5], d[i + 6], d[i + 7]]) as u64;
        if begin != 0 && end > begin {
            out.push((image_base + begin, image_base + end));
        }
        i += 12;
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Map each chained .pdata entry to the function that owns it, following chains
/// of UNW_FLAG_CHAININFO (and indirect entries) to the root.
fn parse_chunk_roots(table: &[u8], sections: &[Section], image_base: u64) -> HashMap<u64, u64> {
    let mut out = HashMap::new();
    let read = |rva: u64, len: usize| -> Option<&[u8]> {
        let va = image_base + rva;
        let s = sections
            .iter()
            .find(|s| va >= s.va && va < s.va + s.data.len() as u64)?;
        s.data.get((va - s.va) as usize..(va - s.va) as usize + len)
    };
    let read_u32 = |rva: u64| -> Option<u32> {
        read(rva, 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };

    let mut parent: HashMap<u32, u32> = HashMap::new();
    for e in table.chunks_exact(12) {
        let begin = u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
        let unwind = u32::from_le_bytes([e[8], e[9], e[10], e[11]]) as u64;
        if begin == 0 {
            continue;
        }
        let up = if unwind & 1 != 0 {
            read_u32(unwind & !1)
        } else {
            read(unwind, 4).and_then(|h| {
                if (h[0] >> 3) & UNW_FLAG_CHAININFO == 0 {
                    return None;
                }
                let codes = (h[2] as u64 + 1) & !1;
                read_u32(unwind + 4 + codes * 2)
            })
        };
        if let Some(p) = up {
            if p != 0 && p != begin {
                parent.insert(begin, p);
            }
        }
    }

    for &start in parent.keys() {
        let mut root = start;
        for _ in 0..32 {
            match parent.get(&root) {
                Some(&p) => root = p,
                None => break,
            }
        }
        if root != start && !parent.contains_key(&root) {
            out.insert(image_base + start as u64, image_base + root as u64);
        }
    }
    out
}

/// Parse the PE import table into a flat list of imported functions, computing
/// each thunk's IAT slot VA (image_base + FirstThunk RVA + index * pointer_size).
fn parse_imports(arch: Arch, data: &[u8], image_base: u64) -> Vec<Import> {
    match arch {
        Arch::X64 => match PeFile64::parse(data) {
            Ok(pe) => match pe.import_table() {
                Ok(Some(table)) => {
                    collect_imports::<pe::ImageNtHeaders64>(&table, image_base, 8)
                }
                _ => Vec::new(),
            },
            Err(_) => Vec::new(),
        },
        Arch::X86 => match PeFile32::parse(data) {
            Ok(pe) => match pe.import_table() {
                Ok(Some(table)) => {
                    collect_imports::<pe::ImageNtHeaders32>(&table, image_base, 4)
                }
                _ => Vec::new(),
            },
            Err(_) => Vec::new(),
        },
    }
}

/// One PE section header, read straight from the file (dump-tolerant).
struct SecHdr {
    name: String,
    rva: u32,
    vsize: u32,
    ptr_raw: u32,
    raw_size: u32,
    executable: bool,
}

const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

fn rd_u16(d: &[u8], o: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        d.get(o..o + 2).context("truncated PE header")?.try_into().unwrap(),
    ))
}
fn rd_u32(d: &[u8], o: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        d.get(o..o + 4).context("truncated PE header")?.try_into().unwrap(),
    ))
}
fn rd_u64(d: &[u8], o: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        d.get(o..o + 8).context("truncated PE header")?.try_into().unwrap(),
    ))
}

/// Parse a PE's headers by hand: architecture, image base, entry RVA and section
/// table. Tolerant of dumps that the `object` reader rejects, because it only
/// touches the headers, never section payloads.
fn parse_pe_headers(data: &[u8]) -> Result<(Arch, u64, u32, Vec<SecHdr>)> {
    if data.get(0..2) != Some(b"MZ") {
        return Err(anyhow!("not a PE image (no MZ signature)"));
    }
    let e_lfanew = rd_u32(data, 0x3c)? as usize;
    if data.get(e_lfanew..e_lfanew + 4) != Some(b"PE\0\0") {
        return Err(anyhow!("not a PE image (no PE signature at e_lfanew)"));
    }
    let coff = e_lfanew + 4;
    let machine = rd_u16(data, coff)?;
    let num_sections = rd_u16(data, coff + 2)? as usize;
    let size_opt = rd_u16(data, coff + 16)? as usize;
    let opt = coff + 20;
    let arch = match machine {
        0x8664 => Arch::X64,
        0x014c => Arch::X86,
        m => return Err(anyhow!("unsupported machine 0x{m:04x}")),
    };
    let magic = rd_u16(data, opt)?;
    let entry_rva = rd_u32(data, opt + 16)?;
    let image_base = match magic {
        0x20b => rd_u64(data, opt + 24)?,      // PE32+
        0x10b => rd_u32(data, opt + 28)? as u64, // PE32
        m => return Err(anyhow!("unknown optional-header magic 0x{m:04x}")),
    };

    let mut sec_off = opt + size_opt;
    let mut headers = Vec::with_capacity(num_sections);
    for _ in 0..num_sections {
        let h = data
            .get(sec_off..sec_off + 40)
            .context("truncated PE section table")?;
        let raw_name = &h[0..8];
        let end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&raw_name[..end]).into_owned();
        let characteristics = u32::from_le_bytes(h[36..40].try_into().unwrap());
        headers.push(SecHdr {
            name,
            vsize: u32::from_le_bytes(h[8..12].try_into().unwrap()),
            rva: u32::from_le_bytes(h[12..16].try_into().unwrap()),
            raw_size: u32::from_le_bytes(h[16..20].try_into().unwrap()),
            ptr_raw: u32::from_le_bytes(h[20..24].try_into().unwrap()),
            executable: characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE) != 0,
        });
        sec_off += 40;
    }
    Ok((arch, image_base, entry_rva, headers))
}

/// The section layout [`Binary::load_dump`] would use for this file under `opts`:
/// the forced layout if set, otherwise the auto-detected one.
pub fn dump_layout_of<P: AsRef<Path>>(path: P, opts: &DumpOptions) -> Result<Layout> {
    if let Some(l) = opts.layout {
        return Ok(l);
    }
    let data = std::fs::read(path)?;
    let (_, _, _, headers) = parse_pe_headers(&data)?;
    Ok(detect_layout(&headers, data.len()))
}

/// Guess whether a dump's section bytes are laid out virtually (at their RVAs) or
/// on disk (at `PointerToRawData`). A dumper typically sets `PointerToRawData`
/// equal to the RVA, or leaves raw pointers that no longer fit the file.
fn detect_layout(headers: &[SecHdr], file_len: usize) -> Layout {
    let (mut virt, mut file) = (0usize, 0usize);
    for s in headers.iter().filter(|s| s.rva != 0) {
        let raw_fits = s.ptr_raw != 0
            && (s.ptr_raw as usize)
                .checked_add(s.raw_size as usize)
                .is_some_and(|e| e <= file_len);
        if s.ptr_raw == s.rva {
            virt += 1;
        } else if raw_fits {
            file += 1;
        } else if (s.rva as usize) < file_len {
            virt += 1;
        }
    }
    if virt > file {
        Layout::Virtual
    } else {
        Layout::File
    }
}

/// Parse a reconstructed IAT map into imports. Accepts either JSON (an array of
/// `{iat_va, module, name?, ordinal?}`) or one import per line:
///
/// ```text
/// # iat_va        module        name-or-#ordinal
/// 0x140200000     KERNEL32.dll  CreateFileW
/// 0x140200008     KERNEL32.dll  CloseHandle
/// 0x140200010     WS2_32.dll    #115
/// ```
///
/// Addresses are hex (`0x` optional). Fields may be separated by spaces, tabs or
/// commas. A line whose first non-blank character is `#` is a comment. The
/// addresses are IAT slot VAs in the same base as the dump (see
/// [`DumpOptions::image_base`]).
pub fn parse_iat_map(input: &str) -> Result<Vec<Import>> {
    let trimmed = input.trim_start();
    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        let imports: Vec<Import> =
            serde_json::from_str(trimmed).context("parsing IAT map as JSON")?;
        return Ok(imports);
    }
    let mut out = Vec::new();
    for (n, line) in input.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split([' ', '\t', ',']).filter(|s| !s.is_empty());
        let va_tok = parts
            .next()
            .with_context(|| format!("IAT map line {}: empty", n + 1))?;
        let module = parts
            .next()
            .with_context(|| format!("IAT map line {}: missing module", n + 1))?;
        let hex = va_tok.trim_start_matches("0x").trim_start_matches("0X");
        let iat_va = u64::from_str_radix(hex, 16)
            .with_context(|| format!("IAT map line {}: bad address {va_tok}", n + 1))?;
        let (name, ordinal) = match parts.next() {
            Some(sym) if sym.starts_with('#') => {
                let ord = sym[1..]
                    .parse::<u16>()
                    .with_context(|| format!("IAT map line {}: bad ordinal {sym}", n + 1))?;
                (None, Some(ord))
            }
            Some(sym) => (Some(sym.to_string()), None),
            None => (None, None),
        };
        out.push(Import {
            iat_va,
            module: module.to_string(),
            name,
            ordinal,
        });
    }
    Ok(out)
}

fn collect_imports<Pe: ImageNtHeaders>(
    table: &ImportTable,
    image_base: u64,
    ptr_size: u64,
) -> Vec<Import> {
    let mut out = Vec::new();
    let Ok(mut descriptors) = table.descriptors() else {
        return out;
    };
    while let Ok(Some(desc)) = descriptors.next() {
        let module = table
            .name(desc.name.get(LE))
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();
        let first_thunk = desc.first_thunk.get(LE);
        let ilt = desc.original_first_thunk.get(LE);
        // The import lookup table (ILT) carries the names; fall back to the IAT
        // itself when the ILT is absent. Either way slot i lives in the IAT.
        let names_rva = if ilt != 0 { ilt } else { first_thunk };
        let Ok(mut thunks) = table.thunks(names_rva) else {
            continue;
        };
        let mut idx: u64 = 0;
        while let Ok(Some(thunk)) = thunks.next::<Pe>() {
            let iat_va = image_base + first_thunk as u64 + idx * ptr_size;
            let (name, ordinal) = match table.import::<Pe>(thunk) {
                Ok(object::read::pe::Import::Name(_, n)) => {
                    (Some(String::from_utf8_lossy(n).into_owned()), None)
                }
                Ok(object::read::pe::Import::Ordinal(o)) => (None, Some(o)),
                Err(_) => (None, None),
            };
            out.push(Import {
                iat_va,
                module: module.clone(),
                name,
                ordinal,
            });
            idx += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iat_map_text() {
        let m = parse_iat_map(
            "# a comment\n\
             0x140200000 KERNEL32.dll CreateFileW\n\
             140200008, kernel32.dll, CloseHandle\n\
             0x140200010\tWS2_32.dll\t#115\n",
        )
        .unwrap();
        assert_eq!(m.len(), 3);
        assert_eq!(m[0].iat_va, 0x140200000);
        assert_eq!(m[0].module, "KERNEL32.dll");
        assert_eq!(m[0].name.as_deref(), Some("CreateFileW"));
        assert_eq!(m[1].iat_va, 0x140200008);
        assert_eq!(m[2].ordinal, Some(115));
        assert_eq!(m[2].display_name().as_deref(), Some("WSAStartup"));
    }

    #[test]
    fn iat_map_json() {
        let m = parse_iat_map(
            r#"[{"iat_va":5368815616,"module":"KERNEL32.dll","name":"HeapFree"}]"#,
        )
        .unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].iat_va, 5368815616);
        assert_eq!(m[0].name.as_deref(), Some("HeapFree"));
    }

    /// A minimal PE32+ with one executable section laid out virtually
    /// (PointerToRawData == RVA), holding `xor rax,rax; ret` at RVA 0x1000.
    fn synth_virtual_pe() -> Vec<u8> {
        let mut d = vec![0u8; 0x1020];
        d[0..2].copy_from_slice(b"MZ");
        d[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        let pe = 0x80;
        d[pe..pe + 4].copy_from_slice(b"PE\0\0");
        let coff = pe + 4;
        d[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // machine x64
        d[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // num sections
        d[coff + 16..coff + 18].copy_from_slice(&0xf0u16.to_le_bytes()); // size of optional
        let opt = coff + 20;
        d[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
        d[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry rva
        d[opt + 24..opt + 32].copy_from_slice(&0x140000000u64.to_le_bytes()); // image base
        let sec = opt + 0xf0;
        d[sec..sec + 5].copy_from_slice(b".text");
        d[sec + 8..sec + 12].copy_from_slice(&0x20u32.to_le_bytes()); // virtual size
        d[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // rva
        d[sec + 16..sec + 20].copy_from_slice(&0x20u32.to_le_bytes()); // raw size
        d[sec + 20..sec + 24].copy_from_slice(&0x1000u32.to_le_bytes()); // ptr raw == rva
        d[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // code|exec|read
        d[0x1000..0x1004].copy_from_slice(&[0x48, 0x31, 0xc0, 0xc3]); // xor rax,rax; ret
        d
    }

    #[test]
    fn load_dump_virtual_layout() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("redec_dumptest_{}.bin", std::process::id()));
        std::fs::write(&path, synth_virtual_pe()).unwrap();

        let opts = DumpOptions {
            iat_map: vec![Import {
                iat_va: 0x140001010,
                module: "KERNEL32.dll".into(),
                name: Some("CreateFileW".into()),
                ordinal: None,
            }],
            ..Default::default()
        };
        // layout auto-detects as Virtual (PointerToRawData == RVA).
        assert_eq!(dump_layout_of(&path, &opts).unwrap(), Layout::Virtual);

        let bin = Binary::load_dump(&path, &opts).unwrap();
        assert_eq!(bin.arch, Arch::X64);
        assert_eq!(bin.image_base, 0x140000000);
        assert_eq!(bin.entry, 0x140001000);
        assert_eq!(bin.sections.len(), 1);
        assert_eq!(bin.sections[0].name, ".text");
        assert_eq!(bin.sections[0].va, 0x140001000);
        assert!(bin.sections[0].executable);
        assert_eq!(bin.bytes_at(0x140001000, 4), Some(&[0x48, 0x31, 0xc0, 0xc3][..]));
        assert_eq!(bin.imports.len(), 1);
        assert_eq!(bin.imports[0].iat_va, 0x140001010);

        // image_base override shifts section VAs and the entry.
        let moved = DumpOptions { image_base: Some(0x7ff6_0000_0000), ..Default::default() };
        let bin2 = Binary::load_dump(&path, &moved).unwrap();
        assert_eq!(bin2.image_base, 0x7ff6_0000_0000);
        assert_eq!(bin2.sections[0].va, 0x7ff6_0000_1000);
        assert_eq!(bin2.entry, 0x7ff6_0000_1000);

        let _ = std::fs::remove_file(&path);
    }
}
