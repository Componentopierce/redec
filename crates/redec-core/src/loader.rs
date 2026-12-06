use crate::arch::Arch;
use anyhow::{anyhow, Result};
use object::pe;
use object::read::pe::{ImageNtHeaders, ImportTable, PeFile32, PeFile64};
use object::{LittleEndian as LE, Object, ObjectSection, ObjectSymbol, SectionKind};
use serde::Serialize;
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
#[derive(Serialize, Clone)]
pub struct Import {
    /// Virtual address of the IAT slot, i.e. the pointer that a
    /// `call qword ptr [rip+x]` targets.
    pub iat_va: u64,
    /// Importing module, e.g. "WS2_32.dll".
    pub module: String,
    /// Function name, or None if imported by ordinal.
    pub name: Option<String>,
    /// Ordinal, if imported by ordinal.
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
