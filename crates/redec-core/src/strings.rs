//! Printable-string extraction from a binary's data sections. Finds both ASCII
//! and UTF-16LE runs and indexes them by virtual address for fast resolution of
//! string references during decompilation.

use crate::loader::Binary;
use serde::Serialize;
use std::collections::BTreeMap;

const MIN_LEN: usize = 4;
const MAX_STORE: usize = 400;

#[derive(Serialize)]
pub struct StringEntry {
    pub va: u64,
    pub text: String,
    pub wide: bool,
}

pub struct StringTable {
    map: BTreeMap<u64, StringEntry>,
}

impl StringTable {
    pub fn build(bin: &Binary) -> StringTable {
        let mut map = BTreeMap::new();
        for sec in &bin.sections {
            if sec.executable || sec.data.is_empty() {
                continue;
            }
            scan_ascii(&sec.data, sec.va, &mut map);
            scan_utf16(&sec.data, sec.va, &mut map);
        }
        StringTable { map }
    }

    pub fn get(&self, va: u64) -> Option<&str> {
        self.map.get(&va).map(|e| e.text.as_str())
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &StringEntry> {
        self.map.values()
    }
}

fn printable(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || b == b'\t'
}

fn scan_ascii(data: &[u8], base: u64, out: &mut BTreeMap<u64, StringEntry>) {
    let mut i = 0;
    while i < data.len() {
        if printable(data[i]) {
            let start = i;
            while i < data.len() && printable(data[i]) {
                i += 1;
            }
            let len = i - start;
            // Require a NUL terminator to avoid slicing arbitrary byte runs.
            let terminated = i < data.len() && data[i] == 0;
            if len >= MIN_LEN && terminated {
                let text = clip(&data[start..i]);
                let va = base + start as u64;
                out.entry(va).or_insert(StringEntry {
                    va,
                    text,
                    wide: false,
                });
            }
        } else {
            i += 1;
        }
    }
}

fn scan_utf16(data: &[u8], base: u64, out: &mut BTreeMap<u64, StringEntry>) {
    let mut i = 0;
    while i + 1 < data.len() {
        // A UTF-16LE printable char is <printable byte> 0x00.
        if printable(data[i]) && data[i + 1] == 0 {
            let start = i;
            let mut s = String::new();
            while i + 1 < data.len() && printable(data[i]) && data[i + 1] == 0 {
                s.push(data[i] as char);
                i += 2;
            }
            if s.len() >= MIN_LEN {
                let va = base + start as u64;
                if !out.contains_key(&va) {
                    s.truncate(MAX_STORE);
                    out.insert(
                        va,
                        StringEntry {
                            va,
                            text: s,
                            wide: true,
                        },
                    );
                }
            }
        } else {
            i += 1;
        }
    }
}

fn clip(bytes: &[u8]) -> String {
    let end = bytes.len().min(MAX_STORE);
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}
