//! A lightweight address resolver passed into the lifter: turns raw data/code
//! addresses into string literals, named globals, and function names.

use crate::strings::StringTable;
use std::collections::HashMap;

#[derive(Clone, Copy)]
pub struct Resolver<'a> {
    pub strings: Option<&'a StringTable>,
    pub names: Option<&'a HashMap<u64, String>>,
    pub image_base: u64,
}

impl<'a> Resolver<'a> {
    pub fn none() -> Resolver<'a> {
        Resolver {
            strings: None,
            names: None,
            image_base: 0,
        }
    }

    pub fn string_at(&self, a: u64) -> Option<&'a str> {
        self.strings.and_then(|s| s.get(a))
    }

    pub fn name_at(&self, a: u64) -> Option<&'a str> {
        self.names.and_then(|m| m.get(&a).map(|s| s.as_str()))
    }

    /// Does this value look like a code/data address (not a small constant)?
    pub fn looks_like_addr(&self, v: u64) -> bool {
        self.image_base != 0 && v >= self.image_base
    }
}
