//! Tokenizers that turn pseudo-C and disassembly text into colored, optionally
//! clickable spans.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Plain,
    Keyword,
    Type,
    Func,
    Str,
    Num,
    Comment,
    /// A `// redec:` limitation note.
    Note,
    Punct,
    Addr,
    Mnemonic,
    /// A call, jump, or return mnemonic.
    Flow,
    Reg,
    Label,
}

#[derive(Clone, Debug)]
pub struct Tok {
    pub text: String,
    pub kind: Kind,
    /// Address to open when the token is clicked.
    pub link: Option<u64>,
}

pub type Line = Vec<Tok>;

pub fn tok(text: impl Into<String>, kind: Kind) -> Tok {
    Tok {
        text: text.into(),
        kind,
        link: None,
    }
}

pub fn link(text: impl Into<String>, kind: Kind, va: u64) -> Tok {
    Tok {
        text: text.into(),
        kind,
        link: Some(va),
    }
}

/// Plain text of a document, for the clipboard.
pub fn to_text(doc: &[Line]) -> String {
    let mut s = String::new();
    for line in doc {
        for t in line {
            s.push_str(&t.text);
        }
        s.push('\n');
    }
    s
}

const KEYWORDS: &[&str] = &[
    "if", "else", "while", "do", "for", "return", "goto", "switch", "case", "default", "break",
    "continue", "sizeof",
];

const TYPES: &[&str] = &[
    "void", "char", "short", "int", "long", "float", "double", "unsigned", "signed", "struct",
    "union", "enum", "const", "bool", "wchar_t", "size_t", "int8_t", "int16_t", "int32_t",
    "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
];

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// End of a quoted literal starting at `i`, honoring backslash escapes.
fn quoted_end(b: &[u8], i: usize) -> usize {
    let quote = b[i];
    let mut j = i + 1;
    while j < b.len() {
        match b[j] {
            b'\\' => j += 2,
            c if c == quote => return j + 1,
            _ => j += 1,
        }
    }
    b.len()
}

fn push(out: &mut Line, text: &str, kind: Kind, link: Option<u64>) {
    if let Some(last) = out.last_mut() {
        if last.kind == kind && last.link.is_none() && link.is_none() {
            last.text.push_str(text);
            return;
        }
    }
    out.push(Tok {
        text: text.to_string(),
        kind,
        link,
    });
}

/// Tokenize one line of pseudo-C. `resolve` maps a name to the function it
/// refers to, which makes the token clickable.
pub fn c_line(src: &str, resolve: &dyn Fn(&str) -> Option<u64>) -> Line {
    let b = src.as_bytes();
    let mut out = Line::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'/' && b.get(i + 1) == Some(&b'/') {
            let kind = if src[i..].starts_with("// redec:") {
                Kind::Note
            } else {
                Kind::Comment
            };
            push(&mut out, &src[i..], kind, None);
            break;
        }
        if c == b'/' && b.get(i + 1) == Some(&b'*') {
            let end = src[i + 2..].find("*/").map_or(b.len(), |p| i + 2 + p + 2);
            push(&mut out, &src[i..end], Kind::Comment, None);
            i = end;
            continue;
        }
        if c == b'"' || c == b'\'' {
            let end = quoted_end(b, i).min(b.len());
            push(&mut out, &src[i..end], Kind::Str, None);
            i = end;
            continue;
        }
        if is_ident_start(c) {
            let mut j = i + 1;
            while j < b.len() && is_ident(b[j]) {
                j += 1;
            }
            let word = &src[i..j];
            if KEYWORDS.contains(&word) {
                push(&mut out, word, Kind::Keyword, None);
            } else if TYPES.contains(&word) {
                push(&mut out, word, Kind::Type, None);
            } else if let Some(va) = resolve(word) {
                push(&mut out, word, Kind::Func, Some(va));
            } else {
                let mut k = j;
                while k < b.len() && b[k] == b' ' {
                    k += 1;
                }
                let called = b.get(k) == Some(&b'(');
                push(&mut out, word, if called { Kind::Func } else { Kind::Plain }, None);
            }
            i = j;
            continue;
        }
        if c.is_ascii_digit() {
            let mut j = i + 1;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'.') {
                j += 1;
            }
            push(&mut out, &src[i..j], Kind::Num, None);
            i = j;
            continue;
        }
        if c == b' ' || c == b'\t' {
            let mut j = i + 1;
            while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
                j += 1;
            }
            push(&mut out, &src[i..j], Kind::Plain, None);
            i = j;
            continue;
        }
        let mut j = i + 1;
        while j < b.len() && (b[j] & 0xC0) == 0x80 {
            j += 1;
        }
        push(&mut out, &src[i..j], Kind::Punct, None);
        i = j;
    }
    out
}

fn is_reg(w: &str) -> bool {
    let w = w.to_ascii_lowercase();
    const FIXED: &[&str] = &[
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip", "eax", "ebx", "ecx", "edx",
        "esi", "edi", "ebp", "esp", "eip", "ax", "bx", "cx", "dx", "si", "di", "bp", "sp", "al",
        "bl", "cl", "dl", "ah", "bh", "ch", "dh", "sil", "dil", "bpl", "spl", "cs", "ds", "es",
        "fs", "gs", "ss",
    ];
    if FIXED.contains(&w.as_str()) {
        return true;
    }
    let numbered = |prefix: &str, suffixes: &[&str]| {
        w.strip_prefix(prefix).is_some_and(|rest| {
            let digits = rest.trim_end_matches(|c: char| c.is_ascii_alphabetic());
            !digits.is_empty()
                && digits.bytes().all(|c| c.is_ascii_digit())
                && suffixes.contains(&&rest[digits.len()..])
        })
    };
    numbered("r", &["", "b", "w", "d"])
        || numbered("xmm", &[""])
        || numbered("ymm", &[""])
        || numbered("zmm", &[""])
        || numbered("st", &[""])
        || numbered("k", &[""])
        || numbered("mm", &[""])
}

const SIZE_WORDS: &[&str] = &[
    "byte", "word", "dword", "qword", "tword", "oword", "yword", "zword", "ptr", "rel", "short",
    "near", "far", "to",
];

/// Tokenize the operand part of a NASM-formatted instruction.
pub fn asm_operands(src: &str, out: &mut Line) {
    let b = src.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_digit() {
            let mut j = i + 1;
            while j < b.len() && b[j].is_ascii_alphanumeric() {
                j += 1;
            }
            push(out, &src[i..j], Kind::Num, None);
            i = j;
        } else if is_ident_start(c) {
            let mut j = i + 1;
            while j < b.len() && is_ident(b[j]) {
                j += 1;
            }
            let word = &src[i..j];
            let kind = if is_reg(word) {
                Kind::Reg
            } else if SIZE_WORDS.contains(&word.to_ascii_lowercase().as_str()) {
                Kind::Comment
            } else {
                Kind::Plain
            };
            push(out, word, kind, None);
            i = j;
        } else if c == b' ' {
            push(out, " ", Kind::Plain, None);
            i += 1;
        } else {
            let mut j = i + 1;
            while j < b.len() && (b[j] & 0xC0) == 0x80 {
                j += 1;
            }
            push(out, &src[i..j], Kind::Punct, None);
            i = j;
        }
    }
}
