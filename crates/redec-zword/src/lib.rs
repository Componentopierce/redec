//! Decompiles one function with zword, in process.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use zword::types::{embedded, symbols};
use zword::{lookup, native_view, onecall, store};

const MAX_INPUT_BYTES: u64 = 4 << 30;
/// zword's own executables reserve 8 MiB; debug builds need more.
const STACK_BYTES: usize = 32 << 20;

pub struct Pseudocode {
    pub text: String,
    /// zword's own verdict: `complete`, `partial`, ...
    pub status: String,
    pub warning: Option<String>,
}

/// `%REDEC_STORE%`, else `redec/zword` under the local app data folder.
pub fn default_store() -> PathBuf {
    if let Some(dir) = std::env::var_os("REDEC_STORE") {
        return dir.into();
    }
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("redec")
        .join("zword")
}

/// Decompile `target` (a symbol name, `0x` address, hex address or `sub_` name)
/// of the file at `binary`. The first call on a file imports and indexes it.
pub fn decompile(binary: &Path, target: &str) -> Result<Pseudocode> {
    let binary = binary.to_path_buf();
    let target = normalize(target);
    std::thread::Builder::new()
        .stack_size(STACK_BYTES)
        .spawn(move || run(&binary, &target))?
        .join()
        .map_err(|_| anyhow!("zword panicked while decompiling"))?
}

fn normalize(target: &str) -> String {
    let t = target.trim();
    let hex = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit());
    if let Some(rest) = t.strip_prefix("sub_").filter(|r| hex(r)) {
        return format!("0x{rest}");
    }
    // Bare hex counts as an address only with a digit in it, so `add` stays a name.
    if hex(t) && t.bytes().any(|b| b.is_ascii_digit()) {
        return format!("0x{t}");
    }
    t.to_string()
}

fn run(binary: &Path, target: &str) -> Result<Pseudocode> {
    let root = default_store();
    std::fs::create_dir_all(&root).with_context(|| format!("creating store {}", root.display()))?;
    let path = binary
        .to_str()
        .with_context(|| format!("{} is not a UTF-8 path", binary.display()))?;
    let resolved = onecall::resolve_cli_target(&root, path, MAX_INPUT_BYTES)?;
    let open = || {
        let snapshot = match &resolved.snapshot {
            Some(snapshot) => snapshot.clone(),
            None => store::open_snapshot(&root, &resolved.binary_id)?,
        };
        let image = lookup::open_image(&snapshot, |p| {
            native_view::ImageSource::resolve_in_store(&root, p)
        })?;
        Ok((snapshot, image))
    };
    let mut session = onecall::Session::new(&root, &resolved.binary_id, &open);
    session.budget = onecall::Budget::unbounded();

    // PDB beside the input or on _NT_SYMBOL_PATH, and ELF DWARF, when present.
    let symbol_path = symbols::SymbolPath::from_option_or_env(None);
    let input_dir = binary
        .parent()
        .and_then(|d| d.canonicalize().ok())
        .and_then(|d| store::ImportRootAnchor::new(&d).ok());
    let search = symbols::Search {
        symbols: Some(&symbol_path),
        input_dir: input_dir.as_ref().map(|a| (a.path().to_owned(), a)),
        import_roots: Vec::new(),
    };
    symbols::auto_load(&session, &search, &root);
    embedded::auto_load(&session);

    let options = onecall::DecompileOptions {
        max_bytes: 1 << 20,
        tables_first: true,
        ..Default::default()
    };
    let subject = onecall::parse_subject(target)?;
    let result = onecall::decompile(&session, &subject, options)?;
    let text = result["pseudocode"]
        .as_str()
        .ok_or_else(|| anyhow!("zword returned no pseudocode: {result}"))?;
    Ok(Pseudocode {
        text: text.to_string(),
        status: result["status"].as_str().unwrap_or("unknown").to_string(),
        warning: result["entry_warning"].as_str().map(str::to_string),
    })
}
