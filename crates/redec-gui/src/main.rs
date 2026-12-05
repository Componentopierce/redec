//! redec-gui: iced-rs front-end.
//!
//! Left: Functions / Strings / Imports, filterable and virtualized so every row
//! of a large binary is reachable. Right: the selected function as highlighted
//! pseudo-C, disassembly, or a CFG, with clickable names, back/forward history,
//! and caller/callee lists. Loading and rendering run off the UI thread, and
//! rendered views are kept in memory so revisits are instant.

#![windows_subsystem = "windows"]

mod cfg_view;
mod highlight;
mod scrollbar;
#[cfg(test)]
mod tests;
mod theme;

use highlight::{Kind, Line};
use iced::widget::scrollable::{AbsoluteOffset, Direction, Scrollbar};
use iced::widget::text::Wrapping;
use iced::widget::{
    button, canvas, center, column, container, operation, rich_text, row, scrollable, space, span, text,
    text_input, Column, Id,
};
use iced::{alignment, event, keyboard, mouse, window, Alignment, Element, Event, Font, Length, Size};
use iced::{Subscription, Task, Theme};
use redec_core::{cfg, Flow, Function, Program};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

const ROW_H: f32 = 22.0;
const LINE_H: f32 = 18.0;
const OVERSCAN: usize = 12;
const SIDEBAR_W: f32 = 380.0;
const XREF_H: f32 = 156.0;
const XREF_CAP: usize = 300;
const REFS_CAP: usize = 5000;
const CACHE_CAP: usize = 512;
const HISTORY_CAP: usize = 500;

fn main() -> iced::Result {
    iced::application(boot, App::update, App::view)
        .title(App::title)
        .theme(app_theme)
        .subscription(App::subscription)
        .default_font(theme::UI)
        .window(window::Settings {
            size: Size::new(1500.0, 920.0),
            icon: window_icon(),
            ..window::Settings::default()
        })
        .antialiasing(true)
        .run()
}

/// Title-bar / taskbar icon: 64x64 RGBA rendered from `assets/favicon.svg`.
fn window_icon() -> Option<window::Icon> {
    const RGBA: &[u8] = include_bytes!("../assets/window-icon-64.rgba");
    window::icon::from_rgba(RGBA.to_vec(), 64, 64).ok()
}

/// `redec-gui [binary] [function address or name] [--view pseudo|disasm|cfg] [--names file]`
fn boot() -> (App, Task<Message>) {
    let mut app = App::new();
    let mut args = std::env::args().skip(1);
    let mut plain = Vec::new();
    while let Some(a) = args.next() {
        if a == "--view" {
            app.mode = match args.next().as_deref() {
                Some("disasm") => ViewMode::Disasm,
                Some("cfg") => ViewMode::Cfg,
                _ => ViewMode::Decomp,
            };
        } else if a == "--names" {
            app.names_file = args.next();
        } else {
            plain.push(a);
        }
    }
    let mut plain = plain.into_iter();
    let task = match plain.next() {
        Some(p) => {
            app.path = p;
            app.start_at = plain.next();
            app.start_load()
        }
        None => Task::none(),
    };
    (app, task)
}

fn app_theme(_: &App) -> Theme {
    theme::app_theme()
}

fn list_id() -> Id {
    Id::new("list")
}

fn code_id() -> Id {
    Id::new("code")
}

fn filter_id() -> Id {
    Id::new("filter")
}

// ---------------------------------------------------------------------------
// Loaded binary
// ---------------------------------------------------------------------------

/// One row of a side list, with its search keys built once.
struct Entry {
    va: u64,
    addr: String,
    label: String,
    lower: String,
}

impl Entry {
    fn new(va: u64, label: String) -> Entry {
        Entry {
            va,
            addr: format!("{va:x}"),
            lower: label.to_lowercase(),
            label,
        }
    }
}

struct Session {
    prog: Program,
    file: String,
    secs: f64,
    funcs: Vec<Entry>,
    strings: Vec<Entry>,
    imports: Vec<Entry>,
    by_name: HashMap<String, u64>,
}

impl Session {
    fn load(path: &str, names_file: Option<&str>) -> Result<Session, String> {
        let t0 = Instant::now();
        let mut prog = Program::load(path).map_err(|e| format!("{e:#}"))?;
        if let Some(file) = names_file {
            let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
            for line in text.lines() {
                let mut parts = line.split('#').next().unwrap_or("").split_whitespace();
                if let (Some(addr), Some(name)) = (parts.next(), parts.next()) {
                    let hex = addr.trim_start_matches("0x");
                    let va = u64::from_str_radix(hex, 16).map_err(|_| format!("{file}: bad address {addr}"))?;
                    prog.names.insert(va, name.to_string());
                }
            }
        }
        let prog = prog;
        let funcs: Vec<Entry> = prog.funcs.iter().map(|f| Entry::new(f.va, prog.name_of(f.va))).collect();
        let strings = prog
            .strings
            .iter()
            .map(|e| Entry::new(e.va, format!("{:?}", trunc(&e.text, 96))))
            .collect();
        let mut by_name = HashMap::new();
        for e in &funcs {
            if !e.label.starts_with("sub_") {
                by_name.insert(e.label.clone(), e.va);
            }
        }
        let mut imports = Vec::with_capacity(prog.bin.imports.len());
        for imp in &prog.bin.imports {
            let name = imp
                .display_name()
                .unwrap_or_else(|| format!("#{}", imp.ordinal.unwrap_or(0)));
            by_name.entry(name.clone()).or_insert(imp.iat_va);
            imports.push(Entry::new(imp.iat_va, format!("{}!{}", imp.module, name)));
        }
        let file = std::path::Path::new(path)
            .file_name()
            .map_or_else(|| path.to_string(), |n| n.to_string_lossy().into_owned());
        Ok(Session {
            prog,
            file,
            secs: t0.elapsed().as_secs_f64(),
            funcs,
            strings,
            imports,
            by_name,
        })
    }

    fn list(&self, tab: LeftTab) -> &[Entry] {
        match tab {
            LeftTab::Functions => &self.funcs,
            LeftTab::Strings => &self.strings,
            LeftTab::Imports => &self.imports,
        }
    }

    fn is_func(&self, va: u64) -> bool {
        self.prog.funcs.binary_search_by_key(&va, |f| f.va).is_ok()
    }

    /// The address a name in the code refers to, if redec knows it.
    fn resolve(&self, word: &str) -> Option<u64> {
        match word.strip_prefix("sub_") {
            Some(h) => u64::from_str_radix(h, 16).ok().filter(|&va| self.is_func(va)),
            None => self.by_name.get(word).copied(),
        }
    }

    /// What clicking an address should open.
    fn classify(&self, va: u64) -> Target {
        if self.is_func(va) {
            Target::Func(va)
        } else if let Some(owner) = self.prog.containing(va) {
            Target::Func(owner)
        } else {
            Target::Refs(va)
        }
    }
}

/// An `Arc` that can ride in a `Message`.
struct Shared<T>(Arc<T>);

impl<T> Clone for Shared<T> {
    fn clone(&self) -> Self {
        Shared(self.0.clone())
    }
}

impl<T> fmt::Debug for Shared<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Shared")
    }
}

// ---------------------------------------------------------------------------
// Rendered views
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Target {
    Func(u64),
    /// References to a string, import slot, or other address.
    Refs(u64),
}

#[derive(Default, Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum ViewMode {
    #[default]
    Decomp,
    Disasm,
    Cfg,
}

type Key = (Target, ViewMode);

struct Rendered {
    title: String,
    addr: u64,
    meta: String,
    doc: Vec<Line>,
    graph: Option<Arc<cfg_view::CfgLayout>>,
    callers: Vec<(u64, String)>,
    callees: Vec<(u64, String)>,
}

fn render(s: &Session, target: Target, mode: ViewMode) -> Rendered {
    match target {
        Target::Func(va) => render_func(s, va, mode),
        Target::Refs(va) => render_refs(s, va),
    }
}

fn render_func(s: &Session, va: u64, mode: ViewMode) -> Rendered {
    let prog = &s.prog;
    let f = prog.find_function(va);
    let full_cfg = || cfg::build(&prog.bin, redec_core::default_backend(prog.bin.arch).as_ref(), &f);
    let (doc, graph, blocks, insns) = match mode {
        ViewMode::Decomp => {
            let d = prog.decompile(&f);
            let resolve = |w: &str| s.resolve(w);
            let doc = d.structured_c.lines().map(|l| highlight::c_line(l, &resolve)).collect();
            (doc, None, d.cfg.blocks.len(), d.cfg.instruction_count())
        }
        ViewMode::Disasm => {
            let g = full_cfg();
            (disasm_doc(s, &f, &g), None, g.blocks.len(), g.instruction_count())
        }
        ViewMode::Cfg => {
            let g = full_cfg();
            let layout = cfg_view::layout(&g, &|a| prog.name_of(a));
            (Vec::new(), Some(Arc::new(layout)), g.blocks.len(), g.instruction_count())
        }
    };
    let size: u64 = if f.chunks.is_empty() {
        f.end.saturating_sub(f.va)
    } else {
        f.chunks.iter().map(|&(a, b)| b.saturating_sub(a)).sum()
    };
    let mut meta = format!("{} blocks  ·  {} insns  ·  {} bytes", commas(blocks), commas(insns), commas(size as usize));
    if f.chunks.len() > 1 {
        meta.push_str(&format!("  ·  {} chunks", f.chunks.len()));
    }
    let named = |v: Vec<u64>| v.into_iter().map(|a| (a, prog.name_of(a))).collect();
    Rendered {
        title: prog.name_of(f.va),
        addr: f.va,
        meta,
        doc,
        graph,
        callers: named(prog.callers(f.va)),
        callees: named(prog.callees(&f)),
    }
}

fn disasm_doc(s: &Session, f: &Function, g: &redec_core::Cfg) -> Vec<Line> {
    let prog = &s.prog;
    let mut blocks: Vec<_> = g.blocks.iter().filter(|b| !b.insns.is_empty()).collect();
    blocks.sort_by_key(|b| b.start);
    let mut doc = Vec::new();
    for (n, b) in blocks.iter().enumerate() {
        if n > 0 {
            doc.push(Line::new());
            doc.push(vec![highlight::tok(format!("loc_{:x}:", b.start), Kind::Label)]);
        }
        for ins in &b.insns {
            let (mnemonic, ops) = ins.text.split_once(' ').unwrap_or((ins.text.as_str(), ""));
            let branch = matches!(ins.flow, Flow::Call | Flow::Jump | Flow::CondJump);
            let kind = if branch || ins.flow == Flow::Return {
                Kind::Flow
            } else {
                Kind::Mnemonic
            };
            let mut line = vec![
                highlight::tok(format!("{:012x}", ins.va), Kind::Addr),
                highlight::tok("  ", Kind::Plain),
                highlight::tok(format!("{mnemonic:<8}"), kind),
            ];
            match ins.target.filter(|_| branch) {
                Some(t) if !s.is_func(t) && f.contains(t) => {
                    line.push(highlight::tok(format!("loc_{t:x}"), Kind::Label));
                }
                Some(t) => line.push(highlight::link(prog.name_of(t), Kind::Func, t)),
                None => highlight::asm_operands(ops, &mut line),
            }
            if let Some(m) = ins.mem_ref {
                if let Some(text) = prog.strings.get(m) {
                    line.push(highlight::tok(format!("  ; {:?}", trunc(text, 72)), Kind::Str));
                } else if let Some(name) = prog.names.get(&m) {
                    line.push(highlight::tok("  ; ", Kind::Comment));
                    line.push(highlight::link(name.clone(), Kind::Func, m));
                }
            }
            doc.push(line);
        }
    }
    doc
}

fn render_refs(s: &Session, va: u64) -> Rendered {
    let prog = &s.prog;
    let refs = prog.xref.refs_to(va);
    let title = match (prog.strings.get(va), prog.names.get(&va)) {
        (Some(text), _) => format!("{:?}", trunc(text, 80)),
        (None, Some(name)) => name.clone(),
        (None, None) => format!("{va:#x}"),
    };
    let mut doc = vec![
        vec![highlight::tok(format!("// {} references to {va:#x}", commas(refs.len())), Kind::Comment)],
        Line::new(),
    ];
    for &(src, _) in refs.iter().take(REFS_CAP) {
        let owner = prog.enclosing(src);
        doc.push(vec![
            highlight::link(format!("{src:012x}"), Kind::Num, owner),
            highlight::tok("   in  ", Kind::Comment),
            highlight::link(prog.name_of(owner), Kind::Func, owner),
        ]);
    }
    if refs.len() > REFS_CAP {
        doc.push(vec![highlight::tok(
            format!("// {} more not shown", commas(refs.len() - REFS_CAP)),
            Kind::Comment,
        )]);
    }
    Rendered {
        title,
        addr: va,
        meta: format!("{} references", commas(refs.len())),
        doc,
        graph: None,
        callers: Vec::new(),
        callees: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// App
// ---------------------------------------------------------------------------

#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
enum LeftTab {
    #[default]
    Functions,
    Strings,
    Imports,
}

#[derive(Debug, Clone)]
enum Message {
    PathChanged(String),
    LoadPath,
    PickFile,
    Picked(Option<PathBuf>),
    Loaded(Result<Shared<Session>, String>),
    FilterChanged(String),
    FilterSubmit,
    FocusFilter,
    SetLeftTab(LeftTab),
    /// Open whatever lives at an address: a function, or references to data.
    Open(u64),
    OpenRefs(u64),
    SetView(ViewMode),
    Rendered(Key, Shared<Rendered>),
    Back,
    Forward,
    ListScrolled(f32),
    CodeScrolled(f32),
    /// The custom scrollbars were dragged or clicked.
    ListJump(f32),
    CodeJump(f32),
    Copy,
    Resized(Size),
}

struct App {
    path: String,
    session: Option<Arc<Session>>,
    loading: bool,
    error: Option<String>,
    note: String,
    tab: LeftTab,
    filter: String,
    /// Indices into the current tab's list that pass the filter.
    filtered: Vec<u32>,
    list_y: f32,
    mode: ViewMode,
    /// Visited targets with the scroll offset each was left at.
    history: Vec<(Target, f32)>,
    pos: usize,
    pending: Option<(Key, f32)>,
    shown: Option<(Key, Arc<Rendered>)>,
    code_y: f32,
    cache: HashMap<Key, Arc<Rendered>>,
    cache_order: VecDeque<Key>,
    win: Size,
    /// Function to open once the binary from the command line has loaded.
    start_at: Option<String>,
    /// File of `address name` lines applied to every binary this window loads.
    names_file: Option<String>,
}

impl App {
    fn new() -> App {
        App {
            path: String::new(),
            session: None,
            loading: false,
            error: None,
            note: String::new(),
            tab: LeftTab::default(),
            filter: String::new(),
            filtered: Vec::new(),
            list_y: 0.0,
            mode: ViewMode::default(),
            history: Vec::new(),
            pos: 0,
            pending: None,
            shown: None,
            code_y: 0.0,
            cache: HashMap::new(),
            cache_order: VecDeque::new(),
            win: Size::new(1500.0, 920.0),
            start_at: None,
            names_file: None,
        }
    }

    fn title(&self) -> String {
        match (&self.session, &self.shown) {
            (Some(s), Some((_, r))) => format!("{} - {} - redec", r.title, s.file),
            (Some(s), None) => format!("{} - redec", s.file),
            (None, _) => "redec".to_string(),
        }
    }

    fn subscription(&self) -> Subscription<Message> {
        event::listen_with(on_event)
    }

    fn current(&self) -> Option<Target> {
        self.history.get(self.pos).map(|h| h.0)
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::PathChanged(p) => self.path = p,
            Message::LoadPath => return self.start_load(),
            Message::PickFile => {
                return Task::perform(
                    async {
                        let picked = rfd::AsyncFileDialog::new().set_title("Open a binary").pick_file().await;
                        picked.map(|h| h.path().to_path_buf())
                    },
                    Message::Picked,
                );
            }
            Message::Picked(Some(p)) => {
                self.path = p.to_string_lossy().into_owned();
                return self.start_load();
            }
            Message::Picked(None) => {}
            Message::Loaded(result) => return self.loaded(result),
            Message::FilterChanged(f) => {
                self.filter = f;
                self.refilter();
                return scroll_to(list_id(), 0.0);
            }
            Message::FilterSubmit => {
                let first = self.session.as_ref().zip(self.filtered.first()).map(|(s, &i)| s.list(self.tab)[i as usize].va);
                if let Some(va) = first {
                    return self.update(match self.tab {
                        LeftTab::Functions => Message::Open(va),
                        _ => Message::OpenRefs(va),
                    });
                }
            }
            Message::FocusFilter => return operation::focus(filter_id()),
            Message::SetLeftTab(t) => {
                if self.tab != t {
                    self.tab = t;
                    self.filter.clear();
                    self.refilter();
                    return scroll_to(list_id(), 0.0);
                }
            }
            Message::Open(va) => {
                if let Some(target) = self.session.as_ref().map(|s| s.classify(va)) {
                    return self.open(target);
                }
            }
            Message::OpenRefs(va) => return self.open(Target::Refs(va)),
            Message::SetView(m) => {
                self.mode = m;
                if let Some(t @ Target::Func(_)) = self.current() {
                    return self.navigate(t, 0.0);
                }
            }
            Message::Rendered(key, r) => {
                self.remember(key, r.0.clone());
                if let Some((k, y)) = self.pending {
                    if k == key {
                        return self.present(key, r.0, y);
                    }
                }
            }
            Message::Back => {
                if self.pos > 0 {
                    return self.step(self.pos - 1);
                }
            }
            Message::Forward => {
                if self.pos + 1 < self.history.len() {
                    return self.step(self.pos + 1);
                }
            }
            Message::ListScrolled(y) => self.list_y = y,
            Message::CodeScrolled(y) => self.code_y = y,
            Message::ListJump(y) => {
                self.list_y = y;
                return jump_to(list_id(), y);
            }
            Message::CodeJump(y) => {
                self.code_y = y;
                return jump_to(code_id(), y);
            }
            Message::Copy => {
                if let Some((_, r)) = &self.shown {
                    self.note = format!("copied {} lines", commas(r.doc.len()));
                    return iced::clipboard::write(highlight::to_text(&r.doc));
                }
            }
            Message::Resized(size) => self.win = size,
        }
        Task::none()
    }

    fn start_load(&mut self) -> Task<Message> {
        let path = self.path.trim().trim_matches('"').to_string();
        if path.is_empty() || self.loading {
            return Task::none();
        }
        self.path = path.clone();
        self.loading = true;
        self.error = None;
        self.note.clear();
        let names = self.names_file.clone();
        Task::perform(
            async move { Session::load(&path, names.as_deref()).map(|s| Shared(Arc::new(s))) },
            Message::Loaded,
        )
    }

    fn loaded(&mut self, result: Result<Shared<Session>, String>) -> Task<Message> {
        self.loading = false;
        match result {
            Ok(s) => {
                let wanted = self.start_at.take().and_then(|a| {
                    let hex = a.strip_prefix("0x").unwrap_or(&a);
                    u64::from_str_radix(hex, 16).ok().or_else(|| s.0.resolve(&a))
                });
                let first = wanted.map_or(Target::Func(s.0.prog.bin.entry), |va| s.0.classify(va));
                let known = match first {
                    Target::Func(va) => s.0.is_func(va),
                    Target::Refs(_) => true,
                };
                self.session = Some(s.0);
                self.tab = LeftTab::Functions;
                self.filter.clear();
                self.refilter();
                self.history.clear();
                self.pos = 0;
                self.pending = None;
                self.shown = None;
                self.cache.clear();
                self.cache_order.clear();
                let reset = scroll_to(list_id(), 0.0);
                if known {
                    Task::batch([reset, self.open(first)])
                } else {
                    reset
                }
            }
            Err(e) => {
                self.error = Some(e);
                Task::none()
            }
        }
    }

    fn refilter(&mut self) {
        self.list_y = 0.0;
        let Some(s) = &self.session else {
            self.filtered.clear();
            return;
        };
        let list = s.list(self.tab);
        let needle = self.filter.trim().to_lowercase();
        if needle.is_empty() {
            self.filtered = (0..list.len() as u32).collect();
            return;
        }
        let hex = needle.strip_prefix("0x").unwrap_or(&needle);
        self.filtered = list
            .iter()
            .enumerate()
            .filter(|(_, e)| e.lower.contains(&needle) || (!hex.is_empty() && e.addr.contains(hex)))
            .map(|(i, _)| i as u32)
            .collect();
    }

    /// Open a target as a new history entry.
    fn open(&mut self, target: Target) -> Task<Message> {
        if self.current() == Some(target) {
            return Task::none();
        }
        if let Some(h) = self.history.get_mut(self.pos) {
            h.1 = self.code_y;
            self.history.truncate(self.pos + 1);
        }
        if self.history.len() >= HISTORY_CAP {
            self.history.remove(0);
        }
        self.history.push((target, 0.0));
        self.pos = self.history.len() - 1;
        self.navigate(target, 0.0)
    }

    /// Move to another history entry, restoring where it was scrolled to.
    fn step(&mut self, to: usize) -> Task<Message> {
        self.history[self.pos].1 = self.code_y;
        self.pos = to;
        let (target, y) = self.history[to];
        self.navigate(target, y)
    }

    fn navigate(&mut self, target: Target, y: f32) -> Task<Message> {
        let Some(s) = self.session.clone() else {
            return Task::none();
        };
        let mode = match target {
            Target::Func(_) => self.mode,
            Target::Refs(_) => ViewMode::Decomp,
        };
        let key = (target, mode);
        if let Some(r) = self.cache.get(&key).cloned() {
            return self.present(key, r, y);
        }
        self.pending = Some((key, y));
        Task::perform(
            async move { Shared(Arc::new(render(&s, target, mode))) },
            move |r| Message::Rendered(key, r),
        )
    }

    fn present(&mut self, key: Key, r: Arc<Rendered>, y: f32) -> Task<Message> {
        self.pending = None;
        self.shown = Some((key, r));
        self.code_y = y;
        self.note.clear();
        let code = scroll_to(code_id(), y);
        match self.reveal(key.0) {
            Some(list) => Task::batch([code, list]),
            None => code,
        }
    }

    /// Scroll the function list so the shown function is on screen.
    fn reveal(&mut self, target: Target) -> Option<Task<Message>> {
        let Target::Func(va) = target else { return None };
        if self.tab != LeftTab::Functions {
            return None;
        }
        let s = self.session.as_ref()?;
        let row = self.filtered.binary_search_by_key(&va, |&i| s.funcs[i as usize].va).ok()?;
        let y = row as f32 * ROW_H;
        let view_h = (self.win.height - 170.0).max(ROW_H * 4.0);
        if y >= self.list_y && y + ROW_H <= self.list_y + view_h {
            return None;
        }
        self.list_y = (y - view_h / 3.0).max(0.0);
        Some(scroll_to(list_id(), self.list_y))
    }

    fn remember(&mut self, key: Key, r: Arc<Rendered>) {
        if self.cache.insert(key, r).is_none() {
            self.cache_order.push_back(key);
            if self.cache_order.len() > CACHE_CAP {
                if let Some(old) = self.cache_order.pop_front() {
                    self.cache.remove(&old);
                }
            }
        }
    }

    // -- view ---------------------------------------------------------------

    fn view(&self) -> Element<'_, Message> {
        let body: Element<Message> = if self.session.is_some() {
            row![self.sidebar(), vline(), self.main_pane()].height(Length::Fill).into()
        } else {
            self.welcome()
        };
        container(column![self.top_bar(), hline(), body, hline(), self.status_bar()])
            .style(theme::window)
            .into()
    }

    fn top_bar(&self) -> Element<'_, Message> {
        let can_load = !self.loading && !self.path.trim().is_empty();
        container(
            row![
                text("redec").font(theme::ui_bold()).size(17).color(theme::ACCENT),
                text_input("Path to a binary, or drop a file on the window", &self.path)
                    .on_input(Message::PathChanged)
                    .on_submit(Message::LoadPath)
                    .size(13)
                    .padding([6, 8])
                    .style(theme::input),
                action("Open...", (!self.loading).then_some(Message::PickFile)),
                action("Load", can_load.then_some(Message::LoadPath)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .padding([8, 12])
        .style(theme::bar)
        .into()
    }

    fn welcome(&self) -> Element<'_, Message> {
        let hint = if self.loading {
            "Analyzing. Large binaries take a few seconds."
        } else {
            "Drop a binary on this window, paste a path above, or use Open."
        };
        center(
            column![
                text("redec").font(theme::ui_bold()).size(44).color(theme::ACCENT),
                text("multithreaded decompiler").size(14).color(theme::DIM),
                space().height(14),
                text(hint).size(14).color(theme::TEXT),
            ]
            .spacing(4)
            .align_x(Alignment::Center),
        )
        .into()
    }

    fn sidebar(&self) -> Element<'_, Message> {
        let Some(s) = self.session.as_ref() else {
            return column![].into();
        };
        let tab = |label: &'static str, t: LeftTab| {
            button(text(label).size(13).width(Length::Fill).align_x(alignment::Horizontal::Center))
                .on_press(Message::SetLeftTab(t))
                .padding([6, 0])
                .width(Length::Fill)
                .style(theme::tab(self.tab == t))
        };
        let tabs = row![
            tab("Functions", LeftTab::Functions),
            tab("Strings", LeftTab::Strings),
            tab("Imports", LeftTab::Imports),
        ]
        .spacing(2);

        let filter = text_input("Filter by name or address", &self.filter)
            .id(filter_id())
            .on_input(Message::FilterChanged)
            .on_submit(Message::FilterSubmit)
            .size(13)
            .padding([6, 8])
            .style(theme::input);

        let list = s.list(self.tab);
        let count = text(format!("{} of {}", commas(self.filtered.len()), commas(list.len())))
            .size(11)
            .color(theme::DIM);

        let total = self.filtered.len();
        let (first, last) = visible(total, self.list_y, self.win.height, ROW_H);
        let selected = self.current().map(|t| match t {
            Target::Func(va) | Target::Refs(va) => va,
        });
        let mut rows = Column::with_capacity(last - first + 2).push(space().height(first as f32 * ROW_H));
        for &i in &self.filtered[first..last] {
            let e = &list[i as usize];
            let open = match self.tab {
                LeftTab::Functions => Message::Open(e.va),
                _ => Message::OpenRefs(e.va),
            };
            rows = rows.push(
                button(
                    row![
                        text(&e.addr).font(theme::MONO).size(12).color(theme::DIM),
                        text(&e.label).font(theme::MONO).size(12).wrapping(Wrapping::None),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .on_press(open)
                .width(Length::Fill)
                .height(ROW_H)
                .padding([0, 10])
                .clip(true)
                .style(theme::list_row(selected == Some(e.va))),
            );
        }
        rows = rows.push(space().height((total - last) as f32 * ROW_H));

        let list = scrollable(rows)
            .id(list_id())
            .direction(Direction::Vertical(Scrollbar::hidden()))
            .on_scroll(|v| Message::ListScrolled(v.absolute_offset().y))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(theme::scroll);
        let list = row![list, vbar(total as f32 * ROW_H, self.list_y, Message::ListJump)];

        container(column![
            container(column![tabs, filter, count].spacing(6)).padding([8, 8]),
            hline(),
            list,
        ])
        .width(SIDEBAR_W)
        .style(theme::panel)
        .into()
    }

    fn main_pane(&self) -> Element<'_, Message> {
        let Some((key, r)) = self.shown.as_ref() else {
            let hint = if self.pending.is_some() { "Working..." } else { "Pick a function on the left." };
            return center(text(hint).size(14).color(theme::DIM)).into();
        };
        let is_func = matches!(key.0, Target::Func(_));
        let nav = |label: &'static str, on: bool, msg: Message| {
            button(text(label).size(14)).on_press_maybe(on.then_some(msg)).padding([4, 10]).style(theme::action)
        };
        let view_tab = |label: &'static str, m: ViewMode| {
            button(text(label).size(13))
                .on_press_maybe(is_func.then_some(Message::SetView(m)))
                .padding([5, 14])
                .style(theme::tab(is_func && key.1 == m))
        };
        let busy = if self.pending.is_some() { "  ·  working..." } else { "" };
        let header = container(
            row![
                nav("←", self.pos > 0, Message::Back),
                nav("→", self.pos + 1 < self.history.len(), Message::Forward),
                container(
                    row![
                        text(&r.title).font(theme::MONO).size(15).wrapping(Wrapping::None),
                        container(text(format!("{:#x}", r.addr)).font(theme::MONO).size(12).color(theme::ACCENT))
                            .padding([2, 6])
                            .style(theme::chip),
                        text(format!("{}{busy}", r.meta)).size(12).color(theme::DIM).wrapping(Wrapping::None),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .clip(true),
                row![
                    view_tab("Pseudo-C", ViewMode::Decomp),
                    view_tab("Disasm", ViewMode::Disasm),
                    view_tab("CFG", ViewMode::Cfg),
                ]
                .spacing(2),
                action("Copy", (!r.doc.is_empty()).then_some(Message::Copy)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .padding([7, 10])
        .style(theme::bar);

        let content: Element<Message> = match &r.graph {
            Some(layout) => canvas(cfg_view::CfgView { layout: layout.clone() })
                .width(Length::Fill)
                .height(Length::Fill)
                .into(),
            None => self.code(&r.doc),
        };

        let mut pane = column![header, hline(), content];
        if !r.callers.is_empty() || !r.callees.is_empty() {
            pane = pane.push(hline()).push(
                container(row![xref_list("CALLERS", &r.callers), vline(), xref_list("CALLS", &r.callees)])
                    .height(XREF_H)
                    .style(theme::panel),
            );
        }
        pane.width(Length::Fill).into()
    }

    fn code<'a>(&self, doc: &'a [Line]) -> Element<'a, Message> {
        let total = doc.len();
        let (first, last) = visible(total, self.code_y, self.win.height, LINE_H);
        let mut lines = Column::with_capacity(last - first + 2).push(space().height(first as f32 * LINE_H));
        for (n, line) in doc[first..last].iter().enumerate() {
            let spans: Vec<_> = line
                .iter()
                .map(|t| span::<u64, Font>(t.text.as_str()).color(theme::tok(t.kind)).link_maybe(t.link))
                .collect();
            lines = lines.push(
                row![
                    text(format!("{}", first + n + 1))
                        .font(theme::MONO)
                        .size(12)
                        .color(theme::FAINT)
                        .width(56)
                        .align_x(alignment::Horizontal::Right),
                    rich_text(spans)
                        .font(theme::MONO)
                        .size(13)
                        .wrapping(Wrapping::None)
                        .on_link_click(Message::Open),
                ]
                .spacing(16)
                .height(LINE_H)
                .align_y(Alignment::Center),
            );
        }
        lines = lines.push(space().height((total - last) as f32 * LINE_H + 12.0));

        let code = scrollable(container(lines).padding([6, 0]))
            .id(code_id())
            .direction(Direction::Both {
                vertical: Scrollbar::hidden(),
                horizontal: bar_10(),
            })
            .on_scroll(|v| Message::CodeScrolled(v.absolute_offset().y))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(theme::scroll);
        row![code, vbar(total as f32 * LINE_H + 24.0, self.code_y, Message::CodeJump)].into()
    }

    fn status_bar(&self) -> Element<'_, Message> {
        let (left, color) = if self.loading {
            (format!("Loading {} ...", self.path), theme::ACCENT)
        } else if let Some(e) = &self.error {
            (format!("Load failed: {e}"), theme::RED)
        } else if let Some(s) = &self.session {
            (
                format!(
                    "{}  ·  {}  ·  base {:#x}  ·  {} functions  ·  {} strings  ·  {} imports  ·  loaded in {:.2}s",
                    s.file,
                    s.prog.bin.arch.as_str(),
                    s.prog.bin.image_base,
                    commas(s.funcs.len()),
                    commas(s.strings.len()),
                    commas(s.imports.len()),
                    s.secs
                ),
                theme::DIM,
            )
        } else {
            ("No binary loaded".to_string(), theme::DIM)
        };
        let right = if self.note.is_empty() {
            format!(
                "{} {} in memory  ·  Alt+←/→ history  ·  Ctrl+F filter  ·  Ctrl+1/2/3 view",
                self.cache.len(),
                if self.cache.len() == 1 { "view" } else { "views" }
            )
        } else {
            self.note.clone()
        };
        container(
            row![
                text(left).size(12).color(color).wrapping(Wrapping::None),
                space().width(Length::Fill),
                text(right).size(12).color(theme::DIM).wrapping(Wrapping::None),
            ]
            .spacing(16),
        )
        .padding([4, 12])
        .style(theme::bar)
        .clip(true)
        .into()
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn on_event(event: Event, _status: event::Status, _window: window::Id) -> Option<Message> {
    use keyboard::key::Named;
    use keyboard::Key;
    match event {
        Event::Window(window::Event::Resized(size)) => Some(Message::Resized(size)),
        Event::Window(window::Event::Opened { size, .. }) => Some(Message::Resized(size)),
        Event::Window(window::Event::FileDropped(p)) => Some(Message::Picked(Some(p))),
        Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Back)) => Some(Message::Back),
        Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Forward)) => Some(Message::Forward),
        Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. }) => match key.as_ref() {
            Key::Named(Named::ArrowLeft) if modifiers.alt() => Some(Message::Back),
            Key::Named(Named::ArrowRight) if modifiers.alt() => Some(Message::Forward),
            Key::Character("f") if modifiers.command() => Some(Message::FocusFilter),
            Key::Character("1") if modifiers.command() => Some(Message::SetView(ViewMode::Decomp)),
            Key::Character("2") if modifiers.command() => Some(Message::SetView(ViewMode::Disasm)),
            Key::Character("3") if modifiers.command() => Some(Message::SetView(ViewMode::Cfg)),
            _ => None,
        },
        _ => None,
    }
}

/// Rows to build for a virtualized list: the ones on screen plus a margin.
fn visible(total: usize, scroll: f32, view_h: f32, row_h: f32) -> (usize, usize) {
    let first = ((scroll.max(0.0) / row_h) as usize).saturating_sub(OVERSCAN).min(total);
    let count = (view_h / row_h) as usize + OVERSCAN * 2 + 2;
    (first, (first + count).min(total))
}

fn scroll_to(id: Id, y: f32) -> Task<Message> {
    operation::scroll_to(id, AbsoluteOffset { x: 0.0, y })
}

/// Scroll vertically and leave the horizontal position alone.
fn jump_to(id: Id, y: f32) -> Task<Message> {
    operation::scroll_to(id, AbsoluteOffset { x: None, y: Some(y) })
}

fn vbar<'a>(content: f32, offset: f32, on_scroll: fn(f32) -> Message) -> Element<'a, Message> {
    canvas(scrollbar::VBar {
        content,
        offset,
        on_scroll,
    })
    .width(10)
    .height(Length::Fill)
    .into()
}

fn bar_10() -> Scrollbar {
    Scrollbar::new().width(10).scroller_width(10).margin(0)
}

fn hline<'a>() -> Element<'a, Message> {
    container(space().width(Length::Fill).height(1)).style(theme::line).into()
}

fn vline<'a>() -> Element<'a, Message> {
    container(space().width(1).height(Length::Fill)).style(theme::line).into()
}

fn action<'a>(label: &'a str, msg: Option<Message>) -> Element<'a, Message> {
    button(text(label).size(13))
        .on_press_maybe(msg)
        .padding([6, 12])
        .style(theme::action)
        .into()
}

fn xref_list<'a>(label: &'a str, items: &'a [(u64, String)]) -> Element<'a, Message> {
    let mut rows = Column::with_capacity(items.len().min(XREF_CAP) + 1);
    for (va, name) in items.iter().take(XREF_CAP) {
        rows = rows.push(
            button(
                row![
                    text(format!("{va:x}")).font(theme::MONO).size(12).color(theme::DIM),
                    text(name).font(theme::MONO).size(12).wrapping(Wrapping::None),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .on_press(Message::Open(*va))
            .width(Length::Fill)
            .height(20)
            .padding([0, 10])
            .clip(true)
            .style(theme::list_row(false)),
        );
    }
    if items.len() > XREF_CAP {
        rows = rows.push(
            container(text(format!("{} more not shown", commas(items.len() - XREF_CAP))).size(11).color(theme::DIM))
                .padding([2, 10]),
        );
    }
    column![
        container(
            text(format!("{label}  {}", commas(items.len())))
                .font(theme::ui_bold())
                .size(11)
                .color(theme::DIM)
        )
        .padding([5, 10]),
        scrollable(rows)
            .direction(Direction::Vertical(bar_10()))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(theme::scroll),
    ]
    .width(Length::FillPortion(1))
    .into()
}

fn commas(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn trunc(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(n).collect();
        t.push_str("...");
        t
    }
}
