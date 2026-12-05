//! Headless UI tests. They drive the real `view` with iced's simulator and feed
//! the resulting messages back through `update`. The binary under test is this
//! test executable itself, so no fixture file is needed.

use super::*;
use iced::{event, Point};
use iced_test::core::Settings;
use iced_test::simulator::click;
use iced_test::Simulator;
use std::sync::OnceLock;

const SIZE: Size = Size::new(1500.0, 920.0);

fn session() -> Arc<Session> {
    static S: OnceLock<Arc<Session>> = OnceLock::new();
    S.get_or_init(|| {
        let exe = std::env::current_exe().expect("test exe path");
        Arc::new(Session::load(&exe.to_string_lossy(), None).expect("load test exe"))
    })
    .clone()
}

fn loaded() -> App {
    let mut app = App::new();
    let _ = app.loaded(Ok(Shared(session())));
    settle(&mut app);
    app
}

/// Do the render that a real run hands to the thread pool.
fn settle(app: &mut App) {
    while let Some((key, _)) = app.pending {
        let s = app.session.clone().expect("session");
        let r = render(&s, key.0, key.1);
        let _ = app.update(Message::Rendered(key, Shared(Arc::new(r))));
    }
}

fn send(app: &mut App, message: Message) {
    let _ = app.update(message);
    settle(app);
}

/// Simulate input against the current view, then apply what it produced.
fn interact(app: &mut App, f: impl FnOnce(&mut Simulator<'_, Message>)) -> Vec<Message> {
    let messages: Vec<Message> = {
        let mut ui = Simulator::with_size(Settings::default(), SIZE, app.view());
        f(&mut ui);
        ui.into_messages().collect()
    };
    for m in &messages {
        send(app, m.clone());
    }
    messages
}

fn shown(app: &App) -> (Key, Arc<Rendered>) {
    let (key, r) = app.shown.as_ref().expect("something shown");
    (*key, r.clone())
}

/// A function whose pseudo-C contains at least one clickable name.
fn func_with_link(s: &Session) -> u64 {
    s.funcs
        .iter()
        .skip(50)
        .take(4000)
        .map(|e| e.va)
        .find(|&va| {
            render(s, Target::Func(va), ViewMode::Decomp)
                .doc
                .iter()
                .take(30)
                .flatten()
                .any(|t| t.link.is_some_and(|l| l != va))
        })
        .expect("a function that calls another")
}

#[test]
fn history_goes_back_and_forward_and_reuses_rendered_views() {
    let mut app = loaded();
    let s = session();
    let (a, b, c) = (s.funcs[10].va, s.funcs[20].va, s.funcs[30].va);

    send(&mut app, Message::Open(a));
    send(&mut app, Message::Open(b));
    assert_eq!(app.current(), Some(Target::Func(b)));
    assert_eq!(shown(&app).1.addr, b);

    send(&mut app, Message::Back);
    assert_eq!(shown(&app).1.addr, a);
    send(&mut app, Message::Forward);
    assert_eq!(shown(&app).1.addr, b);

    let cached = app.cache.len();
    send(&mut app, Message::Back);
    send(&mut app, Message::Forward);
    assert_eq!(app.cache.len(), cached, "revisits must come from memory");

    send(&mut app, Message::Back);
    let len = app.history.len();
    send(&mut app, Message::Open(c));
    assert_eq!(app.history.len(), len, "opening from the middle drops the forward entries");
    assert_eq!(app.current(), Some(Target::Func(c)));
    let pos = app.pos;
    send(&mut app, Message::Forward);
    assert_eq!(app.pos, pos, "nothing to go forward to");
}

#[test]
fn clicking_tabs_switches_lists_and_views() {
    let mut app = loaded();
    let s = session();
    send(&mut app, Message::Open(s.funcs[10].va));

    interact(&mut app, |ui| {
        ui.click("Strings").expect("Strings tab");
    });
    assert_eq!(app.tab, LeftTab::Strings);
    assert_eq!(app.filtered.len(), s.strings.len());

    interact(&mut app, |ui| {
        ui.click("Imports").expect("Imports tab");
    });
    assert_eq!(app.tab, LeftTab::Imports);
    assert_eq!(app.filtered.len(), s.imports.len());

    interact(&mut app, |ui| {
        ui.click("Disasm").expect("Disasm tab");
    });
    let (key, r) = shown(&app);
    assert_eq!(key.1, ViewMode::Disasm);
    assert!(r.doc.iter().flatten().any(|t| t.kind == Kind::Addr));

    interact(&mut app, |ui| {
        ui.click("CFG").expect("CFG tab");
    });
    let (key, r) = shown(&app);
    assert_eq!(key.1, ViewMode::Cfg);
    assert!(r.graph.is_some());
}

#[test]
fn filter_matches_names_and_addresses_and_enter_opens_the_first_hit() {
    let mut app = loaded();
    let s = session();
    let want = &s.funcs[s.funcs.len() / 2];

    send(&mut app, Message::FilterChanged(format!("0x{}", want.addr)));
    assert!(!app.filtered.is_empty());
    assert!(app.filtered.iter().all(|&i| s.funcs[i as usize].addr.contains(&want.addr)));

    send(&mut app, Message::FilterChanged(want.label.to_uppercase()));
    assert!(app.filtered.iter().any(|&i| s.funcs[i as usize].va == want.va));
    let first = s.funcs[app.filtered[0] as usize].va;
    send(&mut app, Message::FilterSubmit);
    assert_eq!(app.current(), Some(Target::Func(first)));

    send(&mut app, Message::FilterChanged("no such function anywhere".into()));
    assert!(app.filtered.is_empty());
    let mut ui = Simulator::with_size(Settings::default(), SIZE, app.view());
    assert!(ui.find("0 of ").is_err());
    let count = format!("0 of {}", commas(s.funcs.len()));
    assert!(ui.find(count.as_str()).is_ok());
}

#[test]
fn list_builds_only_the_rows_near_the_scroll_position() {
    let mut app = loaded();
    let s = session();
    assert!(s.funcs.len() > 2000, "test exe should have many functions");
    let far = s.funcs.len() - 5;

    // Loading opens the entry point and scrolls the list to it, so start at the top.
    send(&mut app, Message::ListJump(0.0));
    {
        let mut ui = Simulator::with_size(Settings::default(), SIZE, app.view());
        assert!(ui.find(s.funcs[0].addr.as_str()).is_ok(), "first row is built at the top");
        assert!(ui.find(s.funcs[far].addr.as_str()).is_err(), "a far row is not built yet");
    }

    send(&mut app, Message::ListJump(far as f32 * ROW_H));
    let mut ui = Simulator::with_size(Settings::default(), SIZE, app.view());
    assert!(ui.find(s.funcs[far].addr.as_str()).is_ok(), "the far row exists after scrolling");
    assert!(ui.find(s.funcs[0].addr.as_str()).is_err(), "the first row was dropped");
}

#[test]
fn wheel_and_scrollbar_report_scroll_positions() {
    let mut app = loaded();

    let wheel = interact(&mut app, |ui| {
        ui.point_at(Point::new(120.0, 400.0));
        let _ = ui.simulate([Event::Mouse(mouse::Event::WheelScrolled {
            delta: mouse::ScrollDelta::Lines { x: 0.0, y: -5.0 },
        })]);
    });
    assert!(
        wheel.iter().any(|m| matches!(m, Message::ListScrolled(y) if *y > 0.0)),
        "wheel over the list: {wheel:?}"
    );

    let rail = interact(&mut app, |ui| {
        ui.point_at(Point::new(SIDEBAR_W - 5.0, 700.0));
        let _ = ui.simulate(click());
    });
    let jumped = rail.iter().find_map(|m| match m {
        Message::ListJump(y) => Some(*y),
        _ => None,
    });
    let total = app.filtered.len() as f32 * ROW_H;
    let y = jumped.unwrap_or_else(|| panic!("click on the list rail: {rail:?}"));
    assert!(y > total * 0.4 && y < total, "rail click near the bottom jumped to {y} of {total}");
    assert_eq!(app.list_y, y);
}

#[test]
fn clicking_a_name_in_the_code_opens_that_function() {
    let mut app = loaded();
    let s = session();
    let va = func_with_link(&s);
    send(&mut app, Message::Open(va));
    let (_, r) = shown(&app);
    let targets: Vec<u64> = r.doc.iter().flatten().filter_map(|t| t.link).collect();

    let messages = interact(&mut app, |ui| {
        for row in 0..34 {
            for col in 0..140 {
                ui.point_at(Point::new(SIDEBAR_W + 70.0 + col as f32 * 5.0, 96.0 + row as f32 * 9.0));
                if ui.simulate(click()).contains(&event::Status::Captured) {
                    return;
                }
            }
        }
    });
    let opened = messages
        .iter()
        .find_map(|m| match m {
            Message::Open(t) => Some(*t),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no link was hit: {messages:?}"));
    assert!(targets.contains(&opened));
    let expect = s.classify(opened);
    assert_eq!(app.current(), Some(expect));
}

#[test]
fn string_rows_open_their_references() {
    let mut app = loaded();
    let s = session();
    let (va, refs) = s
        .strings
        .iter()
        .map(|e| (e.va, s.prog.xref.refs_to(e.va).len()))
        .find(|&(_, n)| n > 0)
        .expect("a referenced string");

    send(&mut app, Message::SetLeftTab(LeftTab::Strings));
    send(&mut app, Message::OpenRefs(va));
    let (key, r) = shown(&app);
    assert_eq!(key, (Target::Refs(va), ViewMode::Decomp));
    assert_eq!(r.doc.iter().flatten().filter(|t| t.kind == Kind::Func).count(), refs.min(REFS_CAP));

    // View tabs do nothing for a references page.
    let before = app.mode;
    interact(&mut app, |ui| {
        let _ = ui.click("Disasm");
    });
    assert_eq!(app.mode, before);
}

#[test]
fn cfg_view_pans_and_zooms() {
    let mut app = loaded();
    let s = session();
    let va = s
        .funcs
        .iter()
        .map(|e| e.va)
        .find(|&va| (8..40).contains(&cfg::build_fast(&s.prog.bin, &s.prog.find_function(va)).blocks.len()))
        .expect("a function with a mid-sized CFG");
    send(&mut app, Message::SetView(ViewMode::Cfg));
    send(&mut app, Message::Open(va));
    assert!(shown(&app).1.graph.is_some());

    let dir = std::env::var_os("REDEC_GUI_SNAP_DIR")
        .map_or_else(|| std::env::temp_dir().join("redec-gui-snapshots"), PathBuf::from);
    let _ = std::fs::remove_dir_all(&dir);
    let theme = theme::app_theme();
    let mut ui = Simulator::with_size(Settings::default(), SIZE, app.view());
    let fit = ui.snapshot(&theme).expect("snapshot");
    assert!(fit.matches_image(dir.join("cfg_fit")).expect("write fit"));

    let center = Point::new(SIDEBAR_W + 500.0, 400.0);
    ui.point_at(center);
    let _ = ui.simulate([Event::Mouse(mouse::Event::WheelScrolled {
        delta: mouse::ScrollDelta::Lines { x: 0.0, y: 5.0 },
    })]);
    let zoomed = ui.snapshot(&theme).expect("snapshot");
    assert!(!zoomed.matches_image(dir.join("cfg_fit")).expect("compare"), "wheel must change the view");
    assert!(zoomed.matches_image(dir.join("cfg_zoomed")).expect("write zoomed"));

    let _ = ui.simulate([Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left))]);
    let to = Point::new(center.x - 220.0, center.y + 130.0);
    ui.point_at(to);
    let _ = ui.simulate([
        Event::Mouse(mouse::Event::CursorMoved { position: to }),
        Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
    ]);
    let panned = ui.snapshot(&theme).expect("snapshot");
    assert!(!panned.matches_image(dir.join("cfg_zoomed")).expect("compare"), "drag must move the view");
    assert!(panned.matches_image(dir.join("cfg_panned")).expect("write panned"));

    let _ = ui.simulate([
        Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Right)),
        Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Right)),
    ]);
    let refit = ui.snapshot(&theme).expect("snapshot");
    assert!(refit.matches_image(dir.join("cfg_fit")).expect("compare"), "right-click must fit again");
}

#[test]
fn pseudo_c_tokens_are_classified() {
    let resolve = |w: &str| (w == "sub_140001000").then_some(0x1_4000_1000u64);
    let line = highlight::c_line("    rax = sub_140001000(rcx, 0x10, \"a // b\"); // note", &resolve);
    let kinds: Vec<(&str, Kind)> = line.iter().map(|t| (t.text.as_str(), t.kind)).collect();
    assert!(kinds.contains(&("sub_140001000", Kind::Func)));
    assert!(kinds.contains(&("0x10", Kind::Num)));
    assert!(kinds.contains(&("\"a // b\"", Kind::Str)));
    assert!(kinds.contains(&("// note", Kind::Comment)));
    assert_eq!(line.iter().find(|t| t.kind == Kind::Func).and_then(|t| t.link), Some(0x1_4000_1000));
    assert_eq!(highlight::to_text(&[line]), "    rax = sub_140001000(rcx, 0x10, \"a // b\"); // note\n");

    let note = highlight::c_line("// redec: 1 block(s) placed outside the structure", &|_| None);
    assert_eq!(note[0].kind, Kind::Note);
    let kw = highlight::c_line("if (x) { return; }", &|_| None);
    assert_eq!(kw[0].kind, Kind::Keyword);
}
