//! Control-flow graph on an iced Canvas: layered blocks with curved, colored
//! edges. Drag pans, the wheel zooms at the cursor, right-click fits.

use crate::theme;
use iced::widget::canvas::{self, Action, Event, Frame, Path, Stroke, Text};
use iced::{mouse, Color, Point, Rectangle, Renderer, Size, Theme, Vector};
use redec_core::{Cfg, Flow};
use std::collections::HashMap;
use std::sync::Arc;

pub struct BoxN {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub title: String,
    pub lines: Vec<String>,
    /// A block outside the function, such as a tail-call target.
    pub external: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EdgeKind {
    Taken,
    Fall,
    Jump,
}

pub struct Edge {
    pub from: usize,
    pub to: usize,
    pub kind: EdgeKind,
    /// Points at the same or an earlier layer, so it is routed around the side.
    pub back: bool,
}

pub struct CfgLayout {
    pub va: u64,
    pub boxes: Vec<BoxN>,
    pub edges: Vec<Edge>,
    pub w: f32,
    pub h: f32,
}

const FONT: f32 = 11.0;
const CHAR_W: f32 = 6.05;
const LINE_H: f32 = 14.0;
const HEAD_H: f32 = 18.0;
const HGAP: f32 = 44.0;
const VGAP: f32 = 56.0;
const PAD: f32 = 7.0;
const MAX_LINES: usize = 10;
const MAX_COLS: usize = 46;
const MARGIN: f32 = 28.0;

fn clip(s: &str) -> String {
    if s.chars().count() <= MAX_COLS {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(MAX_COLS - 2).collect();
        t.push_str("..");
        t
    }
}

pub fn layout(cfg: &Cfg, name_of: &dyn Fn(u64) -> String) -> CfgLayout {
    let n = cfg.blocks.len();
    let idx: HashMap<u64, usize> = cfg
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.start, i))
        .collect();

    // BFS layering from the entry block.
    let mut layer = vec![-1i32; n];
    if n > 0 {
        layer[0] = 0;
        let mut queue = std::collections::VecDeque::from([0usize]);
        while let Some(u) = queue.pop_front() {
            for s in &cfg.blocks[u].succ {
                if let Some(&v) = idx.get(s) {
                    if layer[v] < 0 {
                        layer[v] = layer[u] + 1;
                        queue.push_back(v);
                    }
                }
            }
        }
    }
    for l in layer.iter_mut() {
        if *l < 0 {
            *l = 0;
        }
    }

    let mut boxes: Vec<BoxN> = cfg
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let external = b.insns.is_empty();
            let title = if i == 0 || external {
                clip(&name_of(b.start))
            } else {
                format!("loc_{:x}", b.start)
            };
            let mut lines: Vec<String> = b.insns.iter().take(MAX_LINES).map(|ins| clip(&ins.text)).collect();
            if b.insns.len() > MAX_LINES {
                lines.push(format!("+{} more", b.insns.len() - MAX_LINES));
            }
            if external {
                lines.push("outside this function".to_string());
            }
            let cols = lines
                .iter()
                .map(|l| l.chars().count())
                .chain([title.chars().count()])
                .max()
                .unwrap_or(4) as f32;
            BoxN {
                x: 0.0,
                y: 0.0,
                w: cols * CHAR_W + PAD * 2.0,
                h: HEAD_H + lines.len() as f32 * LINE_H + PAD,
                title,
                lines,
                external,
            }
        })
        .collect();

    let mut edges = Vec::new();
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, b) in cfg.blocks.iter().enumerate() {
        let last = b.insns.last();
        let cond = last.is_some_and(|l| l.flow == Flow::CondJump);
        let target = last.and_then(|l| l.target);
        for s in &b.succ {
            let Some(&j) = idx.get(s) else { continue };
            let kind = match (cond, target == Some(*s)) {
                (true, true) => EdgeKind::Taken,
                (true, false) => EdgeKind::Fall,
                _ => EdgeKind::Jump,
            };
            edges.push(Edge {
                from: i,
                to: j,
                kind,
                back: layer[j] <= layer[i],
            });
            if layer[j] > layer[i] {
                preds[j].push(i);
            }
        }
    }

    // Rows by layer, each centered, ordered by where their predecessors sit.
    let max_layer = layer.iter().copied().max().unwrap_or(0);
    let mut rows: Vec<Vec<usize>> = vec![Vec::new(); max_layer as usize + 1];
    for i in 0..n {
        rows[layer[i] as usize].push(i);
    }
    let row_w = |row: &[usize], boxes: &[BoxN]| {
        row.iter().map(|&i| boxes[i].w).sum::<f32>() + HGAP * row.len().saturating_sub(1) as f32
    };
    let total_w = rows.iter().map(|r| row_w(r, &boxes)).fold(1.0f32, f32::max);

    let mut y = 0.0f32;
    for row in rows.iter_mut() {
        let center = |i: usize, boxes: &[BoxN]| {
            let p = &preds[i];
            if p.is_empty() {
                f32::MAX
            } else {
                p.iter().map(|&q| boxes[q].x + boxes[q].w / 2.0).sum::<f32>() / p.len() as f32
            }
        };
        let mut keyed: Vec<(f32, usize)> = row.iter().map(|&i| (center(i, &boxes), i)).collect();
        keyed.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
        *row = keyed.into_iter().map(|(_, i)| i).collect();

        let mut x = (total_w - row_w(row, &boxes)) / 2.0;
        let mut row_h = 0.0f32;
        for &i in row.iter() {
            boxes[i].x = x;
            boxes[i].y = y;
            x += boxes[i].w + HGAP;
            row_h = row_h.max(boxes[i].h);
        }
        y += row_h + VGAP;
    }

    CfgLayout {
        va: cfg.func_va,
        boxes,
        edges,
        w: total_w,
        h: (y - VGAP).max(1.0),
    }
}

pub struct CfgView {
    pub layout: Arc<CfgLayout>,
}

#[derive(Default)]
pub struct ViewState {
    /// Function the pan and zoom below belong to.
    va: Option<u64>,
    pan: Vector,
    zoom: f32,
    drag: Option<Point>,
}

impl CfgView {
    fn fit(&self, bounds: Rectangle) -> (Vector, f32) {
        let l = &self.layout;
        let zoom = ((bounds.width - MARGIN * 2.0) / l.w)
            .min((bounds.height - MARGIN * 2.0) / l.h)
            .clamp(0.05, 1.0);
        let pan = Vector::new((bounds.width - l.w * zoom) / 2.0, MARGIN);
        (pan, zoom)
    }

    fn transform(&self, state: &ViewState, bounds: Rectangle) -> (Vector, f32) {
        if state.va == Some(self.layout.va) {
            (state.pan, state.zoom)
        } else {
            self.fit(bounds)
        }
    }
}

fn edge_color(kind: EdgeKind) -> Color {
    match kind {
        EdgeKind::Taken => theme::GREEN,
        EdgeKind::Fall => theme::RED,
        EdgeKind::Jump => theme::TEAL,
    }
}

impl<Message> canvas::Program<Message> for CfgView {
    type State = ViewState;

    fn update(
        &self,
        state: &mut ViewState,
        event: &Event,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Option<Action<Message>> {
        if state.va != Some(self.layout.va) {
            let (pan, zoom) = self.fit(bounds);
            *state = ViewState {
                va: Some(self.layout.va),
                pan,
                zoom,
                drag: None,
            };
        }
        let Event::Mouse(ev) = event else { return None };
        match ev {
            mouse::Event::ButtonPressed(mouse::Button::Left) => {
                let p = cursor.position_in(bounds)?;
                state.drag = Some(p);
                Some(Action::capture())
            }
            mouse::Event::ButtonPressed(mouse::Button::Right) => {
                cursor.position_in(bounds)?;
                let (pan, zoom) = self.fit(bounds);
                state.pan = pan;
                state.zoom = zoom;
                Some(Action::request_redraw().and_capture())
            }
            mouse::Event::ButtonReleased(mouse::Button::Left) => {
                state.drag = None;
                None
            }
            mouse::Event::CursorMoved { .. } => {
                let last = state.drag?;
                let p = cursor.position_from(bounds.position())?;
                state.pan = state.pan + (p - last);
                state.drag = Some(p);
                Some(Action::request_redraw().and_capture())
            }
            mouse::Event::WheelScrolled { delta } => {
                let p = cursor.position_in(bounds)?;
                let steps = match delta {
                    mouse::ScrollDelta::Lines { y, .. } => *y,
                    mouse::ScrollDelta::Pixels { y, .. } => *y / 40.0,
                };
                let zoom = (state.zoom * 1.15f32.powf(steps)).clamp(0.03, 3.0);
                let world = Point::new((p.x - state.pan.x) / state.zoom, (p.y - state.pan.y) / state.zoom);
                state.pan = Vector::new(p.x - world.x * zoom, p.y - world.y * zoom);
                state.zoom = zoom;
                Some(Action::request_redraw().and_capture())
            }
            _ => None,
        }
    }

    fn draw(
        &self,
        state: &ViewState,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let (pan, zoom) = self.transform(state, bounds);
        let at = |x: f32, y: f32| Point::new(x * zoom + pan.x, y * zoom + pan.y);
        let visible = |tl: Point, sz: Size| {
            tl.x < bounds.width && tl.y < bounds.height && tl.x + sz.width > 0.0 && tl.y + sz.height > 0.0
        };
        let boxes = &self.layout.boxes;

        for e in &self.layout.edges {
            let (a, b) = (&boxes[e.from], &boxes[e.to]);
            let color = edge_color(e.kind);
            let (p1, c1, c2, p2, tip) = if e.back {
                let out = a.x.max(b.x) + a.w.max(b.w) + 26.0 + (a.y - b.y).abs() * 0.06;
                let p1 = at(a.x + a.w, a.y + a.h * 0.6);
                let p2 = at(b.x + b.w, b.y + HEAD_H * 0.5);
                (p1, at(out, a.y + a.h * 0.6), at(out, b.y + HEAD_H * 0.5), p2, Vector::new(1.0, 0.0))
            } else {
                let shift = match e.kind {
                    EdgeKind::Taken => -10.0,
                    EdgeKind::Fall => 10.0,
                    EdgeKind::Jump => 0.0,
                };
                let (x1, y1) = (a.x + a.w / 2.0 + shift, a.y + a.h);
                let (x2, y2) = (b.x + b.w / 2.0, b.y);
                let bend = ((y2 - y1) / 2.0).max(18.0);
                (at(x1, y1), at(x1, y1 + bend), at(x2, y2 - bend), at(x2, y2), Vector::new(0.0, -1.0))
            };
            let curve = Path::new(|p| {
                p.move_to(p1);
                p.bezier_curve_to(c1, c2, p2);
            });
            frame.stroke(
                &curve,
                Stroke::default().with_color(color).with_width((1.4 * zoom).clamp(0.6, 1.6)),
            );
            let s = (6.0 * zoom).max(2.0);
            let side = Vector::new(-tip.y, tip.x);
            let base = Point::new(p2.x + tip.x * s * 1.5, p2.y + tip.y * s * 1.5);
            let head = Path::new(|p| {
                p.move_to(p2);
                p.line_to(Point::new(base.x + side.x * s * 0.6, base.y + side.y * s * 0.6));
                p.line_to(Point::new(base.x - side.x * s * 0.6, base.y - side.y * s * 0.6));
                p.close();
            });
            frame.fill(&head, color);
        }

        let with_text = zoom >= 0.42;
        for bx in boxes {
            let tl = at(bx.x, bx.y);
            let sz = Size::new(bx.w * zoom, bx.h * zoom);
            if !visible(tl, sz) {
                continue;
            }
            frame.fill_rectangle(tl, sz, theme::SURFACE);
            frame.fill_rectangle(tl, Size::new(sz.width, HEAD_H * zoom), theme::ACCENT_DARK);
            frame.stroke(
                &Path::rectangle(tl, sz),
                Stroke::default()
                    .with_color(if bx.external { theme::FAINT } else { theme::BORDER })
                    .with_width(1.0),
            );
            if !with_text {
                continue;
            }
            let size = FONT * zoom;
            let label = |content: &str, y: f32, color: Color| Text {
                content: content.to_string(),
                position: at(bx.x + PAD, y),
                color,
                size: size.into(),
                font: theme::MONO,
                ..Text::default()
            };
            frame.fill_text(label(&bx.title, bx.y + 3.0, theme::ACCENT));
            let mut y = bx.y + HEAD_H + 2.0;
            for line in &bx.lines {
                frame.fill_text(label(line, y, if bx.external { theme::DIM } else { theme::TEXT }));
                y += LINE_H;
            }
        }

        frame.fill_rectangle(
            Point::new(0.0, bounds.height - 26.0),
            Size::new(bounds.width, 26.0),
            theme::BG,
        );
        let mut x = 12.0;
        let y = bounds.height - 20.0;
        for (label, color) in [
            ("taken", theme::GREEN),
            ("fallthrough", theme::RED),
            ("jump", theme::TEAL),
            ("drag to pan, wheel to zoom, right-click to fit", theme::DIM),
        ] {
            frame.fill_text(Text {
                content: label.to_string(),
                position: Point::new(x, y),
                color,
                size: 11.0.into(),
                font: theme::UI,
                ..Text::default()
            });
            x += label.len() as f32 * 6.0 + 18.0;
        }

        vec![frame.into_geometry()]
    }

    fn mouse_interaction(&self, state: &ViewState, bounds: Rectangle, cursor: mouse::Cursor) -> mouse::Interaction {
        if state.drag.is_some() {
            mouse::Interaction::Grabbing
        } else if cursor.is_over(bounds) {
            mouse::Interaction::Grab
        } else {
            mouse::Interaction::default()
        }
    }
}
