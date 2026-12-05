//! A vertical scrollbar for the virtualized lists. iced's own thumb shrinks to
//! two pixels on a list with tens of thousands of rows; this one keeps a
//! grabbable minimum size and jumps to wherever the rail is clicked.

use crate::theme;
use iced::widget::canvas::{self, Action, Event, Frame};
use iced::{mouse, Point, Rectangle, Renderer, Size, Theme};

const MIN_THUMB: f32 = 32.0;

pub struct VBar<F> {
    /// Total height of the scrolled content.
    pub content: f32,
    /// Current scroll offset.
    pub offset: f32,
    pub on_scroll: F,
}

#[derive(Default)]
pub struct BarState {
    /// Distance from the top of the thumb to the cursor while dragging.
    grab: Option<f32>,
}

impl<F> VBar<F> {
    /// (top, length, largest offset) of the thumb, or None when everything fits.
    fn thumb(&self, h: f32) -> Option<(f32, f32, f32)> {
        let max = self.content - h;
        if max <= 0.5 || h <= 0.0 {
            return None;
        }
        let len = (h * h / self.content).max(MIN_THUMB).min(h);
        let top = (self.offset / max).clamp(0.0, 1.0) * (h - len);
        Some((top, len, max))
    }
}

impl<Message, F: Fn(f32) -> Message> canvas::Program<Message> for VBar<F> {
    type State = BarState;

    fn update(
        &self,
        state: &mut BarState,
        event: &Event,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Option<Action<Message>> {
        let Event::Mouse(ev) = event else { return None };
        let (top, len, max) = self.thumb(bounds.height)?;
        let travel = (bounds.height - len).max(1.0);
        let offset_at = |thumb_top: f32| (thumb_top / travel).clamp(0.0, 1.0) * max;
        match ev {
            mouse::Event::ButtonPressed(mouse::Button::Left) => {
                let p = cursor.position_in(bounds)?;
                if p.y >= top && p.y <= top + len {
                    state.grab = Some(p.y - top);
                    Some(Action::capture())
                } else {
                    state.grab = Some(len / 2.0);
                    Some(Action::publish((self.on_scroll)(offset_at(p.y - len / 2.0))).and_capture())
                }
            }
            mouse::Event::ButtonReleased(mouse::Button::Left) => {
                state.grab.take()?;
                Some(Action::request_redraw())
            }
            mouse::Event::CursorMoved { .. } => {
                let grab = state.grab?;
                let y = cursor.position()?.y - bounds.y;
                Some(Action::publish((self.on_scroll)(offset_at(y - grab))).and_capture())
            }
            _ => None,
        }
    }

    fn draw(
        &self,
        state: &BarState,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Vec<canvas::Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        frame.fill_rectangle(Point::ORIGIN, bounds.size(), theme::DEEP);
        if let Some((top, len, _)) = self.thumb(bounds.height) {
            let color = if state.grab.is_some() {
                theme::ACCENT
            } else if cursor.is_over(bounds) {
                theme::ACCENT_HOVER
            } else {
                theme::FAINT
            };
            frame.fill_rectangle(Point::new(0.0, top), Size::new(bounds.width, len), color);
        }
        vec![frame.into_geometry()]
    }
}
