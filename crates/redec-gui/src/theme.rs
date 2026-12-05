//! Colors and widget styles: flat charcoal panels, square corners, tight
//! spacing, one gold accent on every interactive state.

use crate::highlight::Kind;
use iced::widget::{button, container, scrollable, text_input};
use iced::{Background, Border, Color, Font, Shadow, Theme};

const fn hex(v: u32) -> Color {
    Color {
        r: ((v >> 16) & 0xff) as f32 / 255.0,
        g: ((v >> 8) & 0xff) as f32 / 255.0,
        b: (v & 0xff) as f32 / 255.0,
        a: 1.0,
    }
}

pub const BG: Color = hex(0x121212);
pub const PANEL: Color = hex(0x171717);
pub const BAR: Color = hex(0x1A1A1A);
pub const SURFACE: Color = hex(0x1F1F1F);
pub const SURFACE_HI: Color = hex(0x2A2A2A);
pub const BORDER: Color = hex(0x2E2E2E);
pub const DEEP: Color = hex(0x0A0A0A);
pub const TEXT: Color = hex(0xE0E0DC);
pub const DIM: Color = hex(0x73736E);
pub const FAINT: Color = hex(0x4A4A46);
pub const ACCENT: Color = hex(0xFFD700);
pub const ACCENT_HOVER: Color = hex(0xCCAB00);
pub const ACCENT_DARK: Color = hex(0x332B00);
pub const ON_ACCENT: Color = hex(0x121212);

pub const TEAL: Color = hex(0x6CB6C9);
pub const ORANGE: Color = hex(0xE8A75D);
pub const GREEN: Color = hex(0xA5C261);
pub const PURPLE: Color = hex(0xB294BB);
pub const RED: Color = hex(0xD9655B);
pub const PUNCT: Color = hex(0x9A9A94);

pub const UI: Font = Font::with_name("Segoe UI");
pub const MONO: Font = Font::with_name("Consolas");

pub fn ui_bold() -> Font {
    Font {
        weight: iced::font::Weight::Semibold,
        ..UI
    }
}

pub fn app_theme() -> Theme {
    Theme::custom(
        "redec",
        iced::theme::Palette {
            background: BG,
            text: TEXT,
            primary: ACCENT,
            success: GREEN,
            warning: ORANGE,
            danger: RED,
        },
    )
}

/// Color of a syntax token.
pub fn tok(kind: Kind) -> Color {
    match kind {
        Kind::Plain | Kind::Reg => TEXT,
        Kind::Keyword | Kind::Flow => ACCENT,
        Kind::Type => TEAL,
        Kind::Func => ORANGE,
        Kind::Str => GREEN,
        Kind::Num => PURPLE,
        Kind::Comment | Kind::Addr => DIM,
        Kind::Note => RED,
        Kind::Punct => PUNCT,
        Kind::Mnemonic => TEAL,
        Kind::Label => ACCENT_HOVER,
    }
}

fn square(color: Color, width: f32) -> Border {
    Border {
        color,
        width,
        radius: 0.0.into(),
    }
}

fn fill(color: Color) -> container::Style {
    container::Style {
        background: Some(Background::Color(color)),
        ..container::Style::default()
    }
}

pub fn window(_: &Theme) -> container::Style {
    fill(BG)
}

pub fn panel(_: &Theme) -> container::Style {
    fill(PANEL)
}

pub fn bar(_: &Theme) -> container::Style {
    fill(BAR)
}

pub fn line(_: &Theme) -> container::Style {
    fill(BORDER)
}

pub fn chip(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(SURFACE)),
        border: square(BORDER, 1.0),
        ..container::Style::default()
    }
}

fn btn(bg: Color, fg: Color) -> button::Style {
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: fg,
        border: square(Color::TRANSPARENT, 0.0),
        shadow: Shadow::default(),
        snap: true,
    }
}

/// A row in a list: quiet until hovered, gold when selected.
pub fn list_row(selected: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| match (selected, status) {
        (true, _) => btn(ACCENT_DARK, ACCENT),
        (false, button::Status::Hovered) => btn(SURFACE, TEXT),
        (false, button::Status::Pressed) => btn(SURFACE_HI, TEXT),
        (false, _) => btn(Color::TRANSPARENT, TEXT),
    }
}

/// A tab: the active one is filled with the accent.
pub fn tab(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| match (active, status) {
        (true, _) => btn(ACCENT, ON_ACCENT),
        (false, button::Status::Hovered) => btn(ACCENT_HOVER, ON_ACCENT),
        (false, button::Status::Pressed) => btn(ACCENT, ON_ACCENT),
        (false, button::Status::Disabled) => btn(BAR, FAINT),
        (false, button::Status::Active) => btn(SURFACE, TEXT),
    }
}

/// A toolbar action.
pub fn action(_: &Theme, status: button::Status) -> button::Style {
    match status {
        button::Status::Active => btn(ACCENT_DARK, TEXT),
        button::Status::Hovered => btn(ACCENT_HOVER, ON_ACCENT),
        button::Status::Pressed => btn(ACCENT, ON_ACCENT),
        button::Status::Disabled => btn(BAR, FAINT),
    }
}

pub fn input(_: &Theme, status: text_input::Status) -> text_input::Style {
    let edge = match status {
        text_input::Status::Focused { .. } => ACCENT_HOVER,
        text_input::Status::Hovered => FAINT,
        _ => BORDER,
    };
    text_input::Style {
        background: Background::Color(SURFACE),
        border: square(edge, 1.0),
        icon: DIM,
        placeholder: DIM,
        value: TEXT,
        selection: Color { a: 0.35, ..ACCENT },
    }
}

pub fn scroll(_: &Theme, status: scrollable::Status) -> scrollable::Style {
    const IDLE: Color = hex(0x4A4A46);
    let (v, h) = match status {
        scrollable::Status::Active { .. } => (IDLE, IDLE),
        scrollable::Status::Hovered {
            is_horizontal_scrollbar_hovered,
            is_vertical_scrollbar_hovered,
            ..
        } => (
            if is_vertical_scrollbar_hovered { ACCENT_HOVER } else { BORDER },
            if is_horizontal_scrollbar_hovered { ACCENT_HOVER } else { BORDER },
        ),
        scrollable::Status::Dragged {
            is_horizontal_scrollbar_dragged,
            is_vertical_scrollbar_dragged,
            ..
        } => (
            if is_vertical_scrollbar_dragged { ACCENT } else { BORDER },
            if is_horizontal_scrollbar_dragged { ACCENT } else { BORDER },
        ),
    };
    let rail = |c: Color| scrollable::Rail {
        background: Some(Background::Color(DEEP)),
        border: square(Color::TRANSPARENT, 0.0),
        scroller: scrollable::Scroller {
            background: Background::Color(c),
            border: square(Color::TRANSPARENT, 0.0),
        },
    };
    scrollable::Style {
        container: container::Style::default(),
        vertical_rail: rail(v),
        horizontal_rail: rail(h),
        gap: Some(Background::Color(DEEP)),
        auto_scroll: scrollable::AutoScroll {
            background: Background::Color(SURFACE),
            border: square(BORDER, 1.0),
            shadow: Shadow::default(),
            icon: TEXT,
        },
    }
}
