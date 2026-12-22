use iced::{
    theme::Palette,
    widget::{
        button, checkbox as checkbox_widget, container, scrollable as scrollable_widget, text,
        text_editor as text_editor_widget, text_input as text_input_widget,
    },
    Background, Border, Color, Shadow, Theme,
};

/// Quiet Ledger geometry: almost-square corners everywhere.
pub const RADIUS: f32 = 2.0;

// Brand palette (ByteHive amber on graphite)

pub const AMBER: Color = Color::from_rgb8(0xff, 0xac, 0x1c);
pub const AMBER_LIGHT: Color = Color::from_rgb8(0xff, 0xc4, 0x5c);
pub const AMBER_DARK: Color = Color::from_rgb8(0xff, 0x9b, 0x15);

/// Dark ink used on amber / solid-colour fills.
pub const ACCENT_INK: Color = Color::from_rgb8(0x1a, 0x12, 0x00);
pub const ACCENT_WASH: Color = Color::from_rgba8(0xff, 0xac, 0x1c, 0.09);
pub const ACCENT_LINE: Color = Color::from_rgba8(0xff, 0xac, 0x1c, 0.34);
pub const SELECTION: Color = Color::from_rgba8(0xff, 0xac, 0x1c, 0.28);

// Surface palette

pub const BG_PRIMARY: Color = Color::from_rgb8(0x11, 0x14, 0x17);
pub const BG_SURFACE: Color = Color::from_rgb8(0x18, 0x1c, 0x20);
pub const BG_ELEVATED: Color = Color::from_rgb8(0x1b, 0x20, 0x25);
pub const RAIL: Color = Color::from_rgb8(0x14, 0x18, 0x1c);
pub const PANEL_2: Color = Color::from_rgb8(0x1b, 0x20, 0x25);
pub const PANEL_3: Color = Color::from_rgb8(0x23, 0x2a, 0x31);
pub const HOVER: Color = Color::from_rgb8(0x1e, 0x24, 0x2a);
pub const INSET: Color = Color::from_rgb8(0x12, 0x16, 0x1a);
pub const INSET_DISABLED: Color = Color::from_rgb8(0x14, 0x1a, 0x1e);
pub const CONSOLE_BAR: Color = Color::from_rgb8(0x15, 0x1a, 0x1e);

// Line palette (1px hairlines)

pub const BORDER: Color = Color::from_rgb8(0x29, 0x31, 0x39);
pub const LINE_SOFT: Color = Color::from_rgb8(0x20, 0x28, 0x30);
pub const LINE_STRONG: Color = Color::from_rgb8(0x3b, 0x47, 0x52);
pub const LINE_HOVER: Color = Color::from_rgb8(0x4a, 0x58, 0x64);

// Subtle overlays / washes

pub const NEUTRAL_WASH: Color = Color::from_rgba8(0xff, 0xff, 0xff, 0.02);
pub const OVERLAY_HOVER: Color = Color::from_rgba8(0xff, 0xff, 0xff, 0.04);
pub const OVERLAY_PRESSED: Color = Color::from_rgba8(0xff, 0xff, 0xff, 0.08);

// Text palette

pub const TEXT_PRIMARY: Color = Color::from_rgb8(0xe8, 0xec, 0xef);
pub const TEXT_SECONDARY: Color = Color::from_rgb8(0xa9, 0xb4, 0xbf);
pub const TEXT_MUTED: Color = Color::from_rgb8(0x85, 0x93, 0xa0);

// Semantic colours

pub const GREEN: Color = Color::from_rgb8(0x65, 0xd6, 0x9b);
pub const OK_WASH: Color = Color::from_rgba8(0x65, 0xd6, 0x9b, 0.10);
pub const OK_LINE: Color = Color::from_rgba8(0x65, 0xd6, 0x9b, 0.32);

/// Warning highlight (lighter amber so it stays distinct from the accent).
pub const YELLOW: Color = Color::from_rgb8(0xff, 0xc4, 0x5c);

pub const RED: Color = Color::from_rgb8(0xff, 0x6b, 0x57);
pub const RED_SOLID: Color = Color::from_rgb8(0xd9, 0x61, 0x4f);
pub const RED_INK: Color = Color::from_rgb8(0x1e, 0x0c, 0x09);
pub const RED_WASH: Color = Color::from_rgba8(0xff, 0x6b, 0x57, 0.10);
pub const RED_LINE: Color = Color::from_rgba8(0xff, 0x6b, 0x57, 0.36);

pub const BLUE: Color = Color::from_rgb8(0x86, 0xb9, 0xee);
pub const BLUE_WASH: Color = Color::from_rgba8(0x86, 0xb9, 0xee, 0.08);
pub const BLUE_LINE: Color = Color::from_rgba8(0x86, 0xb9, 0xee, 0.32);

pub const VIOLET: Color = Color::from_rgb8(0xb3, 0xa6, 0xea);
pub const VIOLET_WASH: Color = Color::from_rgba8(0xb3, 0xa6, 0xea, 0.08);
pub const VIOLET_LINE: Color = Color::from_rgba8(0xb3, 0xa6, 0xea, 0.30);

pub const OFF: Color = Color::from_rgb8(0x5d, 0x69, 0x74);

// Scrollbars

pub const SCROLLBAR: Color = Color::from_rgb8(0x2c, 0x36, 0x3f);
pub const SCROLLBAR_HOVER: Color = Color::from_rgb8(0x3d, 0x49, 0x54);

pub fn bytehive_theme() -> Theme {
    Theme::custom(
        "ByteHive".to_string(),
        Palette {
            background: BG_PRIMARY,
            text: TEXT_PRIMARY,
            primary: AMBER,
            success: GREEN,
            danger: RED,
            warning: YELLOW,
        },
    )
}

fn border(color: Color, width: f32) -> Border {
    Border {
        color,
        width,
        radius: RADIUS.into(),
    }
}

// Container styles

/// Standard ledger panel: panel surface with a 1px hairline and 2px corners.
pub fn panel(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_SURFACE)),
        border: border(BORDER, 1.0),
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

/// Slightly lifted surface (panel-2) used for nested or raised blocks.
pub fn elevated_surface(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_ELEVATED)),
        border: border(BORDER, 1.0),
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

/// Recessed inset block for data readouts and nested cards.
pub fn inset_panel(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(INSET)),
        border: border(LINE_SOFT, 1.0),
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

pub fn amber_panel(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(ACCENT_WASH)),
        border: border(ACCENT_LINE, 1.0),
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

pub fn conflict_item_panel(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(RED_WASH)),
        border: border(RED_LINE, 1.0),
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

pub fn transparent(_theme: &Theme) -> container::Style {
    container::Style {
        background: None,
        border: Border::default(),
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

/// Bottom console surface: darker inset with a strong top/hairline frame.
pub fn log_panel(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(INSET)),
        border: Border {
            color: LINE_STRONG,
            width: 1.0,
            radius: 0.0.into(),
        },
        text_color: Some(TEXT_SECONDARY),
        ..Default::default()
    }
}

// Button styles

pub fn btn_primary(_theme: &Theme, status: button::Status) -> button::Style {
    let (background, border_color, text_color) = match status {
        button::Status::Hovered => (AMBER_LIGHT, AMBER_LIGHT, ACCENT_INK),
        button::Status::Pressed => (AMBER_DARK, AMBER_DARK, ACCENT_INK),
        button::Status::Disabled => (PANEL_2, BORDER, TEXT_MUTED),
        _ => (AMBER, AMBER, ACCENT_INK),
    };
    button::Style {
        background: Some(Background::Color(background)),
        text_color,
        border: border(border_color, 1.0),
        ..Default::default()
    }
}

pub fn btn_ghost(_theme: &Theme, status: button::Status) -> button::Style {
    let (background, border_color, text_color) = match status {
        button::Status::Hovered => (HOVER, LINE_HOVER, TEXT_PRIMARY),
        button::Status::Pressed => (PANEL_3, LINE_HOVER, TEXT_PRIMARY),
        button::Status::Disabled => (Color::TRANSPARENT, LINE_SOFT, OFF),
        _ => (Color::TRANSPARENT, LINE_STRONG, TEXT_SECONDARY),
    };
    button::Style {
        background: Some(Background::Color(background)),
        text_color,
        border: border(border_color, 1.0),
        ..Default::default()
    }
}

pub fn btn_danger(_theme: &Theme, status: button::Status) -> button::Style {
    let (background, border_color, text_color) = match status {
        button::Status::Hovered => (RED_WASH, RED, RED),
        button::Status::Pressed => (RED_SOLID, RED_SOLID, RED_INK),
        button::Status::Disabled => (Color::TRANSPARENT, LINE_SOFT, OFF),
        _ => (Color::TRANSPARENT, RED_LINE, RED),
    };
    button::Style {
        background: Some(Background::Color(background)),
        text_color,
        border: border(border_color, 1.0),
        ..Default::default()
    }
}

pub fn btn_flat(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => OVERLAY_HOVER,
        button::Status::Pressed => OVERLAY_PRESSED,
        _ => Color::TRANSPARENT,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: TEXT_PRIMARY,
        border: border(Color::TRANSPARENT, 0.0),
        ..Default::default()
    }
}

// Input / selection widgets

pub fn text_input(_theme: &Theme, status: text_input_widget::Status) -> text_input_widget::Style {
    let active = text_input_widget::Style {
        background: Background::Color(INSET),
        border: border(LINE_STRONG, 1.0),
        icon: TEXT_MUTED,
        placeholder: TEXT_MUTED,
        value: TEXT_PRIMARY,
        selection: SELECTION,
    };

    match status {
        text_input_widget::Status::Active => active,
        text_input_widget::Status::Hovered => text_input_widget::Style {
            border: Border {
                color: LINE_HOVER,
                ..active.border
            },
            ..active
        },
        text_input_widget::Status::Focused { .. } => text_input_widget::Style {
            border: Border {
                color: ACCENT_LINE,
                ..active.border
            },
            ..active
        },
        text_input_widget::Status::Disabled => text_input_widget::Style {
            background: Background::Color(INSET_DISABLED),
            border: Border {
                color: LINE_SOFT,
                ..active.border
            },
            value: TEXT_MUTED,
            placeholder: OFF,
            ..active
        },
    }
}

pub fn text_editor(
    _theme: &Theme,
    status: text_editor_widget::Status,
) -> text_editor_widget::Style {
    let active = text_editor_widget::Style {
        background: Background::Color(INSET),
        border: border(LINE_STRONG, 1.0),
        placeholder: TEXT_MUTED,
        value: TEXT_PRIMARY,
        selection: SELECTION,
    };

    match status {
        text_editor_widget::Status::Active => active,
        text_editor_widget::Status::Hovered => text_editor_widget::Style {
            border: Border {
                color: LINE_HOVER,
                ..active.border
            },
            ..active
        },
        text_editor_widget::Status::Focused { .. } => text_editor_widget::Style {
            border: Border {
                color: ACCENT_LINE,
                ..active.border
            },
            ..active
        },
        text_editor_widget::Status::Disabled => text_editor_widget::Style {
            background: Background::Color(INSET_DISABLED),
            border: Border {
                color: LINE_SOFT,
                ..active.border
            },
            value: TEXT_MUTED,
            placeholder: OFF,
            ..active
        },
    }
}

pub fn checkbox(_theme: &Theme, status: checkbox_widget::Status) -> checkbox_widget::Style {
    let (is_checked, is_hovered, is_disabled) = match status {
        checkbox_widget::Status::Active { is_checked } => (is_checked, false, false),
        checkbox_widget::Status::Hovered { is_checked } => (is_checked, true, false),
        checkbox_widget::Status::Disabled { is_checked } => (is_checked, false, true),
    };

    let (background, border_color, icon_color) = if is_disabled {
        if is_checked {
            (OFF, OFF, INSET)
        } else {
            (INSET_DISABLED, LINE_SOFT, OFF)
        }
    } else if is_checked {
        if is_hovered {
            (AMBER_LIGHT, AMBER_LIGHT, ACCENT_INK)
        } else {
            (AMBER, AMBER, ACCENT_INK)
        }
    } else if is_hovered {
        (INSET, TEXT_MUTED, ACCENT_INK)
    } else {
        (INSET, LINE_HOVER, ACCENT_INK)
    };

    checkbox_widget::Style {
        background: Background::Color(background),
        icon_color,
        border: border(border_color, 1.0),
        text_color: None,
    }
}

fn scroll_rail(thumb: Color) -> scrollable_widget::Rail {
    scrollable_widget::Rail {
        background: None,
        border: Border::default(),
        scroller: scrollable_widget::Scroller {
            background: Background::Color(thumb),
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: 4.0.into(),
            },
        },
    }
}

pub fn scrollable(_theme: &Theme, status: scrollable_widget::Status) -> scrollable_widget::Style {
    let (vertical, horizontal) = match status {
        scrollable_widget::Status::Active { .. } => (SCROLLBAR, SCROLLBAR),
        scrollable_widget::Status::Hovered {
            is_vertical_scrollbar_hovered,
            is_horizontal_scrollbar_hovered,
            ..
        } => (
            if is_vertical_scrollbar_hovered {
                SCROLLBAR_HOVER
            } else {
                SCROLLBAR
            },
            if is_horizontal_scrollbar_hovered {
                SCROLLBAR_HOVER
            } else {
                SCROLLBAR
            },
        ),
        scrollable_widget::Status::Dragged {
            is_vertical_scrollbar_dragged,
            is_horizontal_scrollbar_dragged,
            ..
        } => (
            if is_vertical_scrollbar_dragged {
                SCROLLBAR_HOVER
            } else {
                SCROLLBAR
            },
            if is_horizontal_scrollbar_dragged {
                SCROLLBAR_HOVER
            } else {
                SCROLLBAR
            },
        ),
    };

    scrollable_widget::Style {
        container: container::Style::default(),
        vertical_rail: scroll_rail(vertical),
        horizontal_rail: scroll_rail(horizontal),
        gap: None,
        auto_scroll: scrollable_widget::AutoScroll {
            background: Background::Color(RAIL),
            border: border(LINE_STRONG, 1.0),
            shadow: Shadow::default(),
            icon: TEXT_SECONDARY,
        },
    }
}

// Text styles

pub fn muted(_theme: &Theme) -> text::Style {
    text::Style {
        color: Some(TEXT_MUTED),
    }
}

pub fn secondary(_theme: &Theme) -> text::Style {
    text::Style {
        color: Some(TEXT_SECONDARY),
    }
}

pub fn amber_text(_theme: &Theme) -> text::Style {
    text::Style { color: Some(AMBER) }
}

pub fn green_text(_theme: &Theme) -> text::Style {
    text::Style { color: Some(GREEN) }
}

pub fn red_text(_theme: &Theme) -> text::Style {
    text::Style { color: Some(RED) }
}

pub fn yellow_text(_theme: &Theme) -> text::Style {
    text::Style {
        color: Some(YELLOW),
    }
}

#[cfg(test)]
#[path = "../../tests/unit/unit_test_gui_theme.rs"]
mod tests;
