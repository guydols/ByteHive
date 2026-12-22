use super::*;
use iced::widget::{
    button, checkbox as checkbox_widget, scrollable as scrollable_widget,
    text_editor as text_editor_widget, text_input as text_input_widget,
};

fn assert_border(border: &Border, color: Color, width: f32, radius: f32) {
    assert_eq!(border.color, color, "border colour mismatch");
    assert!(
        (border.width - width).abs() < 1e-6,
        "border width: expected {width}, got {}",
        border.width
    );
    for (name, corner) in [
        ("top_left", border.radius.top_left),
        ("top_right", border.radius.top_right),
        ("bottom_right", border.radius.bottom_right),
        ("bottom_left", border.radius.bottom_left),
    ] {
        assert!(
            (corner - radius).abs() < 1e-6,
            "border radius {name}: expected {radius}, got {corner}"
        );
    }
}

fn assert_solid(style: &text::Style, expected: Color) {
    assert_eq!(style.color, Some(expected));
}

fn luminance(color: Color) -> f32 {
    fn channel(value: f32) -> f32 {
        if value <= 0.039_28 {
            value / 12.92
        } else {
            ((value + 0.055) / 1.055).powf(2.4)
        }
    }
    0.2126 * channel(color.r) + 0.7152 * channel(color.g) + 0.0722 * channel(color.b)
}

fn contrast(a: Color, b: Color) -> f32 {
    let la = luminance(a);
    let lb = luminance(b);
    let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

fn assert_alpha(color: Color, expected: f32) {
    assert!(
        (color.a - expected).abs() < 0.005,
        "alpha: expected {expected}, got {}",
        color.a
    );
}

// ─── Palette ────────────────────────────────────────────────────────────────

#[test]
fn all_surface_colors_are_fully_opaque() {
    let colors = [
        BG_PRIMARY,
        BG_SURFACE,
        BG_ELEVATED,
        RAIL,
        PANEL_2,
        PANEL_3,
        HOVER,
        INSET,
        INSET_DISABLED,
        CONSOLE_BAR,
        BORDER,
        LINE_SOFT,
        LINE_STRONG,
        LINE_HOVER,
        TEXT_PRIMARY,
        TEXT_SECONDARY,
        TEXT_MUTED,
        OFF,
    ];
    for c in &colors {
        assert_eq!(c.a, 1.0, "surface/text/line colour must be opaque: {c:?}");
    }
}

#[test]
fn all_brand_and_semantic_colors_are_fully_opaque() {
    let colors = [
        AMBER,
        AMBER_LIGHT,
        AMBER_DARK,
        ACCENT_INK,
        RED_SOLID,
        RED_INK,
        GREEN,
        RED,
        YELLOW,
        BLUE,
        VIOLET,
        SCROLLBAR,
        SCROLLBAR_HOVER,
    ];
    for c in &colors {
        assert_eq!(c.a, 1.0, "brand/semantic colour must be opaque: {c:?}");
    }
}

#[test]
fn translucent_tokens_match_quiet_ledger_alphas() {
    assert_alpha(ACCENT_WASH, 0.09);
    assert_alpha(ACCENT_LINE, 0.34);
    assert_alpha(SELECTION, 0.28);
    assert_alpha(OK_WASH, 0.10);
    assert_alpha(OK_LINE, 0.32);
    assert_alpha(RED_WASH, 0.10);
    assert_alpha(RED_LINE, 0.36);
    assert_alpha(BLUE_WASH, 0.08);
    assert_alpha(BLUE_LINE, 0.32);
    assert_alpha(VIOLET_WASH, 0.08);
    assert_alpha(VIOLET_LINE, 0.30);
    assert_alpha(NEUTRAL_WASH, 0.02);
    assert_alpha(OVERLAY_HOVER, 0.04);
    assert_alpha(OVERLAY_PRESSED, 0.08);
}

#[test]
fn amber_has_high_red_component() {
    assert!(AMBER.r > 0.9, "AMBER should be predominantly red/orange");
    assert!(AMBER.g > 0.5 && AMBER.g < 0.8, "AMBER should stay warm");
    assert!(AMBER.b < 0.2, "AMBER should have little blue");
}

#[test]
fn green_has_high_green_component() {
    assert!(GREEN.g > 0.5, "GREEN should have a high green component");
    assert!(GREEN.g > GREEN.r, "GREEN's green channel should exceed red");
}

#[test]
fn red_has_high_red_component() {
    assert!(RED.r > 0.8, "RED should have a high red component");
    assert!(RED.r > RED.g, "RED's red channel should exceed green");
}

#[test]
fn blue_and_violet_are_distinct_cool_accents() {
    assert!(BLUE.b > BLUE.r, "BLUE must lean blue");
    assert!(VIOLET.b > VIOLET.g, "VIOLET must lean violet/blue");
    assert_ne!(BLUE, VIOLET);
}

#[test]
fn off_is_a_mid_neutral_grey() {
    assert_ne!(OFF, TEXT_MUTED);
    assert_ne!(OFF, BORDER);
    assert!((OFF.r - OFF.b).abs() < 0.2, "OFF should be near-neutral");
    assert!(OFF.r > BG_PRIMARY.r && OFF.r < TEXT_MUTED.r);
}

#[test]
fn bg_primary_is_dark() {
    assert!(BG_PRIMARY.r < 0.1, "BG_PRIMARY should be dark graphite");
    assert!(BG_PRIMARY.g < 0.1);
    assert!(BG_PRIMARY.b < 0.1);
}

#[test]
fn surface_ladder_is_ordered_dark_to_lighter() {
    assert!(luminance(BG_PRIMARY) < luminance(INSET));
    assert!(luminance(INSET) < luminance(BG_SURFACE));
    assert!(luminance(BG_SURFACE) < luminance(BG_ELEVATED));
    assert!(luminance(BG_ELEVATED) < luminance(HOVER));
    assert!(luminance(HOVER) < luminance(PANEL_3));
    assert_eq!(BG_ELEVATED, PANEL_2);
}

#[test]
fn text_primary_is_light() {
    assert!(
        luminance(TEXT_PRIMARY) > 0.7,
        "TEXT_PRIMARY should be a light colour"
    );
}

#[test]
fn text_hierarchy_is_ordered_and_legible() {
    let p = luminance(TEXT_PRIMARY);
    let s = luminance(TEXT_SECONDARY);
    let m = luminance(TEXT_MUTED);
    assert!(p > s && s > m, "primary > secondary > muted brightness");
    assert!(contrast(TEXT_PRIMARY, BG_SURFACE) >= 4.5);
    assert!(contrast(TEXT_SECONDARY, BG_SURFACE) >= 4.5);
    assert!(contrast(TEXT_MUTED, BG_SURFACE) >= 4.5);
}

#[test]
fn semantic_colors_have_contrast_on_surfaces() {
    for color in [AMBER, GREEN, RED, YELLOW, BLUE, VIOLET] {
        assert!(
            contrast(color, BG_SURFACE) >= 4.5,
            "semantic colour {color:?} needs readable contrast on panel"
        );
        assert!(
            contrast(color, INSET) >= 4.5,
            "semantic colour {color:?} needs readable contrast on inset"
        );
    }
}

#[test]
fn ink_colours_contrast_with_their_fills() {
    assert!(contrast(ACCENT_INK, AMBER) >= 4.5);
    assert!(contrast(ACCENT_INK, AMBER_LIGHT) >= 4.5);
    assert!(contrast(RED_INK, RED_SOLID) >= 4.5);
    assert!(luminance(ACCENT_INK) < luminance(TEXT_MUTED));
}

#[test]
fn amber_variants_are_all_distinct() {
    assert_ne!(AMBER, AMBER_LIGHT);
    assert_ne!(AMBER, AMBER_DARK);
    assert_ne!(AMBER_LIGHT, AMBER_DARK);
}

#[test]
fn semantic_colors_are_distinct() {
    let colors = [AMBER, GREEN, RED, YELLOW, BLUE, VIOLET, OFF];
    for i in 0..colors.len() {
        for j in (i + 1)..colors.len() {
            assert_ne!(colors[i], colors[j], "semantic colours {i} and {j} collide");
        }
    }
}

#[test]
fn bytehive_theme_does_not_panic() {
    let _ = bytehive_theme();
}

// ─── Container styles ───────────────────────────────────────────────────────

#[test]
fn panel_style_has_surface_background_and_hairline() {
    let style = panel(&bytehive_theme());
    assert_eq!(style.background, Some(Background::Color(BG_SURFACE)));
    assert_border(&style.border, BORDER, 1.0, RADIUS);
    assert_eq!(style.text_color, Some(TEXT_PRIMARY));
}

#[test]
fn elevated_surface_style_uses_panel_2_with_hairline() {
    let style = elevated_surface(&bytehive_theme());
    assert_eq!(style.background, Some(Background::Color(BG_ELEVATED)));
    assert_border(&style.border, BORDER, 1.0, RADIUS);
}

#[test]
fn inset_panel_style_uses_inset_background_and_soft_line() {
    let style = inset_panel(&bytehive_theme());
    assert_eq!(style.background, Some(Background::Color(INSET)));
    assert_border(&style.border, LINE_SOFT, 1.0, RADIUS);
    assert_eq!(style.text_color, Some(TEXT_PRIMARY));
}

#[test]
fn amber_panel_style_uses_accent_wash_and_line() {
    let style = amber_panel(&bytehive_theme());
    assert_eq!(style.background, Some(Background::Color(ACCENT_WASH)));
    assert_border(&style.border, ACCENT_LINE, 1.0, RADIUS);
}

#[test]
fn conflict_item_panel_style_uses_red_wash_and_line() {
    let style = conflict_item_panel(&bytehive_theme());
    assert_eq!(style.background, Some(Background::Color(RED_WASH)));
    assert_border(&style.border, RED_LINE, 1.0, RADIUS);
}

#[test]
fn log_panel_style_is_a_dark_console_with_strong_border() {
    let style = log_panel(&bytehive_theme());
    assert_eq!(style.background, Some(Background::Color(INSET)));
    assert_border(&style.border, LINE_STRONG, 1.0, 0.0);
    assert_eq!(style.text_color, Some(TEXT_SECONDARY));
}

#[test]
fn transparent_style_has_no_background_or_border() {
    let style = transparent(&bytehive_theme());
    assert!(style.background.is_none());
    assert_eq!(style.border.width, 0.0);
    assert_eq!(style.text_color, Some(TEXT_PRIMARY));
}

// ─── Text styles ────────────────────────────────────────────────────────────

#[test]
fn text_styles_return_palette_colors() {
    let theme = bytehive_theme();
    assert_solid(&muted(&theme), TEXT_MUTED);
    assert_solid(&secondary(&theme), TEXT_SECONDARY);
    assert_solid(&amber_text(&theme), AMBER);
    assert_solid(&green_text(&theme), GREEN);
    assert_solid(&red_text(&theme), RED);
    assert_solid(&yellow_text(&theme), YELLOW);
}

#[test]
fn all_text_style_colors_are_distinct() {
    let theme = bytehive_theme();
    let colors = [
        muted(&theme).color,
        secondary(&theme).color,
        amber_text(&theme).color,
        green_text(&theme).color,
        red_text(&theme).color,
        yellow_text(&theme).color,
    ];
    for i in 0..colors.len() {
        for j in (i + 1)..colors.len() {
            assert_ne!(
                colors[i], colors[j],
                "text style at index {i} and {j} must return distinct colors"
            );
        }
    }
}

// ─── Button styles ──────────────────────────────────────────────────────────

#[test]
fn btn_primary_active_is_amber_with_dark_ink() {
    let theme = bytehive_theme();
    let style = btn_primary(&theme, button::Status::Active);
    assert_eq!(style.background, Some(Background::Color(AMBER)));
    assert_border(&style.border, AMBER, 1.0, RADIUS);
    assert_eq!(style.text_color, ACCENT_INK);
    assert!(style.text_color.r < 0.2, "text should be dark on amber");
}

#[test]
fn btn_primary_states_are_distinct() {
    let theme = bytehive_theme();
    let active = btn_primary(&theme, button::Status::Active);
    let hovered = btn_primary(&theme, button::Status::Hovered);
    let pressed = btn_primary(&theme, button::Status::Pressed);
    let disabled = btn_primary(&theme, button::Status::Disabled);

    assert_eq!(hovered.background, Some(Background::Color(AMBER_LIGHT)));
    assert_eq!(hovered.border.color, AMBER_LIGHT);
    assert_eq!(pressed.background, Some(Background::Color(AMBER_DARK)));
    assert_eq!(pressed.border.color, AMBER_DARK);
    assert_eq!(disabled.background, Some(Background::Color(PANEL_2)));
    assert_border(&disabled.border, BORDER, 1.0, RADIUS);
    assert_eq!(disabled.text_color, TEXT_MUTED);

    assert_ne!(active.background, hovered.background);
    assert_ne!(active.background, pressed.background);
    assert_ne!(hovered.background, pressed.background);
    assert_ne!(active.background, disabled.background);
}

#[test]
fn btn_ghost_is_outlined_and_fills_on_hover() {
    let theme = bytehive_theme();
    let active = btn_ghost(&theme, button::Status::Active);
    assert_eq!(
        active.background,
        Some(Background::Color(Color::TRANSPARENT))
    );
    assert_border(&active.border, LINE_STRONG, 1.0, RADIUS);
    assert_eq!(active.text_color, TEXT_SECONDARY);

    let hovered = btn_ghost(&theme, button::Status::Hovered);
    assert_eq!(hovered.background, Some(Background::Color(HOVER)));
    assert_border(&hovered.border, LINE_HOVER, 1.0, RADIUS);
    assert_eq!(hovered.text_color, TEXT_PRIMARY);
    assert_ne!(active.background, hovered.background);

    let pressed = btn_ghost(&theme, button::Status::Pressed);
    assert_eq!(pressed.background, Some(Background::Color(PANEL_3)));
    assert_ne!(hovered.background, pressed.background);

    let disabled = btn_ghost(&theme, button::Status::Disabled);
    assert_border(&disabled.border, LINE_SOFT, 1.0, RADIUS);
    assert_eq!(disabled.text_color, OFF);
}

#[test]
fn btn_danger_is_red_outline_with_red_hover_wash() {
    let theme = bytehive_theme();
    let active = btn_danger(&theme, button::Status::Active);
    assert_eq!(
        active.background,
        Some(Background::Color(Color::TRANSPARENT))
    );
    assert_border(&active.border, RED_LINE, 1.0, RADIUS);
    assert_eq!(active.text_color, RED);

    let hovered = btn_danger(&theme, button::Status::Hovered);
    assert_eq!(hovered.background, Some(Background::Color(RED_WASH)));
    assert_border(&hovered.border, RED, 1.0, RADIUS);
    assert_eq!(hovered.text_color, RED);
    assert_ne!(active.background, hovered.background);

    let pressed = btn_danger(&theme, button::Status::Pressed);
    assert_eq!(pressed.background, Some(Background::Color(RED_SOLID)));
    assert_border(&pressed.border, RED_SOLID, 1.0, RADIUS);
    assert_eq!(pressed.text_color, RED_INK);
    assert_ne!(hovered.background, pressed.background);

    let disabled = btn_danger(&theme, button::Status::Disabled);
    assert_border(&disabled.border, LINE_SOFT, 1.0, RADIUS);
    assert_eq!(disabled.text_color, OFF);
}

#[test]
fn btn_flat_uses_subtle_white_wash_states() {
    let theme = bytehive_theme();
    let active = btn_flat(&theme, button::Status::Active);
    assert_eq!(
        active.background,
        Some(Background::Color(Color::TRANSPARENT))
    );
    assert_eq!(active.text_color, TEXT_PRIMARY);
    assert_border(&active.border, Color::TRANSPARENT, 0.0, RADIUS);

    let hovered = btn_flat(&theme, button::Status::Hovered);
    assert_eq!(hovered.background, Some(Background::Color(OVERLAY_HOVER)));
    let pressed = btn_flat(&theme, button::Status::Pressed);
    assert_eq!(pressed.background, Some(Background::Color(OVERLAY_PRESSED)));
    assert_ne!(active.background, hovered.background);
    assert_ne!(hovered.background, pressed.background);
}

// ─── Inputs / selection widgets ─────────────────────────────────────────────

#[test]
fn text_input_active_uses_inset_surface_and_strong_line() {
    let theme = bytehive_theme();
    let style = text_input(&theme, text_input_widget::Status::Active);
    assert_eq!(style.background, Background::Color(INSET));
    assert_border(&style.border, LINE_STRONG, 1.0, RADIUS);
    assert_eq!(style.value, TEXT_PRIMARY);
    assert_eq!(style.placeholder, TEXT_MUTED);
    assert_eq!(style.icon, TEXT_MUTED);
    assert_eq!(style.selection, SELECTION);
}

#[test]
fn text_input_hover_and_focus_change_border() {
    let theme = bytehive_theme();
    let active = text_input(&theme, text_input_widget::Status::Active);
    let hovered = text_input(&theme, text_input_widget::Status::Hovered);
    let focused = text_input(
        &theme,
        text_input_widget::Status::Focused { is_hovered: false },
    );
    assert_border(&hovered.border, LINE_HOVER, 1.0, RADIUS);
    assert_border(&focused.border, ACCENT_LINE, 1.0, RADIUS);
    assert_ne!(active.border.color, hovered.border.color);
    assert_ne!(active.border.color, focused.border.color);
    assert_eq!(hovered.background, active.background);
    assert_eq!(focused.background, active.background);
}

#[test]
fn text_input_disabled_is_muted() {
    let theme = bytehive_theme();
    let style = text_input(&theme, text_input_widget::Status::Disabled);
    assert_eq!(style.background, Background::Color(INSET_DISABLED));
    assert_border(&style.border, LINE_SOFT, 1.0, RADIUS);
    assert_eq!(style.value, TEXT_MUTED);
    assert_eq!(style.placeholder, OFF);
}

#[test]
fn checkbox_unchecked_is_inset_and_checked_is_amber() {
    let theme = bytehive_theme();
    let unchecked = checkbox(
        &theme,
        checkbox_widget::Status::Active { is_checked: false },
    );
    assert_eq!(unchecked.background, Background::Color(INSET));
    assert_border(&unchecked.border, LINE_HOVER, 1.0, RADIUS);

    let checked = checkbox(&theme, checkbox_widget::Status::Active { is_checked: true });
    assert_eq!(checked.background, Background::Color(AMBER));
    assert_border(&checked.border, AMBER, 1.0, RADIUS);
    assert_eq!(checked.icon_color, ACCENT_INK);
    assert_ne!(unchecked.background, checked.background);
}

#[test]
fn checkbox_hovered_state_changes_border_or_fill() {
    let theme = bytehive_theme();
    let active_unchecked = checkbox(
        &theme,
        checkbox_widget::Status::Active { is_checked: false },
    );
    let hovered_unchecked = checkbox(
        &theme,
        checkbox_widget::Status::Hovered { is_checked: false },
    );
    assert_eq!(hovered_unchecked.background, Background::Color(INSET));
    assert_border(&hovered_unchecked.border, TEXT_MUTED, 1.0, RADIUS);
    assert_ne!(
        active_unchecked.border.color,
        hovered_unchecked.border.color
    );

    let active_checked = checkbox(&theme, checkbox_widget::Status::Active { is_checked: true });
    let hovered_checked = checkbox(
        &theme,
        checkbox_widget::Status::Hovered { is_checked: true },
    );
    assert_eq!(hovered_checked.background, Background::Color(AMBER_LIGHT));
    assert_eq!(hovered_checked.icon_color, ACCENT_INK);
    assert_ne!(active_checked.background, hovered_checked.background);
}

#[test]
fn checkbox_disabled_is_muted() {
    let theme = bytehive_theme();
    let unchecked = checkbox(
        &theme,
        checkbox_widget::Status::Disabled { is_checked: false },
    );
    assert_eq!(unchecked.background, Background::Color(INSET_DISABLED));
    assert_border(&unchecked.border, LINE_SOFT, 1.0, RADIUS);

    let checked = checkbox(
        &theme,
        checkbox_widget::Status::Disabled { is_checked: true },
    );
    assert_eq!(checked.background, Background::Color(OFF));
    assert_border(&checked.border, OFF, 1.0, RADIUS);
    assert_eq!(checked.icon_color, INSET);
}

#[test]
fn scrollable_uses_quiet_scrollbar_colors() {
    let theme = bytehive_theme();
    let active = scrollable(
        &theme,
        scrollable_widget::Status::Active {
            is_horizontal_scrollbar_disabled: false,
            is_vertical_scrollbar_disabled: false,
        },
    );
    assert_eq!(
        active.vertical_rail.scroller.background,
        Background::Color(SCROLLBAR)
    );
    assert_eq!(
        active.horizontal_rail.scroller.background,
        Background::Color(SCROLLBAR)
    );
    assert!(active.vertical_rail.background.is_none());
    assert!(active.gap.is_none());
    assert_eq!(active.auto_scroll.background, Background::Color(RAIL));
    assert_border(&active.auto_scroll.border, LINE_STRONG, 1.0, RADIUS);
}

#[test]
fn scrollable_hover_and_drag_highlight_the_active_rail() {
    let theme = bytehive_theme();
    let hovered = scrollable(
        &theme,
        scrollable_widget::Status::Hovered {
            is_horizontal_scrollbar_hovered: false,
            is_vertical_scrollbar_hovered: true,
            is_horizontal_scrollbar_disabled: false,
            is_vertical_scrollbar_disabled: false,
        },
    );
    assert_eq!(
        hovered.vertical_rail.scroller.background,
        Background::Color(SCROLLBAR_HOVER)
    );
    assert_eq!(
        hovered.horizontal_rail.scroller.background,
        Background::Color(SCROLLBAR)
    );

    let dragged = scrollable(
        &theme,
        scrollable_widget::Status::Dragged {
            is_horizontal_scrollbar_dragged: false,
            is_vertical_scrollbar_dragged: true,
            is_horizontal_scrollbar_disabled: false,
            is_vertical_scrollbar_disabled: false,
        },
    );
    assert_eq!(
        dragged.vertical_rail.scroller.background,
        Background::Color(SCROLLBAR_HOVER)
    );
    assert_eq!(
        dragged.horizontal_rail.scroller.background,
        Background::Color(SCROLLBAR)
    );
}

#[test]
fn text_editor_uses_inset_console_style_and_focus_border() {
    let theme = bytehive_theme();
    let active = text_editor(&theme, text_editor_widget::Status::Active);
    assert_eq!(active.background, Background::Color(INSET));
    assert_border(&active.border, LINE_STRONG, 1.0, RADIUS);
    assert_eq!(active.value, TEXT_PRIMARY);
    assert_eq!(active.placeholder, TEXT_MUTED);
    assert_eq!(active.selection, SELECTION);

    let hovered = text_editor(&theme, text_editor_widget::Status::Hovered);
    assert_border(&hovered.border, LINE_HOVER, 1.0, RADIUS);

    let focused = text_editor(
        &theme,
        text_editor_widget::Status::Focused { is_hovered: false },
    );
    assert_border(&focused.border, ACCENT_LINE, 1.0, RADIUS);

    let disabled = text_editor(&theme, text_editor_widget::Status::Disabled);
    assert_eq!(disabled.background, Background::Color(INSET_DISABLED));
    assert_border(&disabled.border, LINE_SOFT, 1.0, RADIUS);
    assert_eq!(disabled.value, TEXT_MUTED);
    assert_eq!(disabled.placeholder, OFF);
}
