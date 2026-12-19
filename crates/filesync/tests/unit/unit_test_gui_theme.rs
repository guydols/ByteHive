use super::*;
use iced::widget::button;

#[test]
fn all_surface_colors_are_fully_opaque() {
    let colors = [
        BG_PRIMARY,
        BG_SURFACE,
        BG_ELEVATED,
        BORDER,
        TEXT_PRIMARY,
        TEXT_SECONDARY,
        TEXT_MUTED,
    ];
    for c in &colors {
        assert_eq!(c.a, 1.0, "surface/text color must have alpha=1.0");
    }
}

#[test]
fn all_brand_colors_are_fully_opaque() {
    let colors = [AMBER, AMBER_LIGHT, AMBER_DARK, GREEN, RED, YELLOW];
    for c in &colors {
        assert_eq!(c.a, 1.0, "brand color must have alpha=1.0");
    }
}

#[test]
fn amber_has_high_red_component() {
    assert!(AMBER.r > 0.9, "AMBER should be predominantly red/orange");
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
fn bg_primary_is_dark() {
    // Dark theme: background should be close to black.
    assert!(BG_PRIMARY.r < 0.2, "BG_PRIMARY should be a dark colour");
    assert!(BG_PRIMARY.g < 0.2);
    assert!(BG_PRIMARY.b < 0.2);
}

#[test]
fn text_primary_is_light() {
    // Dark theme: primary text should be close to white.
    assert!(
        TEXT_PRIMARY.r > 0.8,
        "TEXT_PRIMARY should be a light colour"
    );
}

#[test]
fn amber_variants_are_all_distinct() {
    assert_ne!(AMBER, AMBER_LIGHT);
    assert_ne!(AMBER, AMBER_DARK);
    assert_ne!(AMBER_LIGHT, AMBER_DARK);
}

#[test]
fn bytehive_theme_does_not_panic() {
    let _ = bytehive_theme();
}

#[test]
fn panel_style_has_background() {
    let style = panel(&bytehive_theme());
    assert!(style.background.is_some(), "panel must have a background");
}

#[test]
fn panel_style_has_border() {
    let style = panel(&bytehive_theme());
    assert!(style.border.width > 0.0, "panel must have a visible border");
}

#[test]
fn elevated_surface_style_has_background() {
    let style = elevated_surface(&bytehive_theme());
    assert!(style.background.is_some());
}

#[test]
fn amber_panel_style_has_background() {
    let style = amber_panel(&bytehive_theme());
    assert!(style.background.is_some());
}

#[test]
fn conflict_item_panel_style_has_background() {
    let style = conflict_item_panel(&bytehive_theme());
    assert!(style.background.is_some());
}

#[test]
fn log_panel_style_has_background() {
    let style = log_panel(&bytehive_theme());
    assert!(style.background.is_some());
}

#[test]
fn transparent_style_has_no_background() {
    let style = transparent(&bytehive_theme());
    assert!(
        style.background.is_none(),
        "transparent style must have no background"
    );
}

#[test]
fn muted_text_returns_muted_color() {
    let style = muted(&bytehive_theme());
    assert_eq!(style.color, Some(TEXT_MUTED));
}

#[test]
fn secondary_text_returns_secondary_color() {
    let style = secondary(&bytehive_theme());
    assert_eq!(style.color, Some(TEXT_SECONDARY));
}

#[test]
fn amber_text_returns_amber_color() {
    let style = amber_text(&bytehive_theme());
    assert_eq!(style.color, Some(AMBER));
}

#[test]
fn green_text_returns_green_color() {
    let style = green_text(&bytehive_theme());
    assert_eq!(style.color, Some(GREEN));
}

#[test]
fn red_text_returns_red_color() {
    let style = red_text(&bytehive_theme());
    assert_eq!(style.color, Some(RED));
}

#[test]
fn yellow_text_returns_yellow_color() {
    let style = yellow_text(&bytehive_theme());
    assert_eq!(style.color, Some(YELLOW));
}

#[test]
fn all_text_style_colors_are_distinct() {
    let colors = [
        muted(&bytehive_theme()).color,
        secondary(&bytehive_theme()).color,
        amber_text(&bytehive_theme()).color,
        green_text(&bytehive_theme()).color,
        red_text(&bytehive_theme()).color,
        yellow_text(&bytehive_theme()).color,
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

#[test]
fn btn_primary_active_background_is_amber() {
    let theme = bytehive_theme();
    let style = btn_primary(&theme, button::Status::Active);
    assert_eq!(
        style.background,
        Some(Background::Color(AMBER)),
        "btn_primary active should use AMBER"
    );
}

#[test]
fn btn_primary_hovered_background_is_amber_light() {
    let theme = bytehive_theme();
    let style = btn_primary(&theme, button::Status::Hovered);
    assert_eq!(style.background, Some(Background::Color(AMBER_LIGHT)));
}

#[test]
fn btn_primary_pressed_background_is_amber_dark() {
    let theme = bytehive_theme();
    let style = btn_primary(&theme, button::Status::Pressed);
    assert_eq!(style.background, Some(Background::Color(AMBER_DARK)));
}

#[test]
fn btn_primary_disabled_background_differs_from_active() {
    let theme = bytehive_theme();
    let active = btn_primary(&theme, button::Status::Active);
    let disabled = btn_primary(&theme, button::Status::Disabled);
    assert_ne!(
        active.background, disabled.background,
        "disabled btn_primary must differ from active"
    );
}

#[test]
fn btn_primary_text_color_is_dark() {
    let theme = bytehive_theme();
    let style = btn_primary(&theme, button::Status::Active);
    // Dark text on the amber background for contrast.
    assert!(
        style.text_color.r < 0.2,
        "btn_primary text should be dark to contrast with amber"
    );
}

#[test]
fn btn_ghost_active_background_is_transparent() {
    let theme = bytehive_theme();
    let style = btn_ghost(&theme, button::Status::Active);
    assert_eq!(
        style.background,
        Some(Background::Color(Color::TRANSPARENT))
    );
}

#[test]
fn btn_ghost_hovered_background_differs_from_active() {
    let theme = bytehive_theme();
    let active = btn_ghost(&theme, button::Status::Active);
    let hovered = btn_ghost(&theme, button::Status::Hovered);
    assert_ne!(active.background, hovered.background);
}

#[test]
fn btn_flat_active_background_is_transparent() {
    let theme = bytehive_theme();
    let style = btn_flat(&theme, button::Status::Active);
    assert_eq!(
        style.background,
        Some(Background::Color(Color::TRANSPARENT))
    );
}

#[test]
fn btn_flat_hovered_background_is_slightly_visible() {
    let theme = bytehive_theme();
    let style = btn_flat(&theme, button::Status::Hovered);
    // Hovered state must have a non-transparent background.
    assert_ne!(
        style.background,
        Some(Background::Color(Color::TRANSPARENT)),
        "btn_flat hovered should show a subtle background"
    );
}

#[test]
fn btn_danger_active_background_is_red() {
    let theme = bytehive_theme();
    let style = btn_danger(&theme, button::Status::Active);
    assert_eq!(style.background, Some(Background::Color(RED)));
}

#[test]
fn btn_danger_hovered_background_differs_from_active() {
    let theme = bytehive_theme();
    let active = btn_danger(&theme, button::Status::Active);
    let hovered = btn_danger(&theme, button::Status::Hovered);
    assert_ne!(active.background, hovered.background);
}

#[test]
fn btn_danger_text_color_is_white() {
    let theme = bytehive_theme();
    let style = btn_danger(&theme, button::Status::Active);
    assert_eq!(style.text_color, Color::WHITE);
}
