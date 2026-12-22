use iced::{
    widget::{button, column, container, row, scrollable, text, Space},
    Alignment, Background, Border, Element, Font, Length,
};

use super::{rule, semibold_font};
use crate::gui::app::Message;
use crate::gui::state::EventLog;
use crate::gui::theme;

/// Height of the log panel when expanded, in logical pixels.
const EXPANDED_HEIGHT: f32 = 180.0;
/// Height of the collapsed toggle bar.
const COLLAPSED_HEIGHT: f32 = 34.0;

pub fn view(log: &EventLog, expanded: bool) -> Element<'_, Message> {
    let toggle_bar = toggle_bar(log, expanded);

    if !expanded {
        return container(toggle_bar)
            .width(Length::Fill)
            .style(theme::log_panel)
            .into();
    }

    let entries: Vec<Element<Message>> = log
        .entries()
        .iter()
        .rev()
        .map(|line| {
            text(line.clone())
                .size(11.5)
                .font(Font::MONOSPACE)
                .color(theme::TEXT_SECONDARY)
                .into()
        })
        .collect();

    let log_list = scrollable(
        column(entries)
            .spacing(3)
            .padding(iced::Padding::from([6, 12])),
    )
    .width(Length::Fill)
    .height(Length::Fixed(EXPANDED_HEIGHT))
    .style(theme::scrollable);

    let panel = column![toggle_bar, rule(theme::LINE_SOFT), log_list].spacing(0);

    container(panel)
        .width(Length::Fill)
        .style(theme::log_panel)
        .into()
}

#[cfg(test)]
#[path = "../../../tests/unit/unit_test_gui_log_panel.rs"]
mod tests;

/// The clickable header bar that collapses/expands the panel.
fn toggle_bar(log: &EventLog, expanded: bool) -> Element<'_, Message> {
    let arrow = if expanded { "\u{25BE}" } else { "\u{25B8}" };
    let arrow_color = if expanded {
        theme::AMBER
    } else {
        theme::TEXT_MUTED
    };
    let entry_count = log.entries().len();

    let label = text("LOGS")
        .size(10.5)
        .font(semibold_font())
        .color(theme::TEXT_PRIMARY);

    let count = text(format!("({entry_count} entries)"))
        .size(10)
        .font(Font::MONOSPACE)
        .color(theme::TEXT_MUTED);

    let preview: Element<Message> = if !expanded {
        if let Some(last) = log.entries().last() {
            container(
                text(last.clone())
                    .size(11)
                    .font(Font::MONOSPACE)
                    .color(theme::TEXT_MUTED)
                    .wrapping(text::Wrapping::None),
            )
            .width(Length::Fill)
            .height(Length::Fixed(COLLAPSED_HEIGHT))
            .center_y(Length::Fixed(COLLAPSED_HEIGHT))
            .clip(true)
            .into()
        } else {
            Space::new().width(Length::Fill).into()
        }
    } else {
        Space::new().width(Length::Fill).into()
    };

    let inner = row![
        Space::new().width(12),
        text(arrow).size(10).color(arrow_color),
        Space::new().width(6),
        label,
        Space::new().width(6),
        count,
        Space::new().width(12),
        preview,
    ]
    .align_y(Alignment::Center)
    .spacing(0);

    button(inner)
        .on_press(Message::ToggleLogPanel)
        .width(Length::Fill)
        .height(Length::Fixed(COLLAPSED_HEIGHT))
        .style(|_, status| {
            use iced::widget::button;
            let (bg, text_color) = match status {
                button::Status::Hovered => (theme::HOVER, theme::TEXT_PRIMARY),
                button::Status::Pressed => (theme::PANEL_3, theme::TEXT_PRIMARY),
                _ => (theme::CONSOLE_BAR, theme::TEXT_SECONDARY),
            };
            button::Style {
                background: Some(Background::Color(bg)),
                text_color,
                border: Border {
                    radius: 0.0.into(),
                    ..Default::default()
                },
                ..Default::default()
            }
        })
        .padding(0)
        .into()
}
