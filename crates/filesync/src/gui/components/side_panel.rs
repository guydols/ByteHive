use std::collections::HashMap;

use iced::{
    widget::{button, column, container, row, text, Space},
    Alignment, Background, Border, Color, Element, Length,
};

use super::{medium_font, mono_medium_font, rule};
use crate::gui::app::Message;
use crate::gui::components::{conflicts, stats_panel, trash};
use crate::gui::state::{SideTab, SyncSnapshot};
use crate::gui::theme;

pub fn view<'a>(
    snap: &'a SyncSnapshot,
    active_tab: &'a SideTab,
    dest_inputs: &'a HashMap<String, String>,
    trash_error: Option<&'a str>,
    trash_info: Option<&'a str>,
) -> Element<'a, Message> {
    let tab_bar = build_tab_bar(snap, active_tab);
    let content = match active_tab {
        SideTab::Stats => stats_panel::view(snap),
        SideTab::Conflicts => conflicts::view(&snap.conflicts),
        SideTab::Trash => trash::view(&snap.trash, dest_inputs, trash_error, trash_info),
    };

    let panel = column![tab_bar, Space::new().height(12), content]
        .spacing(0)
        .width(Length::Fill)
        .height(Length::Fill);

    container(panel)
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(12)
        .style(theme::panel)
        .into()
}

fn build_tab_bar<'a>(snap: &'a SyncSnapshot, active_tab: &'a SideTab) -> Element<'a, Message> {
    let conflict_count = snap.conflicts.len();
    let trash_count = snap.trash.len();

    let stats_tab = tab_button("Stats", SideTab::Stats, active_tab, 0);
    let conflicts_tab = tab_button("Conflicts", SideTab::Conflicts, active_tab, conflict_count);
    let trash_tab = tab_button("Trash", SideTab::Trash, active_tab, trash_count);

    let bar = row![
        stats_tab,
        Space::new().width(14),
        conflicts_tab,
        Space::new().width(14),
        trash_tab,
        Space::new().width(Length::Fill),
    ]
    .align_y(Alignment::End)
    .spacing(0);

    column![bar, rule(theme::BORDER)].spacing(0).into()
}

fn tab_button<'a>(
    label: &'a str,
    tab: SideTab,
    active: &SideTab,
    badge_count: usize,
) -> Element<'a, Message> {
    let is_active = &tab == active;

    let label_color = if is_active {
        theme::TEXT_PRIMARY
    } else {
        theme::TEXT_MUTED
    };

    let label_widget = text(label)
        .size(12.5)
        .font(medium_font())
        .color(label_color);

    let badge: Element<Message> = if badge_count > 0 {
        let (badge_fg, badge_bg, badge_line) = if is_active {
            (theme::AMBER, theme::ACCENT_WASH, theme::ACCENT_LINE)
        } else {
            (theme::TEXT_MUTED, theme::NEUTRAL_WASH, theme::BORDER)
        };
        container(
            text(badge_count.to_string())
                .size(10)
                .font(mono_medium_font())
                .color(badge_fg),
        )
        .padding(iced::Padding::from([1, 5]))
        .style(move |_| container::Style {
            background: Some(Background::Color(badge_bg)),
            border: Border {
                color: badge_line,
                width: 1.0,
                radius: theme::RADIUS.into(),
            },
            ..Default::default()
        })
        .into()
    } else {
        Space::new().width(0).into()
    };

    let inner = row![label_widget, Space::new().width(6), badge]
        .align_y(Alignment::Center)
        .spacing(0);

    let underline: Element<Message> = if is_active {
        container(Space::new())
            .width(Length::Fill)
            .height(Length::Fixed(2.0))
            .style(|_| container::Style {
                background: Some(Background::Color(theme::AMBER)),
                border: Border {
                    radius: 2.0.into(),
                    ..Default::default()
                },
                ..Default::default()
            })
            .into()
    } else {
        container(Space::new())
            .width(Length::Fill)
            .height(Length::Fixed(2.0))
            .style(|_| container::Style::default())
            .into()
    };

    let btn_content = column![
        container(inner).padding(iced::Padding::from([7, 8])),
        underline,
    ]
    .spacing(0)
    .align_x(iced::alignment::Horizontal::Center);

    button(btn_content)
        .on_press(Message::SelectTab(tab))
        .style(move |_, status| {
            use iced::widget::button;
            let bg = match (is_active, status) {
                (false, button::Status::Hovered) => theme::OVERLAY_HOVER,
                (false, button::Status::Pressed) => theme::OVERLAY_PRESSED,
                _ => Color::TRANSPARENT,
            };
            button::Style {
                background: Some(Background::Color(bg)),
                text_color: theme::TEXT_PRIMARY,
                border: Border {
                    radius: theme::RADIUS.into(),
                    ..Default::default()
                },
                ..Default::default()
            }
        })
        .padding(0)
        .into()
}

#[cfg(test)]
#[path = "../../../tests/unit/unit_test_gui_side_panel.rs"]
mod tests;
