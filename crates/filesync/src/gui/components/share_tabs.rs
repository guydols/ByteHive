use iced::{
    widget::{button, column, container, row, text, Space},
    Alignment, Background, Border, Color, Element, Length,
};

use super::{medium_font, mono_medium_font, rule, semibold_font};
use crate::gui::app::Message;
use crate::gui::state::{ShareStatusItem, ShareStatusKind};
use crate::gui::theme;

/// Data needed to render one share tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareTab {
    pub name: String,
    pub kind: ShareStatusKind,
    pub local_only: usize,
}

impl ShareTab {
    pub fn from_status(item: &ShareStatusItem) -> Self {
        Self {
            name: item.name.clone(),
            kind: item.kind.clone(),
            local_only: item.local_only,
        }
    }

    /// Fallback tab for a configured share whose status list has not been
    /// populated yet.
    pub fn pending(name: &str) -> Self {
        Self {
            name: name.to_string(),
            kind: ShareStatusKind::Connecting,
            local_only: 0,
        }
    }
}

/// Compact status wording for tabs (kept short so several shares fit).
pub fn compact_status_label(kind: &ShareStatusKind) -> &'static str {
    match kind {
        ShareStatusKind::Connecting => "Connecting",
        ShareStatusKind::Online => "Connected",
        ShareStatusKind::Offline => "Offline",
        ShareStatusKind::NeedsAdopt => "Needs adopt",
        ShareStatusKind::Revoked => "Revoked",
        ShareStatusKind::HardError => "Error",
        ShareStatusKind::ReadOnly => "Read-only",
        ShareStatusKind::Detached => "Detached",
        ShareStatusKind::LocalOnly => "Local-only",
        ShareStatusKind::WaitingAdmin => "Waiting",
    }
}

fn status_dot_color(kind: &ShareStatusKind) -> Color {
    match kind {
        ShareStatusKind::Online => theme::GREEN,
        ShareStatusKind::Connecting => theme::AMBER,
        ShareStatusKind::NeedsAdopt
        | ShareStatusKind::LocalOnly
        | ShareStatusKind::WaitingAdmin => theme::AMBER,
        ShareStatusKind::Revoked | ShareStatusKind::HardError => theme::RED,
        ShareStatusKind::ReadOnly => theme::BLUE,
        ShareStatusKind::Offline | ShareStatusKind::Detached => theme::OFF,
    }
}

/// Tab selector for the configured shares. Always renders every tab,
/// including when only one share is configured.
pub fn view(tabs: &[ShareTab], selected: &str) -> Element<'static, Message> {
    let mut items: Vec<Element<'static, Message>> = Vec::with_capacity(tabs.len());
    for tab in tabs {
        items.push(tab_button(tab, tab.name == selected));
    }

    let bar = row(items)
        .spacing(4)
        .align_y(Alignment::End)
        .width(Length::Fill);

    column![
        container(bar).padding(iced::Padding::from([0, 14])),
        rule(theme::BORDER),
    ]
    .spacing(0)
    .width(Length::Fill)
    .into()
}

fn tab_button(tab: &ShareTab, is_active: bool) -> Element<'static, Message> {
    let name_color = if is_active {
        theme::TEXT_PRIMARY
    } else {
        theme::TEXT_SECONDARY
    };
    let name = text(tab.name.clone())
        .size(12.5)
        .font(if is_active {
            semibold_font()
        } else {
            medium_font()
        })
        .color(name_color);

    let mut title_row = row![name].align_y(Alignment::Center).spacing(0);
    if tab.local_only > 0 {
        title_row = title_row.push(Space::new().width(6)).push(
            text(format!("+{} local", tab.local_only))
                .size(9)
                .font(mono_medium_font())
                .color(theme::AMBER),
        );
    }

    let dot_color = status_dot_color(&tab.kind);
    let dot = container(Space::new())
        .width(Length::Fixed(6.0))
        .height(Length::Fixed(6.0))
        .style(move |_| container::Style {
            background: Some(Background::Color(dot_color)),
            border: Border {
                radius: 3.0.into(),
                ..Default::default()
            },
            ..Default::default()
        });

    let status_text = text(compact_status_label(&tab.kind).to_uppercase())
        .size(9)
        .font(mono_medium_font())
        .color(if is_active {
            theme::TEXT_SECONDARY
        } else {
            theme::TEXT_MUTED
        });

    let status_row = row![dot, Space::new().width(5), status_text]
        .align_y(Alignment::Center)
        .spacing(0);

    let inner = column![title_row, Space::new().height(4), status_row,]
        .spacing(0)
        .align_x(iced::alignment::Horizontal::Left);

    let underline: Element<'static, Message> = if is_active {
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

    let content = column![
        container(inner).padding(iced::Padding::from([7, 10])),
        underline,
    ]
    .spacing(0)
    .align_x(iced::alignment::Horizontal::Left);

    let share_name = tab.name.clone();
    button(content)
        .on_press(Message::SelectShare(share_name))
        .style(move |_, status| {
            let bg = if is_active {
                theme::ACCENT_WASH
            } else {
                match status {
                    iced::widget::button::Status::Hovered => theme::OVERLAY_HOVER,
                    iced::widget::button::Status::Pressed => theme::OVERLAY_PRESSED,
                    _ => Color::TRANSPARENT,
                }
            };
            iced::widget::button::Style {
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
#[path = "../../../tests/unit/unit_test_gui_share_tabs.rs"]
mod tests;
