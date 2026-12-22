use iced::{
    widget::{button, column, container, row, scrollable, text, Space},
    Alignment, Background, Border, Color, Element, Font, Length,
};

use super::{mono_medium_font, rule, semibold_font};
use crate::gui::app::Message;
use crate::gui::state::Conflict;
use crate::gui::theme;

pub fn view(conflicts: &[Conflict]) -> Element<'_, Message> {
    let hint = text("Review each conflict and choose which version to keep.")
        .size(11.5)
        .color(theme::TEXT_MUTED);

    let cards: Vec<Element<Message>> = conflicts.iter().map(|c| conflict_card(c)).collect();

    let list = scrollable(column(cards).spacing(8))
        .width(Length::Fill)
        .height(Length::Fill)
        .style(theme::scrollable);

    column![hint, Space::new().height(10), list]
        .spacing(0)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

fn conflict_card(conflict: &Conflict) -> Element<'_, Message> {
    let id = conflict.id;

    let filename = text(conflict.filename.clone())
        .size(12.5)
        .font(semibold_font())
        .color(theme::TEXT_PRIMARY);

    let kind_badge = container(
        text(conflict.kind.label().to_uppercase())
            .size(9.5)
            .font(mono_medium_font())
            .color(theme::RED),
    )
    .padding(iced::Padding::from([2, 5]))
    .style(|_| {
        use iced::widget::container;
        container::Style {
            background: Some(Background::Color(theme::RED_WASH)),
            border: Border {
                color: theme::RED_LINE,
                width: 1.0,
                radius: theme::RADIUS.into(),
            },
            ..Default::default()
        }
    });

    let header_row = row![filename, Space::new().width(8), kind_badge].align_y(Alignment::Center);

    let path_text = text(truncate_path(&conflict.folder_path, 36))
        .size(10.5)
        .font(Font::MONOSPACE)
        .color(theme::TEXT_MUTED);

    let local_row = meta_row("LOCAL", conflict.local_modified.clone());
    let remote_row = meta_row("REMOTE", conflict.remote_modified.clone());

    let open_btn = button(text("Open Folder").size(12).font(super::medium_font()))
        .on_press(Message::OpenConflictFolder(id))
        .style(theme::btn_ghost)
        .padding(iced::Padding::from([4, 9]));

    let keep_local_btn = button(text("Keep Local").size(12).font(semibold_font()))
        .on_press(Message::KeepLocalVersion(id))
        .style(theme::btn_primary)
        .padding(iced::Padding::from([4, 9]));

    let keep_remote_btn = button(text("Keep Remote").size(12).font(super::medium_font()))
        .on_press(Message::KeepRemoteVersion(id))
        .style(theme::btn_ghost)
        .padding(iced::Padding::from([4, 9]));

    let dismiss_btn = button(text("\u{2715}").size(11).style(theme::muted))
        .on_press(Message::DismissConflict(id))
        .style(theme::btn_flat)
        .padding(iced::Padding::from([3, 5]));

    let action_row = row![
        open_btn,
        Space::new().width(6),
        keep_local_btn,
        Space::new().width(6),
        keep_remote_btn,
        Space::new().width(Length::Fill),
        dismiss_btn,
    ]
    .align_y(Alignment::Center);

    let inner_rule = rule(Color {
        a: 0.22,
        ..theme::RED
    });

    let card_inner = column![
        header_row,
        Space::new().height(2),
        path_text,
        Space::new().height(6),
        local_row,
        remote_row,
        Space::new().height(8),
        inner_rule,
        Space::new().height(8),
        action_row,
    ]
    .spacing(0);

    container(card_inner)
        .width(Length::Fill)
        .padding(10)
        .style(theme::conflict_item_panel)
        .into()
}

fn meta_row(label: &'static str, value: String) -> Element<'static, Message> {
    row![
        text(label)
            .size(9.5)
            .font(semibold_font())
            .color(theme::TEXT_MUTED)
            .width(Length::Fixed(48.0)),
        text(value)
            .size(11)
            .font(Font::MONOSPACE)
            .color(theme::TEXT_SECONDARY),
    ]
    .align_y(Alignment::Center)
    .spacing(0)
    .into()
}

fn truncate_path(path: &str, max_len: usize) -> String {
    if path.len() <= max_len {
        path.to_string()
    } else {
        let trimmed = &path[path.len() - (max_len - 3)..];
        format!("\u{2026}{trimmed}")
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/unit_test_gui_conflicts.rs"]
mod tests;
