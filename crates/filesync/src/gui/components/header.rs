use iced::{
    widget::{button, container, row, svg, text, Space},
    Alignment, Background, Border, Element, Length,
};

use super::{medium_font, mono_medium_font, semibold_font};
use crate::gui::app::Message;
use crate::gui::state::ShareStatusItem;
use crate::gui::theme;

/// Global Quiet Ledger top strip: brand on the left, contextual share/app
/// actions on the right. Selected share identity/status lives in the tab bar.
pub fn view(share: Option<&ShareStatusItem>, is_paused: bool) -> Element<'static, Message> {
    let logo = svg(svg::Handle::from_memory(
        include_bytes!("../../../../core/assets/bytehive-logo-full.svg").to_vec(),
    ))
    .width(Length::Fixed(112.0))
    .height(Length::Fixed(25.0));

    let divider = container(Space::new())
        .width(Length::Fixed(1.0))
        .height(Length::Fixed(16.0))
        .style(|_| container::Style {
            background: Some(Background::Color(theme::BORDER)),
            ..Default::default()
        });

    let folio = container(
        text("FS")
            .size(9.5)
            .font(mono_medium_font())
            .color(theme::AMBER),
    )
    .padding(iced::Padding::from([2, 5]))
    .style(|_| container::Style {
        background: Some(Background::Color(theme::ACCENT_WASH)),
        border: Border {
            color: theme::ACCENT_LINE,
            width: 1.0,
            radius: theme::RADIUS.into(),
        },
        ..Default::default()
    });

    let app_label = text("FileSync")
        .size(13)
        .font(semibold_font())
        .color(theme::TEXT_PRIMARY);

    let left = row![
        logo,
        Space::new().width(12),
        divider,
        Space::new().width(12),
        folio,
        Space::new().width(8),
        app_label
    ]
    .align_y(Alignment::Center)
    .spacing(0);

    let mut share_actions: Vec<Element<'static, Message>> = Vec::new();
    if let Some(item) = share {
        if item.can_adopt {
            share_actions.push(
                button(text("Adopt").size(11.5).font(semibold_font()))
                    .on_press(Message::AdoptShare(item.name.clone()))
                    .style(theme::btn_primary)
                    .padding(iced::Padding::from([5, 10]))
                    .into(),
            );
        }
        if item.can_retry {
            share_actions.push(
                button(text("Retry").size(11.5).font(medium_font()))
                    .on_press(Message::RetryShare(item.name.clone()))
                    .style(theme::btn_ghost)
                    .padding(iced::Padding::from([5, 10]))
                    .into(),
            );
        }
    }
    share_actions.push(
        button(text("Open Folder").size(11.5).font(medium_font()))
            .on_press(Message::OpenSyncFolder)
            .style(theme::btn_ghost)
            .padding(iced::Padding::from([5, 10]))
            .into(),
    );

    let mut app_actions: Vec<Element<'static, Message>> = Vec::new();
    if is_paused {
        app_actions.push(paused_indicator());
    }
    let pause_label = if is_paused { "Resume" } else { "Pause" };
    let pause_font = if is_paused {
        semibold_font()
    } else {
        medium_font()
    };
    let pause_style: fn(&iced::Theme, button::Status) -> button::Style = if is_paused {
        theme::btn_primary
    } else {
        theme::btn_ghost
    };
    app_actions.push(
        button(text(pause_label).size(11.5).font(pause_font))
            .on_press(Message::TogglePause)
            .style(pause_style)
            .padding(iced::Padding::from([5, 10]))
            .into(),
    );
    app_actions.push(
        button(text("Settings").size(11.5).font(medium_font()))
            .on_press(Message::OpenSettings)
            .style(theme::btn_ghost)
            .padding(iced::Padding::from([5, 10]))
            .into(),
    );

    let toolbar_divider = container(Space::new())
        .width(Length::Fixed(1.0))
        .height(Length::Fixed(16.0))
        .style(|_| container::Style {
            background: Some(Background::Color(theme::BORDER)),
            ..Default::default()
        });

    let right = row![
        row(share_actions).spacing(6).align_y(Alignment::Center),
        Space::new().width(8),
        toolbar_divider,
        Space::new().width(8),
        row(app_actions).spacing(6).align_y(Alignment::Center),
    ]
    .align_y(Alignment::Center)
    .spacing(0);

    let header_row = row![left, Space::new().width(Length::Fill), right]
        .align_y(Alignment::Center)
        .padding(iced::Padding::from([0, 14]));

    container(header_row)
        .width(Length::Fill)
        .height(Length::Fixed(40.0))
        .center_y(Length::Fixed(40.0))
        .style(|_| container::Style {
            background: Some(Background::Color(theme::RAIL)),
            ..Default::default()
        })
        .into()
}

fn paused_indicator() -> Element<'static, Message> {
    let dot = container(Space::new())
        .width(Length::Fixed(6.0))
        .height(Length::Fixed(6.0))
        .style(|_| container::Style {
            background: Some(Background::Color(theme::YELLOW)),
            border: Border {
                radius: 3.0.into(),
                ..Default::default()
            },
            ..Default::default()
        });

    container(
        row![
            dot,
            Space::new().width(5),
            text("PAUSED")
                .size(9.5)
                .font(mono_medium_font())
                .color(theme::YELLOW),
        ]
        .align_y(Alignment::Center)
        .spacing(0),
    )
    .padding(iced::Padding::from([3, 7]))
    .style(|_| container::Style {
        background: Some(Background::Color(theme::ACCENT_WASH)),
        border: Border {
            color: theme::ACCENT_LINE,
            width: 1.0,
            radius: theme::RADIUS.into(),
        },
        ..Default::default()
    })
    .into()
}

#[cfg(test)]
#[path = "../../../tests/unit/unit_test_gui_header.rs"]
mod tests;
