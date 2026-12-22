use iced::{
    widget::{container, row, text, Space},
    Alignment, Background, Border, Element, Font, Length,
};

use super::mono_medium_font;
use crate::gui::app::Message;
use crate::gui::state::{ConnectionStatus, SyncSnapshot};
use crate::gui::theme;

/// Slim progress-only strip rendered while a transfer is active. Returns
/// `None` for idle/paused/error states so the dashboard adds no empty band.
pub fn view(snap: &SyncSnapshot) -> Option<Element<'static, Message>> {
    let status_label = match snap.status {
        ConnectionStatus::InitialSync => "INITIAL SYNC",
        ConnectionStatus::Syncing => "SYNCING",
        _ => return None,
    };

    let dot = container(Space::new())
        .width(Length::Fixed(6.0))
        .height(Length::Fixed(6.0))
        .style(|_| container::Style {
            background: Some(Background::Color(theme::AMBER)),
            border: Border {
                radius: 3.0.into(),
                ..Default::default()
            },
            ..Default::default()
        });

    let status_text = text(status_label)
        .size(10)
        .font(mono_medium_font())
        .color(theme::AMBER);

    let detail = text(progress_detail(snap))
        .size(11)
        .font(Font::MONOSPACE)
        .color(theme::TEXT_SECONDARY);

    let bar = container(progress_bar(progress_fraction(snap)))
        .width(Length::Fixed(180.0))
        .height(Length::Fixed(3.0));

    let strip = row![
        dot,
        Space::new().width(6),
        status_text,
        Space::new().width(10),
        detail,
        Space::new().width(Length::Fill),
        bar,
    ]
    .align_y(Alignment::Center)
    .spacing(0)
    .width(Length::Fill)
    .padding(iced::Padding::from([7, 14]));

    Some(
        container(strip)
            .width(Length::Fill)
            .style(|_| container::Style {
                background: Some(Background::Color(theme::BG_PRIMARY)),
                ..Default::default()
            })
            .into(),
    )
}

fn progress_percent(done: u64, total: u64) -> Option<u32> {
    if total == 0 {
        None
    } else {
        let ratio = (done as f64 / total as f64) * 100.0;
        Some(ratio.clamp(0.0, 100.0).floor() as u32)
    }
}

fn progress_fraction(snap: &SyncSnapshot) -> f32 {
    if snap.transfer_total > 0 {
        (snap.transfer_done as f64 / snap.transfer_total as f64).clamp(0.0, 1.0) as f32
    } else {
        0.5
    }
}

fn progress_detail(snap: &SyncSnapshot) -> String {
    let files = snap.files_sent + snap.files_received;
    match progress_percent(snap.transfer_done, snap.transfer_total) {
        Some(pct) => format!(
            "{files} file(s) \u{b7} {} ({pct}%)",
            fmt_bytes(snap.transfer_done)
        ),
        None => format!(
            "{files} file(s) \u{b7} {} transferred",
            fmt_bytes(snap.transfer_done)
        ),
    }
}

fn progress_bar(fraction: f32) -> Element<'static, Message> {
    let fraction = fraction.clamp(0.0, 1.0);
    let fill_portion = (fraction * 1000.0).round() as u16;
    let remaining_portion = 1000u16.saturating_sub(fill_portion);

    let fill: Element<Message> = if fill_portion > 0 {
        container(Space::new().width(Length::Fill).height(Length::Fill))
            .width(Length::FillPortion(fill_portion))
            .height(Length::Fixed(3.0))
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
        Space::new().width(Length::Fixed(0.0)).into()
    };

    let remaining: Element<Message> = if remaining_portion > 0 {
        container(Space::new().width(Length::Fill).height(Length::Fill))
            .width(Length::FillPortion(remaining_portion))
            .height(Length::Fixed(3.0))
            .style(|_| container::Style::default())
            .into()
    } else {
        Space::new().width(Length::Fixed(0.0)).into()
    };

    let bar = row![fill, remaining]
        .width(Length::Fill)
        .height(Length::Fixed(3.0));

    container(bar)
        .width(Length::Fill)
        .height(Length::Fixed(3.0))
        .style(|_| container::Style {
            background: Some(Background::Color(theme::PANEL_3)),
            border: Border {
                radius: 2.0.into(),
                ..Default::default()
            },
            ..Default::default()
        })
        .into()
}

fn fmt_bytes(b: u64) -> String {
    match b {
        0..1_024 => format!("{b} B"),
        1_024..1_048_576 => format!("{:.1} KiB", b as f64 / 1_024.0),
        1_048_576..1_073_741_824 => format!("{:.1} MiB", b as f64 / 1_048_576.0),
        _ => format!("{:.2} GiB", b as f64 / 1_073_741_824.0),
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/unit_test_gui_status_panel.rs"]
mod tests;
