use iced::{
    widget::{column, container, row, text, Space},
    Alignment, Color, Element, Font, Length,
};

use super::semibold_font;
use crate::gui::app::Message;
use crate::gui::state::SyncSnapshot;
use crate::gui::theme;

pub fn view(snap: &SyncSnapshot) -> Element<'static, Message> {
    let total_files = format_count(snap.file_count as u64);
    let total_dirs = format_count(snap.dir_count as u64);
    let total_bytes = format_bytes(snap.total_bytes);
    let (bytes_sent, bytes_received) = cumulative_readout(snap);

    let row1 = stat_row(
        stat_card("FILES", total_files, theme::TEXT_PRIMARY),
        stat_card("DIRECTORIES", total_dirs, theme::TEXT_PRIMARY),
    );
    let row2 = stat_row(
        stat_card("TOTAL SIZE", total_bytes, theme::TEXT_PRIMARY),
        stat_card("SENT", bytes_sent, theme::GREEN),
    );
    let row3 = stat_row(
        stat_card("RECEIVED", bytes_received, theme::BLUE),
        last_active_card(
            snap.last_connected
                .map(|t| format!("{} s ago", t.elapsed().as_secs()))
                .unwrap_or_else(|| "\u{2014}".into()),
        ),
    );

    column![row1, row2, row3]
        .spacing(8)
        .width(Length::Fill)
        .into()
}

fn stat_card(label: &'static str, value: String, value_color: Color) -> Element<'static, Message> {
    let label_widget = text(label)
        .size(9.5)
        .font(semibold_font())
        .color(theme::TEXT_MUTED);

    let value_widget = text(value)
        .size(15)
        .font(Font::MONOSPACE)
        .color(value_color);

    let inner = column![label_widget, Space::new().height(4), value_widget].spacing(0);

    container(inner)
        .width(Length::Fill)
        .height(Length::Fixed(58.0))
        .padding(iced::Padding::from([8, 10]))
        .style(theme::inset_panel)
        .into()
}

fn last_active_card(timestamp: String) -> Element<'static, Message> {
    let label_widget = text("LAST ACTIVE")
        .size(9.5)
        .font(semibold_font())
        .color(theme::TEXT_MUTED);

    let value_widget = text(timestamp)
        .size(13)
        .font(Font::MONOSPACE)
        .color(theme::TEXT_SECONDARY);

    let inner = column![label_widget, Space::new().height(4), value_widget].spacing(0);

    container(inner)
        .width(Length::Fill)
        .height(Length::Fixed(58.0))
        .padding(iced::Padding::from([8, 10]))
        .style(theme::inset_panel)
        .into()
}

fn stat_row(
    left: Element<'static, Message>,
    right: Element<'static, Message>,
) -> Element<'static, Message> {
    row![left, Space::new().width(8), right]
        .align_y(Alignment::Start)
        .width(Length::Fill)
        .into()
}

/// Stats always report cumulative sent/received totals — never the
/// current-batch `transfer_done` counter used for progress.
fn cumulative_readout(snap: &SyncSnapshot) -> (String, String) {
    (
        format_bytes(snap.bytes_sent),
        format_bytes(snap.bytes_received),
    )
}

fn format_count(n: u64) -> String {
    let s = n.to_string();
    let mut result = String::new();
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            result.push(',');
        }
        result.push(ch);
    }
    result.chars().rev().collect()
}

fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;

    if bytes >= GB {
        format!("{:.2} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.0} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} B", bytes)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/unit_test_gui_stats_panel.rs"]
mod tests;
