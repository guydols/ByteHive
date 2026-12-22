use iced::{
    widget::{button, checkbox, column, container, row, scrollable, text, Space},
    Alignment, Background, Border, Element, Length,
};

use super::{medium_font, rule, semibold_font};
use crate::gui::app::Message;
use crate::gui::state::{flatten_tree, FileNode, FlatNode};
use crate::gui::theme;

pub fn view(file_tree: &[FileNode]) -> Element<'_, Message> {
    let heading = row![
        text("SYNC FOLDER")
            .size(10)
            .font(semibold_font())
            .color(theme::TEXT_MUTED),
        Space::new().width(10),
        rule(theme::LINE_SOFT),
    ]
    .align_y(Alignment::Center)
    .width(Length::Fill);

    let flat = flatten_tree(file_tree);

    let rows: Vec<Element<Message>> = flat.iter().map(|node| tree_row(node)).collect();

    let tree_content = column(rows).spacing(1);

    let scrollable_tree = scrollable(tree_content)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(theme::scrollable);

    let inner = column![heading, Space::new().height(8), scrollable_tree].spacing(0);

    container(inner)
        .width(Length::Fill)
        .height(Length::Fill)
        .padding(12)
        .style(theme::panel)
        .into()
}

fn tree_row<'a>(node: &FlatNode) -> Element<'a, Message> {
    let indent = Space::new().width(Length::Fixed((node.depth as f32) * 16.0));

    let toggle: Element<Message> = if node.is_dir {
        let arrow = if node.expanded {
            "\u{25BE}"
        } else {
            "\u{25B8}"
        };
        let arrow_color = if node.expanded {
            theme::AMBER
        } else {
            theme::TEXT_MUTED
        };
        let node_id = node.id;
        button(text(arrow).size(11).color(arrow_color))
            .on_press(Message::ToggleNodeExpanded(node_id))
            .style(theme::btn_flat)
            .padding(iced::Padding::from([1, 3]))
            .into()
    } else {
        Space::new().width(Length::Fixed(18.0)).into()
    };

    // Ledger markers instead of emoji: small amber square for folders,
    // hollow muted square for files.
    let (icon_char, icon_color) = if node.is_dir {
        ("\u{25AA}", theme::AMBER)
    } else {
        ("\u{25AB}", theme::TEXT_MUTED)
    };

    let icon = text(icon_char).size(10).color(icon_color);

    let label_color = if node.included {
        theme::TEXT_PRIMARY
    } else {
        theme::TEXT_MUTED
    };
    let mut label = text(node.name.clone()).size(12.5).color(label_color);
    if node.is_dir {
        label = label.font(medium_font());
    }

    let excluded_badge: Element<Message> = if !node.included {
        container(
            text("EXCLUDED")
                .size(9)
                .font(semibold_font())
                .color(theme::TEXT_MUTED),
        )
        .padding(iced::Padding::from([2, 5]))
        .style(|_| {
            use iced::widget::container;
            container::Style {
                background: Some(Background::Color(theme::NEUTRAL_WASH)),
                border: Border {
                    color: theme::BORDER,
                    width: 1.0,
                    radius: theme::RADIUS.into(),
                },
                ..Default::default()
            }
        })
        .into()
    } else {
        Space::new().width(0).into()
    };

    let node_id = node.id;
    let included = node.included;

    let chk: Element<Message> = checkbox(included)
        .on_toggle(move |_| Message::ToggleNodeIncluded(node_id))
        .size(14)
        .style(theme::checkbox)
        .into();

    let row_inner = row![
        indent,
        toggle,
        Space::new().width(4),
        icon,
        Space::new().width(6),
        label,
        Space::new().width(6),
        excluded_badge,
        Space::new().width(Length::Fill),
        chk,
    ]
    .align_y(Alignment::Center)
    .spacing(0);

    container(row_inner)
        .width(Length::Fill)
        .padding(iced::Padding::from([4, 6]))
        .style(|_| {
            use iced::widget::container;
            container::Style {
                border: Border {
                    radius: theme::RADIUS.into(),
                    ..Default::default()
                },
                ..Default::default()
            }
        })
        .into()
}

#[cfg(test)]
#[path = "../../../tests/unit/unit_test_gui_file_tree.rs"]
mod tests;
