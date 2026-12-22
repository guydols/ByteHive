pub mod conflicts;
pub mod file_tree;
pub mod header;
pub mod log_panel;
pub mod share_tabs;
pub mod side_panel;
pub mod stats_panel;
pub mod status_panel;
pub mod trash;

use iced::{
    font::Weight,
    widget::{container, Space},
    Background, Color, Element, Font, Length,
};

use crate::gui::app::Message;

/// Kicker/label font: semibold sans for uppercase micro-labels.
pub(crate) fn semibold_font() -> Font {
    Font {
        weight: Weight::Semibold,
        ..Font::DEFAULT
    }
}

/// UI label font: medium sans for tabs, pills and buttons.
pub(crate) fn medium_font() -> Font {
    Font {
        weight: Weight::Medium,
        ..Font::DEFAULT
    }
}

/// Mono label font: medium monospace for pills and micro data.
pub(crate) fn mono_medium_font() -> Font {
    Font {
        weight: Weight::Medium,
        ..Font::MONOSPACE
    }
}

/// A 1px full-width hairline in the given colour.
pub(crate) fn rule<'a>(color: Color) -> Element<'a, Message> {
    container(Space::new().width(Length::Fill).height(Length::Fill))
        .width(Length::Fill)
        .height(Length::Fixed(1.0))
        .style(move |_| container::Style {
            background: Some(Background::Color(color)),
            ..Default::default()
        })
        .into()
}
