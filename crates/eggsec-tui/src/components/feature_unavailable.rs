use ratatui::{
    layout::Rect,
    style::Style,
    text::{Line, Span},
    widgets::{Block, Borders, Paragraph, Wrap},
    Frame,
};

use crate::tc;

/// Full-tab empty state when a tab is visible but its Cargo feature is off.
pub fn render_feature_unavailable(
    f: &mut Frame,
    area: Rect,
    tab_title: &str,
    required_feature: &'static str,
) {
    let lines = vec![
        Line::from(""),
        Line::from(Span::styled(
            "Not compiled in this binary",
            Style::default().fg(tc!(warning)),
        )),
        Line::from(""),
        Line::from(format!("Required Cargo feature: {required_feature}")),
        Line::from(""),
        Line::from("Rebuild example:"),
        Line::from(format!(
            "  cargo build --release -p eggsec-cli --features {required_feature}"
        )),
        Line::from(""),
        Line::from("Check prerequisites: open the command palette (Ctrl+P) and run doctor."),
    ];
    let block = Block::default()
        .borders(Borders::ALL)
        .title(format!(" {tab_title} — unavailable "));
    let paragraph = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: true })
        .style(Style::default().fg(tc!(text_dim)));
    f.render_widget(paragraph, area);
}

pub fn is_tab_feature_available(tab: crate::tabs::Tab) -> bool {
    use crate::tabs::surface::availability_for;
    use crate::tabs::TabAvailability;
    match availability_for(tab) {
        Some(TabAvailability::Available | TabAvailability::UiOnly) => true,
        Some(TabAvailability::Unavailable { .. } | TabAvailability::NotSupportedOnTui) => false,
        None => true,
    }
}

pub fn required_feature_for_tab(tab: crate::tabs::Tab) -> Option<&'static str> {
    use crate::tabs::surface::availability_for;
    use crate::tabs::TabAvailability;
    match availability_for(tab)? {
        TabAvailability::Unavailable { required_feature } => Some(required_feature),
        _ => None,
    }
}
