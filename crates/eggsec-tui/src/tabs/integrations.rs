use crate::app::tab_error::TabError;
use crate::components::{
    empty_state_paragraph, InputField, InputGroup, ScrollableText, Selector, SelectorItem,
};
use crate::tabs::{AppState, TabInput, TabRender, TabState};
use crate::tc;
use eggsec::integrations::IntegrationConfig;
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::Style,
    text::{Line, Span},
    widgets::{Block, Borders},
    Frame,
};

pub struct IntegrationsTab {
    pub config_inputs: InputGroup,
    pub issue_inputs: InputGroup,
    pub tracker_selector: Selector,
    pub mode_selector: Selector,
    pub state: AppState,
    pub results_view: ScrollableText,
    pub focus_area: IntegrationsFocusArea,
    pub current_mode: IntegrationsMode,
    pub error: Option<TabError>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum IntegrationsFocusArea {
    Tracker,
    Mode,
    Config,
    Issue,
    Results,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum IntegrationsMode {
    Configure,
    CreateIssue,
    SearchIssues,
}

impl IntegrationsTab {
    pub fn new() -> Self {
        let config_inputs = InputGroup::new()
            .add(InputField::new("URL"))
            .add(InputField::new("Username / Token"))
            .add(InputField::new("Project Key / Owner / Repo"))
            .add(InputField::new("Password / API Token"));

        let issue_inputs = InputGroup::new()
            .add(InputField::new("Issue Title"))
            .add(InputField::new("Description"))
            .add(InputField::new("Labels (comma-separated)"))
            .add(InputField::new("Assignees (comma-separated)"))
            .add(InputField::new("Search Query"));

        let tracker_selector = Selector::new("Tracker").items(vec![
            SelectorItem::new("Jira", "jira"),
            SelectorItem::new("GitHub", "github"),
            SelectorItem::new("GitLab", "gitlab"),
        ]);

        let mode_selector = Selector::new("Mode").items(vec![
            SelectorItem::new("Configure", "configure"),
            SelectorItem::new("Create Issue", "create_issue"),
            SelectorItem::new("Search Issues", "search_issues"),
        ]);

        Self {
            config_inputs,
            issue_inputs,
            tracker_selector,
            mode_selector,
            state: AppState::Idle,
            results_view: ScrollableText::new("Results"),
            focus_area: IntegrationsFocusArea::Tracker,
            current_mode: IntegrationsMode::Configure,
            error: None,
        }
    }

    fn update_config_labels(&mut self) {
        let tracker = self.tracker_selector.selected_value().unwrap_or("");
        let (l0, l1, l2, l3) = match tracker {
            "github" => ("Owner", "Repository", "API Token", ""),
            "gitlab" => ("GitLab URL", "Project ID", "API Token", ""),
            _ => ("Jira URL", "Username", "Project Key", "API Token"),
        };
        if let Some(f) = self.config_inputs.fields.get_mut(0) {
            f.label = l0.to_string();
        }
        if let Some(f) = self.config_inputs.fields.get_mut(1) {
            f.label = l1.to_string();
        }
        if let Some(f) = self.config_inputs.fields.get_mut(2) {
            f.label = l2.to_string();
        }
        if let Some(f) = self.config_inputs.fields.get_mut(3) {
            f.label = l3.to_string();
            if l3.is_empty() {
                f.clear();
            }
        }
    }

    pub fn tracker_url(&self) -> &str {
        self.config_inputs
            .fields
            .first()
            .map(|f| f.value.as_str())
            .unwrap_or("")
    }

    pub fn tracker_token(&self) -> &str {
        self.config_inputs
            .fields
            .get(1)
            .map(|f| f.value.as_str())
            .unwrap_or("")
    }

    pub fn tracker_project(&self) -> &str {
        self.config_inputs
            .fields
            .get(2)
            .map(|f| f.value.as_str())
            .unwrap_or("")
    }

    pub fn tracker_password(&self) -> &str {
        self.config_inputs
            .fields
            .get(3)
            .map(|f| f.value.as_str())
            .unwrap_or("")
    }

    pub fn issue_title(&self) -> &str {
        self.issue_inputs
            .fields
            .first()
            .map(|f| f.value.as_str())
            .unwrap_or("")
    }

    pub fn issue_description(&self) -> &str {
        self.issue_inputs
            .fields
            .get(1)
            .map(|f| f.value.as_str())
            .unwrap_or("")
    }

    pub fn issue_labels(&self) -> Vec<String> {
        self.issue_inputs
            .fields
            .get(2)
            .map(|f| {
                f.value
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn issue_assignees(&self) -> Vec<String> {
        self.issue_inputs
            .fields
            .get(3)
            .map(|f| {
                f.value
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn search_query(&self) -> &str {
        self.issue_inputs
            .fields
            .get(4)
            .map(|f| f.value.as_str())
            .unwrap_or("")
    }

    pub fn get_config(&self) -> IntegrationConfig {
        use eggsec::integrations::{github::GitHubConfig, gitlab::GitLabConfig, jira::JiraConfig};
        use eggsec::types::SensitiveString;

        let mut config = IntegrationConfig::default();

        match self.tracker_selector.selected_value().unwrap_or("") {
            "jira" => {
                config.jira = Some(JiraConfig {
                    url: self.tracker_url().to_string(),
                    username: self.tracker_token().to_string(),
                    api_token: SensitiveString::new(self.tracker_password().to_string()),
                    project_key: self.tracker_project().to_string(),
                });
            }
            "github" => {
                config.github = Some(GitHubConfig {
                    owner: self.tracker_url().to_string(),
                    repo: self.tracker_token().to_string(),
                    api_token: SensitiveString::new(self.tracker_project().to_string()),
                });
            }
            "gitlab" => {
                config.gitlab = Some(GitLabConfig {
                    url: self.tracker_url().to_string(),
                    project_id: self.tracker_token().to_string(),
                    api_token: SensitiveString::new(self.tracker_project().to_string()),
                });
            }
            _ => {}
        }

        config
    }

    pub fn get_mode(&self) -> &str {
        match self.current_mode {
            IntegrationsMode::Configure => "configure",
            IntegrationsMode::CreateIssue => "create_issue",
            IntegrationsMode::SearchIssues => "search_issues",
        }
    }

    pub fn get_issue_params(&self) -> (String, String) {
        (
            self.issue_title().to_string(),
            self.issue_description().to_string(),
        )
    }

    pub fn start(&mut self) {
        self.state = AppState::Running;
        self.results_view.clear();
    }

    pub fn stop(&mut self) {
        self.state = AppState::Idle;
    }

    pub fn set_result(&mut self, success: bool, message: &str) {
        self.state = if success {
            AppState::Completed
        } else {
            AppState::Error(message.to_string())
        };
        self.results_view.clear();
        let color = if success { tc!(success) } else { tc!(error) };
        self.results_view.add_line(Line::from(Span::styled(
            message.to_string(),
            Style::default().fg(color),
        )));
    }
}

impl Default for IntegrationsTab {
    fn default() -> Self {
        Self::new()
    }
}

impl TabState for IntegrationsTab {
    #[cfg(test)]
    fn set_state(&mut self, state: AppState) {
        self.state = state;
    }

    fn state(&self) -> AppState {
        self.state.clone()
    }

    fn progress(&self) -> f64 {
        0.0
    }

    fn has_selector_open(&self) -> bool {
        self.tracker_selector.is_open() || self.mode_selector.is_open()
    }

    fn reset(&mut self) {
        self.state = AppState::Idle;
        self.results_view.clear();
        self.error = None;
        self.focus_area = IntegrationsFocusArea::Tracker;
        self.current_mode = IntegrationsMode::Configure;
        self.tracker_selector.blur();
        self.tracker_selector.select(0);
        self.mode_selector.blur();
        self.mode_selector.select(0);
        self.config_inputs.blur();
        for field in &mut self.config_inputs.fields {
            field.clear();
        }
        // Re-selecting the tracker changes which fields are meaningful, so the
        // labels must be recomputed. Without this, a reset left the fields
        // labelled "Owner"/"Repository"/"API Token" (GitHub) while the
        // dispatch sent tracker 0 = Jira, so the operator typed a GitHub owner
        // into what was treated as a Jira URL.
        self.update_config_labels();
        self.issue_inputs.blur();
        for field in &mut self.issue_inputs.fields {
            field.clear();
        }
    }

    fn set_error(&mut self, error: TabError) {
        self.state = AppState::Error(error.message());
        self.error = Some(error.clone());
        self.results_view.add_line(Line::from(Span::styled(
            format!("Error: {}", error.message()),
            Style::default().fg(tc!(error)),
        )));
    }
}

impl TabRender for IntegrationsTab {
    fn breadcrumb(&self) -> Option<Vec<&'static str>> {
        let focus = match self.focus_area {
            IntegrationsFocusArea::Tracker => "Tracker",
            IntegrationsFocusArea::Mode => "Mode",
            IntegrationsFocusArea::Config => "Config",
            IntegrationsFocusArea::Issue => "Issue",
            IntegrationsFocusArea::Results => "Results",
        };
        Some(vec!["Integrations", focus])
    }

    fn render(&self, f: &mut Frame, area: Rect, insert_mode: bool) {
        let input_height = match self.current_mode {
            IntegrationsMode::Configure => 20,
            IntegrationsMode::CreateIssue => 20,
            IntegrationsMode::SearchIssues => 11,
        };

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(input_height), Constraint::Min(0)])
            .split(area);

        let Some(input_area) = chunks.first().copied() else {
            return;
        };
        let Some(results_area) = chunks.get(1).copied() else {
            return;
        };

        let config_block = Block::default()
            .borders(Borders::ALL)
            .title(" Configuration ")
            .border_style(Style::default().fg(
                if self.focus_area != IntegrationsFocusArea::Results {
                    tc!(border_focused)
                } else {
                    tc!(border)
                },
            ));
        let block_area = input_area;
        let input_area = config_block.inner(block_area);
        f.render_widget(config_block, block_area);

        let tracker_area = Rect {
            y: input_area.y,
            height: 3,
            ..input_area
        };
        let mut sel = self.tracker_selector.clone();
        sel.focused = self.focus_area == IntegrationsFocusArea::Tracker;
        sel.render(f, tracker_area);

        let mode_area = Rect {
            y: input_area.y + 3,
            height: 3,
            ..input_area
        };
        let mut mode_sel = self.mode_selector.clone();
        mode_sel.focused = self.focus_area == IntegrationsFocusArea::Mode;
        mode_sel.render(f, mode_area);

        let fields_area = Rect {
            y: input_area.y + 6,
            height: input_area.height.saturating_sub(6),
            ..input_area
        };

        let fields: &[InputField] = match self.current_mode {
            IntegrationsMode::Configure => &self.config_inputs.fields,
            IntegrationsMode::CreateIssue => {
                if let Some(fields) = self.issue_inputs.fields.get(..4) {
                    fields
                } else {
                    tracing::warn!(
                        "CreateIssue mode: expected at least 4 fields, got {}",
                        self.issue_inputs.fields.len()
                    );
                    &self.issue_inputs.fields
                }
            }
            IntegrationsMode::SearchIssues => {
                if let Some(fields) = self.issue_inputs.fields.get(4..) {
                    fields
                } else {
                    tracing::warn!(
                        "SearchIssues mode: expected at least 5 fields, got {}",
                        self.issue_inputs.fields.len()
                    );
                    &[]
                }
            }
        };

        let field_chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints(vec![Constraint::Length(3); fields.len()])
            .split(fields_area);

        for (i, field) in fields.iter().enumerate() {
            if let Some(chunk) = field_chunks.get(i) {
                field.render(f, *chunk, insert_mode);
            }
        }

        if self.state == AppState::Running {
            let gauge = ratatui::widgets::Gauge::default()
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .border_style(Style::default().fg(tc!(border)))
                        .title("Processing..."),
                )
                .gauge_style(Style::default().fg(tc!(warning)))
                .ratio(0.5);
            f.render_widget(gauge, results_area);
        } else if !self.results_view.is_empty() {
            self.results_view.render(f, results_area, None);
        } else {
            let placeholder = empty_state_paragraph(
                "Issue Tracker Integration",
                "Select tracker, configure, and press Enter",
            );
            f.render_widget(placeholder, results_area);
        }
    }

    fn render_overlays(&self, f: &mut Frame, area: Rect) {
        let input_height = match self.current_mode {
            IntegrationsMode::Configure => 20,
            IntegrationsMode::CreateIssue => 20,
            IntegrationsMode::SearchIssues => 11,
        };

        // Mirrors the configuration layout in `render` so each dropdown
        // anchors directly under its collapsed field.
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(input_height), Constraint::Min(0)])
            .split(area);

        let Some(block_area) = chunks.first().copied() else {
            return;
        };
        let input_area = Block::default().borders(Borders::ALL).inner(block_area);

        let tracker_area = Rect {
            y: input_area.y,
            height: 3,
            ..input_area
        };
        if let Some(dropdown) = self
            .tracker_selector
            .dropdown_info(tracker_area, f.area().height)
        {
            dropdown.render(f);
        }

        let mode_area = Rect {
            y: input_area.y.saturating_add(3),
            height: 3,
            ..input_area
        };
        if let Some(dropdown) = self.mode_selector.dropdown_info(mode_area, f.area().height) {
            dropdown.render(f);
        }
    }
}

impl TabInput for IntegrationsTab {
    fn ensure_input_focus(&mut self) {
        if self.focus_area == IntegrationsFocusArea::Config {
            crate::tabs::core::ensure_group_field_focused(&mut self.config_inputs);
        }
    }

    fn handle_focus_next(&mut self) {
        if self.is_running() {
            return;
        }
        self.focus_area = match self.focus_area {
            IntegrationsFocusArea::Tracker => {
                self.tracker_selector.blur();
                self.mode_selector.focus();
                IntegrationsFocusArea::Mode
            }
            IntegrationsFocusArea::Mode => {
                self.mode_selector.blur();
                self.config_inputs.focus(0);
                IntegrationsFocusArea::Config
            }
            IntegrationsFocusArea::Config => {
                self.config_inputs.blur();
                if self.current_mode == IntegrationsMode::Configure {
                    IntegrationsFocusArea::Results
                } else {
                    self.issue_inputs.focus(0);
                    IntegrationsFocusArea::Issue
                }
            }
            IntegrationsFocusArea::Issue => {
                self.issue_inputs.blur();
                IntegrationsFocusArea::Results
            }
            IntegrationsFocusArea::Results => {
                self.tracker_selector.focus();
                IntegrationsFocusArea::Tracker
            }
        };
    }

    fn handle_focus_prev(&mut self) {
        if self.is_running() {
            return;
        }
        self.focus_area = match self.focus_area {
            IntegrationsFocusArea::Tracker => {
                self.tracker_selector.blur();
                IntegrationsFocusArea::Results
            }
            IntegrationsFocusArea::Mode => {
                self.mode_selector.blur();
                self.tracker_selector.focus();
                IntegrationsFocusArea::Tracker
            }
            IntegrationsFocusArea::Config => {
                self.config_inputs.blur();
                self.mode_selector.focus();
                IntegrationsFocusArea::Mode
            }
            IntegrationsFocusArea::Issue => {
                self.issue_inputs.blur();
                self.config_inputs.focus(0);
                IntegrationsFocusArea::Config
            }
            IntegrationsFocusArea::Results => {
                if self.current_mode == IntegrationsMode::Configure {
                    self.config_inputs.focus(0);
                    IntegrationsFocusArea::Config
                } else {
                    self.issue_inputs.focus(0);
                    IntegrationsFocusArea::Issue
                }
            }
        };
    }

    fn handle_char(&mut self, c: char) {
        if !self.is_running() {
            if self.focus_area == IntegrationsFocusArea::Config {
                self.config_inputs.insert(c);
            } else if self.focus_area == IntegrationsFocusArea::Issue {
                self.issue_inputs.insert(c);
            }
        }
    }

    fn handle_backspace(&mut self) {
        if !self.is_running() {
            if self.focus_area == IntegrationsFocusArea::Config {
                self.config_inputs.backspace();
            } else if self.focus_area == IntegrationsFocusArea::Issue {
                self.issue_inputs.backspace();
            }
        }
    }

    fn handle_paste(&mut self, text: &str) {
        if !self.is_running() {
            if self.focus_area == IntegrationsFocusArea::Config {
                self.config_inputs.paste(text);
            } else if self.focus_area == IntegrationsFocusArea::Issue {
                self.issue_inputs.paste(text);
            }
        }
    }

    fn handle_copy(&mut self) -> Option<String> {
        if !self.is_running() {
            if self.focus_area == IntegrationsFocusArea::Config {
                self.config_inputs.get_focused_value()
            } else if self.focus_area == IntegrationsFocusArea::Issue {
                self.issue_inputs.get_focused_value()
            } else if self.focus_area == IntegrationsFocusArea::Results {
                Some(self.results_view.get_content())
            } else {
                None
            }
        } else {
            None
        }
    }

    fn handle_word_forward(&mut self) {
        if !self.is_running() {
            if self.focus_area == IntegrationsFocusArea::Config {
                self.config_inputs.move_word_forward();
            } else if self.focus_area == IntegrationsFocusArea::Issue {
                self.issue_inputs.move_word_forward();
            }
        }
    }

    fn handle_word_backward(&mut self) {
        if !self.is_running() {
            if self.focus_area == IntegrationsFocusArea::Config {
                self.config_inputs.move_word_backward();
            } else if self.focus_area == IntegrationsFocusArea::Issue {
                self.issue_inputs.move_word_backward();
            }
        }
    }

    fn handle_home(&mut self) {
        if !self.is_running() {
            if self.focus_area == IntegrationsFocusArea::Config {
                self.config_inputs.move_home();
            } else if self.focus_area == IntegrationsFocusArea::Issue {
                self.issue_inputs.move_home();
            } else if self.focus_area == IntegrationsFocusArea::Results {
                self.results_view.scroll_to_top();
            }
        }
    }

    fn handle_end(&mut self) {
        if !self.is_running() {
            if self.focus_area == IntegrationsFocusArea::Config {
                self.config_inputs.move_end();
            } else if self.focus_area == IntegrationsFocusArea::Issue {
                self.issue_inputs.move_end();
            } else if self.focus_area == IntegrationsFocusArea::Results {
                self.results_view.scroll_to_bottom();
            }
        }
    }

    fn handle_top(&mut self) {
        if self.is_running() {
            return;
        }
        match self.focus_area {
            IntegrationsFocusArea::Tracker => self.tracker_selector.blur(),
            IntegrationsFocusArea::Mode => self.mode_selector.blur(),
            IntegrationsFocusArea::Config => self.config_inputs.blur(),
            IntegrationsFocusArea::Issue => self.issue_inputs.blur(),
            IntegrationsFocusArea::Results => {}
        }
        self.focus_area = IntegrationsFocusArea::Tracker;
        self.tracker_selector.focus();
    }

    fn handle_bottom(&mut self) {
        if self.is_running() {
            return;
        }
        match self.focus_area {
            IntegrationsFocusArea::Tracker => self.tracker_selector.blur(),
            IntegrationsFocusArea::Mode => self.mode_selector.blur(),
            IntegrationsFocusArea::Config => self.config_inputs.blur(),
            IntegrationsFocusArea::Issue => self.issue_inputs.blur(),
            IntegrationsFocusArea::Results => {}
        }
        self.focus_area = IntegrationsFocusArea::Results;
    }

    fn handle_enter(&mut self) {
        if self.is_running() {
            self.stop();
            return;
        }
        match self.focus_area {
            IntegrationsFocusArea::Tracker => {
                let was_open = self.tracker_selector.is_open();
                self.tracker_selector.handle_enter();
                if !was_open {
                    return;
                }
                self.update_config_labels();
                return;
            }
            IntegrationsFocusArea::Mode => {
                let was_open = self.mode_selector.is_open();
                self.mode_selector.handle_enter();
                if !was_open {
                    return;
                }
                self.current_mode = match self.mode_selector.selected {
                    0 => IntegrationsMode::Configure,
                    1 => IntegrationsMode::CreateIssue,
                    _ => IntegrationsMode::SearchIssues,
                };
            }
            IntegrationsFocusArea::Config => {
                self.config_inputs.blur();
                return;
            }
            IntegrationsFocusArea::Issue => {
                self.issue_inputs.blur();
                return;
            }
            IntegrationsFocusArea::Results => {
                return;
            }
        }

        self.start();
    }

    fn handle_escape(&mut self) {
        if self.is_running() {
            self.stop();
            return;
        }
        self.tracker_selector.blur();
        self.mode_selector.blur();
        self.config_inputs.blur();
        self.issue_inputs.blur();
        self.focus_area = IntegrationsFocusArea::Tracker;
    }

    fn handle_up(&mut self) {
        if self.is_running() {
            return;
        }
        match self.focus_area {
            IntegrationsFocusArea::Tracker => self.tracker_selector.handle_up(),
            IntegrationsFocusArea::Mode => self.mode_selector.handle_up(),
            IntegrationsFocusArea::Config => self.config_inputs.focus_prev(),
            IntegrationsFocusArea::Issue => self.issue_inputs.focus_prev(),
            IntegrationsFocusArea::Results => self.results_view.scroll_up(1),
        }
    }

    fn handle_down(&mut self) {
        if self.is_running() {
            return;
        }
        match self.focus_area {
            IntegrationsFocusArea::Tracker => self.tracker_selector.handle_down(),
            IntegrationsFocusArea::Mode => self.mode_selector.handle_down(),
            IntegrationsFocusArea::Config => self.config_inputs.focus_next(),
            IntegrationsFocusArea::Issue => self.issue_inputs.focus_next(),
            IntegrationsFocusArea::Results => self.results_view.scroll_down(1),
        }
    }

    fn handle_left(&mut self) -> bool {
        if !self.is_running() {
            match self.focus_area {
                IntegrationsFocusArea::Config => self.config_inputs.move_left(),
                IntegrationsFocusArea::Issue => self.issue_inputs.move_left(),
                _ => false,
            }
        } else {
            false
        }
    }

    fn handle_right(&mut self) -> bool {
        if !self.is_running() {
            match self.focus_area {
                IntegrationsFocusArea::Config => self.config_inputs.move_right(),
                IntegrationsFocusArea::Issue => self.issue_inputs.move_right(),
                _ => false,
            }
        } else {
            false
        }
    }

    fn is_at_left_edge(&self) -> bool {
        match self.focus_area {
            IntegrationsFocusArea::Tracker => {
                self.tracker_selector.items.is_empty() || self.tracker_selector.selected == 0
            }
            IntegrationsFocusArea::Mode => {
                self.mode_selector.items.is_empty() || self.mode_selector.selected == 0
            }
            IntegrationsFocusArea::Config => self.config_inputs.is_at_left_edge(),
            IntegrationsFocusArea::Issue => self.issue_inputs.is_at_left_edge(),
            _ => true,
        }
    }

    fn is_at_right_edge(&self) -> bool {
        match self.focus_area {
            IntegrationsFocusArea::Tracker => {
                self.tracker_selector.items.is_empty()
                    || self.tracker_selector.selected
                        >= self.tracker_selector.items.len().saturating_sub(1)
            }
            IntegrationsFocusArea::Mode => {
                self.mode_selector.items.is_empty()
                    || self.mode_selector.selected
                        >= self.mode_selector.items.len().saturating_sub(1)
            }
            IntegrationsFocusArea::Config => self.config_inputs.is_at_right_edge(),
            IntegrationsFocusArea::Issue => self.issue_inputs.is_at_right_edge(),
            _ => true,
        }
    }

    fn is_input_focused(&self) -> bool {
        (self.focus_area == IntegrationsFocusArea::Tracker && self.tracker_selector.is_focused())
            || (self.focus_area == IntegrationsFocusArea::Mode && self.mode_selector.is_focused())
            || (self.focus_area == IntegrationsFocusArea::Config && self.config_inputs.is_focused())
            || (self.focus_area == IntegrationsFocusArea::Issue && self.issue_inputs.is_focused())
    }

    fn page_up(&mut self, page_size: usize) {
        if self.is_running() {
            return;
        }
        self.results_view.page_up(page_size);
    }

    fn page_down(&mut self, page_size: usize) {
        if self.is_running() {
            return;
        }
        self.results_view.page_down(page_size);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Draws the tab (including overlays) into an 80x24 buffer and returns it
    /// as text so the dropdown overlay can be asserted on.
    fn draw(tab: &IntegrationsTab) -> String {
        use ratatui::{backend::TestBackend, Terminal};

        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        terminal
            .draw(|f| {
                let area = f.area();
                tab.render(f, area, false);
                tab.render_overlays(f, area);
            })
            .unwrap();
        crate::test_utils::buffer_to_text(terminal.backend().buffer())
    }

    #[test]
    fn tracker_dropdown_is_drawn_when_expanded() {
        let mut tab = IntegrationsTab::new();
        // Default focus is Tracker; Enter opens the tracker dropdown.
        tab.handle_enter();
        assert!(tab.tracker_selector.is_open());

        // Anchor mirrors `render_overlays`: first configuration row.
        let input_area = Rect::new(1, 1, 78, 18);
        let info = tab
            .tracker_selector
            .dropdown_info(
                Rect {
                    y: input_area.y,
                    height: 3,
                    ..input_area
                },
                24,
            )
            .expect("expanded tracker selector must yield a dropdown");
        assert_eq!(info.area.y, input_area.y + 3);
        assert!(info
            .items
            .iter()
            .any(|(i, label, _)| *i == 1 && label == "GitHub"));

        // Only the expanded list shows the non-selected tracker values.
        let text = draw(&tab);
        assert!(
            text.contains("GitHub") && text.contains("GitLab"),
            "expanded tracker dropdown should be drawn"
        );
    }

    #[test]
    fn mode_dropdown_is_drawn_when_expanded() {
        let mut tab = IntegrationsTab::new();
        tab.handle_focus_next();
        assert_eq!(tab.focus_area, IntegrationsFocusArea::Mode);
        tab.handle_enter();
        assert!(tab.mode_selector.is_open());
        assert!(!tab.tracker_selector.is_open());

        // Anchor mirrors `render_overlays`: second configuration row.
        let input_area = Rect::new(1, 1, 78, 18);
        let info = tab
            .mode_selector
            .dropdown_info(
                Rect {
                    y: input_area.y + 3,
                    height: 3,
                    ..input_area
                },
                24,
            )
            .expect("expanded mode selector must yield a dropdown");
        assert_eq!(info.area.y, input_area.y + 6);
        assert!(info
            .items
            .iter()
            .any(|(i, label, _)| *i == 2 && label == "Search Issues"));

        let text = draw(&tab);
        assert!(
            text.contains("Create Issue") && text.contains("Search Issues"),
            "expanded mode dropdown should be drawn"
        );
    }
}
