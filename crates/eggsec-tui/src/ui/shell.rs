use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Modifier, Style},
    widgets::{Block, Borders, Paragraph, Tabs},
    Frame,
};

use crate::app::NotificationSeverity;
use crate::theme::Theme;
use crate::App;
use crate::InputMode;

use crate::tabs::{spec_for, TabRiskGroup};
use eggsec::config::EnforcementOutcome;
use eggsec::policy_bridge::resolver::ScopeResolution;

pub fn draw_tabs(f: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    use crate::tabs::{Tab, TabWindow};
    use ratatui::text::Line;

    let window = TabWindow::for_width(area.width, app.current_tab, app.tab_scroll_offset);

    // Phase 9: for very narrow tab bar (<60w or max_visible<=1), switch to compact breadcrumb mode
    // instead of full tab spans. Keeps navigation hint ^X for quick switch. Existing TabWindow
    // computation still used for offset/selected logic if needed later.
    if area.width < 60 || window.max_visible <= 1 {
        let idx = app.current_tab.visible_index().unwrap_or(0) + 1;
        let total = Tab::all().len();
        let title = app.current_tab.title();
        let text = format!("[{}/{}] {}  ^X quick", idx, total, title);
        let para = Paragraph::new(Line::from(text))
            .block(Block::default().borders(Borders::ALL).title("Eggsec"))
            .style(Style::default().fg(theme.colors.tab_active));
        f.render_widget(para, area);
        return;
    }

    let all_tabs: Vec<Line> = Tab::all().iter().map(|t| Line::from(t.title())).collect();
    let visible_titles: Vec<Line> = all_tabs[window.start..window.end].to_vec();

    let tabs = Tabs::new(visible_titles)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!("Eggsec{}  ^X tabs  Ctrl+P", window.range_text())),
        )
        .select(window.selected_visible)
        .style(Style::default().fg(theme.colors.tab_active))
        .highlight_style(
            Style::default()
                .fg(theme.colors.highlight)
                .add_modifier(Modifier::BOLD),
        );

    f.render_widget(tabs, area);
}

pub fn draw_breadcrumb(f: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    use ratatui::text::{Line, Span};

    let parts = app
        .current_tab
        .as_tab_render(app)
        .breadcrumb()
        .unwrap_or_else(|| app.current_tab.default_breadcrumb());

    let mut spans = vec![Span::styled(
        // A left rule anchors the breadcrumb. It is the only chrome on this row
        // (the breadcrumb area is one line tall, so it cannot take a border box
        // the way the tab bar above it does), and without it the trail reads as
        // loose text floating between two unrelated regions.
        "▌ ",
        Style::default().fg(theme.colors.accent),
    )];
    let total_parts = parts.len();

    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled(
                " > ",
                Style::default().fg(theme.colors.text_dim),
            ));
        }

        let is_last = i == total_parts - 1;
        let style = if is_last {
            Style::default()
                .fg(theme.colors.accent)
                .add_modifier(Modifier::BOLD)
        } else if i == 0 {
            Style::default()
                .fg(theme.colors.text)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.colors.primary)
        };

        spans.push(Span::styled(*part, style));
    }

    let paragraph = Paragraph::new(Line::from(spans)).style(Style::default().fg(theme.colors.text));

    f.render_widget(paragraph, area);
}

pub fn draw_content(f: &mut Frame, app: &App, area: Rect) {
    use crate::components::{is_tab_feature_available, render_feature_unavailable, required_feature_for_tab};
    use crate::tabs::TabRender;
    let insert_mode = app.mode == crate::InputMode::Insert;

    if !is_tab_feature_available(app.current_tab) {
        if let Some(feature) = required_feature_for_tab(app.current_tab) {
            render_feature_unavailable(f, area, app.current_tab.title(), feature);
            return;
        }
    }

    if app.current_tab == crate::tabs::Tab::History {
        let h = app.history.lock();
        h.render(f, area, insert_mode);
        h.render_overlays(f, area);
        return;
    }

    let tab_render = app.current_tab.as_tab_render(app);
    tab_render.render(f, area, insert_mode);
    tab_render.render_overlays(f, area);
}

/// The task strip's trailing key hints are duplicated by the help pane, so they
/// are dropped when the status field has to share its width with an outcome.
fn without_task_hints(summary: &str) -> &str {
    summary.split_once(" [").map_or(summary, |(head, _)| head)
}

/// Clips `text` to `max_chars`, marking the cut with an ellipsis.
fn clip_status(text: &str, max_chars: usize) -> String {
    let len = text.chars().count();
    if len <= max_chars {
        return text.to_string();
    }
    match max_chars {
        0 => String::new(),
        1 => "…".to_string(),
        _ => format!("{}…", text.chars().take(max_chars - 1).collect::<String>()),
    }
}

pub fn draw_status_bar(f: &mut Frame, app: &App, theme: &Theme, area: Rect) {
    use crate::app::action_hints::{format_hints, get_action_hints};

    let is_narrow = area.width < 100;
    let is_very_narrow = area.width < 60;

    // Notification precedence: an unexpired Error always wins; any other
    // unexpired notification is delivered next. A task strip never *replaces* a
    // pending outcome (that silently dropped every success/info/warning raised
    // while a scan ran), it is kept as the prefix and the notification is
    // appended, so live progress and the outcome are both readable.
    let notification = app
        .overlay
        .notification
        .as_ref()
        .filter(|notif| !notif.is_expired());
    let task_strip = if app.has_active_task() {
        app.task_status_summary().map(|summary| {
            let state = if app.is_paused() { "paused" } else { "running" };
            let color = theme
                .style_for_task_state(state)
                .fg
                .unwrap_or(theme.colors.status_running);
            (summary, color)
        })
    } else {
        None
    };
    let notification_color = |severity: NotificationSeverity| match severity {
        NotificationSeverity::Info => theme.colors.status_idle,
        NotificationSeverity::Success => theme.colors.success,
        NotificationSeverity::Warning => theme.colors.warning,
        NotificationSeverity::Error => theme.colors.error,
    };
    // The status field is the middle 50% of the bar (see the layout below); one
    // column goes to the leading space the paragraph is rendered with.
    let status_budget = usize::from(area.width / 2).saturating_sub(1);

    let (mut status_text, mut status_color) = match (notification, task_strip) {
        (Some(notif), _) if notif.severity == NotificationSeverity::Error => {
            (
                clip_status(&notif.message, status_budget),
                notification_color(notif.severity),
            )
        }
        (Some(notif), Some((summary, color))) => {
            // Progress first, outcome second: the task strip keeps the width it
            // needs for live progress and the message is clipped to what is
            // left, so neither the running task nor its outcome is pushed out
            // of the bar.
            let strip = without_task_hints(&summary);
            let room = status_budget.saturating_sub(strip.chars().count() + 3);
            (
                format!("{} | {}", strip, clip_status(&notif.message, room)),
                color,
            )
        }
        (Some(notif), None) => (
            clip_status(&notif.message, status_budget),
            notification_color(notif.severity),
        ),
        (None, Some((summary, color))) => (summary, color),
        (None, None) => get_normal_status(app, theme),
    };

    // Phase 5/6/9: compact handling on narrow (<100w). For active task, use shortened strip.
    // <60w: drop secs, keep only "Task: X [C]". Preflight compact for target tabs.
    // Low-priority drop first on <60w / <80w.
    let use_compact = is_narrow;
    let use_very_compact = is_very_narrow;
    if use_compact {
        if app.has_active_task() {
            if let Some(tab) = app.active_task_tab() {
                let name = tab.title();
                let state = if app.is_paused() { "P" } else { "R" };
                if use_very_compact {
                    // Phase 9: drop elapsed seconds on <60w, minimal hints.
                    status_text = format!("Task:{name} [{state}]");
                } else {
                    let secs = app.active_task_elapsed_secs().unwrap_or(0);
                    let short_hints = if app.is_paused() {
                        "[Y res]"
                    } else {
                        "[C stop Z pause]"
                    };
                    status_text = format!("Task:{name} {secs}s {state} {short_hints}");
                }
                let tstate = if app.is_paused() { "paused" } else { "running" };
                status_color = theme
                    .style_for_task_state(tstate)
                    .fg
                    .unwrap_or(theme.colors.status_running);
                // The compact strip stays authoritative for live progress; a
                // pending non-critical notification is appended within the
                // status field's budget so the outcome is still delivered.
                if let Some(notif) = notification {
                    let strip = without_task_hints(&status_text);
                    let room = status_budget.saturating_sub(strip.chars().count() + 3);
                    status_text = format!("{} | {}", strip, clip_status(&notif.message, room));
                }
            }
        } else if let Some(spec) = spec_for(app.current_tab) {
            if spec.operation.is_some() {
                let (c_text, c_color) = get_preflight_status(app, theme, true, use_very_compact);
                status_text = c_text;
                status_color = c_color;
            } else if status_text.chars().count() > 45 {
                status_text = format!("{}…", status_text.chars().take(42).collect::<String>());
            }
        }
    }

    let hints = get_action_hints(app);
    let help_text = if is_narrow {
        // On narrow terminals, show a compact version (fewer hints, shorter labels)
        let compact: Vec<_> = hints.iter().take(3).collect();
        compact
            .iter()
            .map(|h| format!("{}:{}", h.key, h.label))
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        format_hints(&hints)
    };

    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints(if is_narrow {
            [
                Constraint::Length(8),
                Constraint::Percentage(50),
                Constraint::Min(20),
            ]
        } else {
            [
                Constraint::Length(10),
                Constraint::Percentage(50),
                Constraint::Min(30),
            ]
        })
        .split(area);

    let mode_text = match app.mode {
        InputMode::Normal => "NOR",
        InputMode::Insert => "INS",
    };
    let mode_color = match app.mode {
        InputMode::Normal => theme.colors.mode_normal,
        InputMode::Insert => theme.colors.mode_insert,
    };
    let mode_indicator_widget = ratatui::widgets::Paragraph::new(format!(" {} ", mode_text)).style(
        Style::default()
            .fg(theme.colors.background)
            .bg(mode_color)
            .add_modifier(Modifier::BOLD),
    );
    f.render_widget(
        mode_indicator_widget,
        chunks.first().copied().unwrap_or(area),
    );

    let status_area = chunks.get(1).copied().unwrap_or(area);
    let status_max_chars = usize::from(status_area.width.saturating_sub(1));
    let status_display = clip_status(&status_text, status_max_chars);
    let status = ratatui::widgets::Paragraph::new(format!(" {status_display}"))
        .style(Style::default().fg(status_color));
    f.render_widget(status, status_area);

    let help = ratatui::widgets::Paragraph::new(help_text)
        .style(Style::default().fg(theme.colors.text_dim));
    f.render_widget(help, chunks.get(2).copied().unwrap_or(area));
}

pub fn get_tab_status(
    state: &crate::tabs::AppState,
    theme: &Theme,
) -> (String, ratatui::style::Color) {
    use crate::tabs::AppState;
    match state {
        AppState::Idle => (
            "Ready - Press Enter to start".to_string(),
            theme.colors.status_idle,
        ),
        AppState::Running => (
            "Running - Ctrl+C to stop".to_string(),
            theme.colors.status_running,
        ),
        AppState::Completed => ("Completed".to_string(), theme.colors.success),
        AppState::Error(e) => (e.to_string(), theme.colors.error),
    }
}

pub fn get_normal_status(app: &App, theme: &Theme) -> (String, ratatui::style::Color) {
    // Phase 6: if a task is globally active (even on another tab), surface the task strip
    // in the normal status path so UI indicates active task after nav away. Notif errors
    // still take precedence in draw_status_bar. Advisory only for visibility.
    if app.has_active_task() {
        if let Some(summary) = app.task_status_summary() {
            return (summary, theme.colors.status_running);
        }
    }
    // Phase 5: for tabs with declared operation (target-bearing), show persistent
    // manual-mode + scope provenance + risk + target preflight (advisory).
    // Uses TabSpec (risk_group/operation) + delegated descriptor via primary_target +
    // central EnforcementContext::evaluate for best-effort preview. Actual eval at launch.
    if let Some(spec) = spec_for(app.current_tab) {
        if spec.operation.is_some() {
            // Phase 9: pass very_narrow flag for further dropping on <60w
            let is_very = false; // caller context already handled in draw_status_bar path; normal path uses full
            return get_preflight_status(app, theme, false, is_very);
        }
    }
    match app.current_tab {
        crate::tabs::Tab::Settings => (
            "Press 's' to save settings, 'r' to reset".to_string(),
            theme.colors.status_idle,
        ),
        crate::tabs::Tab::History => (
            "↑↓ Navigate | 'd' Delete | 'r' Clear all".to_string(),
            theme.colors.status_idle,
        ),
        crate::tabs::Tab::Dashboard => (
            "Dashboard - View scan results overview".to_string(),
            theme.colors.status_idle,
        ),
        _ => {
            let state = app.current_tab.as_tab_state(app).state();
            let (base_text, base_color) = get_tab_status(&state, theme);
            if matches!(state, crate::tabs::AppState::Idle) {
                let posture = app.enforcement_state.status_string();
                (format!("{} | {}", base_text, posture), base_color)
            } else {
                (base_text, base_color)
            }
        }
    }
}

/// Best-effort preflight indicator (Phase 5). Advisory only; never blocks edits or nav.
/// Computes using current TabSpec + tab.primary_target (delegated) + EnforcementContext evaluate.
/// Scope match uses LoadedScope provenance + cheap Scope::is_target_allowed when target present.
fn get_preflight_status(
    app: &App,
    theme: &Theme,
    compact: bool,
    very_compact: bool,
) -> (String, ratatui::style::Color) {
    // Descriptor via the post-Phase4 delegation (spec + primary_target path in App).
    let desc_opt = app.build_current_operation_descriptor();

    let spec = match spec_for(app.current_tab) {
        Some(s) if s.operation.is_some() => s,
        _ => {
            // fallback
            let state = app.current_tab.as_tab_state(app).state();
            return get_tab_status(&state, theme);
        }
    };

    // Target comes from the delegated path (build_current... already uses spec + tab.primary_target()).
    // We extract from the descriptor (populated by tabs via primary_target) to avoid calling TabInput
    // method on TabState dyn. This keeps preflight advisory and consistent with Phase 4 delegation.
    let target = desc_opt
        .as_ref()
        .and_then(|d| d.target.clone())
        .unwrap_or_default();
    let target_short = if target.chars().count() > 28 {
        format!("{}…", target.chars().take(25).collect::<String>())
    } else {
        target.clone()
    };

    let risk_str = match spec.risk_group {
        TabRiskGroup::Passive => "passive",
        TabRiskGroup::SafeActive => "safe",
        TabRiskGroup::Intrusive => "intrusive",
        TabRiskGroup::Administrative => "admin",
    };
    let mode_str = app.enforcement_state.mode_label();
    let scope_str = app.enforcement_state.scope_label();
    let allow_rules = app.enforcement_state.allow_rule_count();
    let exclude_rules = app.enforcement_state.exclusion_rule_count();

    // Advisory only: run the real central evaluator (no side effects, same as launch path).
    let will = if let Some(ref desc) = desc_opt {
        match app.enforcement_state.enforcement().evaluate(desc) {
            EnforcementOutcome::Allow(_) => "run",
            EnforcementOutcome::Warn(_) => "warn",
            EnforcementOutcome::RequireConfirmation(_) => "confirm",
            EnforcementOutcome::Deny(_) => "deny",
        }
    } else {
        "run"
    };

    // Phase 10: use semantic policy outcome helper instead of ad-hoc success/warning/error
    let will_color = theme
        .style_for_policy_outcome(will)
        .fg
        .unwrap_or(theme.colors.text_dim);

    // For the common startup/empty-target case on safe tabs (e.g. default Recon in tests),
    // keep the status bar color as idle (preserves existing test expectations for get_normal_status).
    // Intrusive/admin/risky cases and explicit targets use the semantic will/risk color.
    let status_color = if will == "run" && target.trim().is_empty() {
        theme.colors.status_idle
    } else {
        will_color
    };

    // Scope match: provenance + (when target present) cheap rule check from LoadedScope's inner Scope.
    // This avoids duplicating enforcement/scope logic for the UI preview label.
    let scope_match = if target.trim().is_empty() {
        "no-tgt"
    } else {
        match app
            .enforcement_state
            .loaded_scope()
            .scope
            .is_target_allowed(target.as_str())
        {
            Ok(true) => {
                if compact {
                    "in"
                } else {
                    "in-scope"
                }
            }
            Ok(false) => {
                if compact {
                    "out"
                } else {
                    "out-of-scope"
                }
            }
            Err(_) => "?",
        }
    };

    if compact {
        // Concise for <100w (or <80 in help paths): drop long labels, keep essentials.
        // e.g. "manual|default|intrus|tgt(in)|confirm?"
        // Phase 9: on very_compact (<60w) drop "Mode:" / "Scope:" labels, shorten further, keep only essentials.
        let tpart = if !target_short.is_empty() {
            format!("{}({})", target_short, scope_match)
        } else {
            scope_match.to_string()
        };
        if very_compact {
            // Drop Mode/Scope long labels; keep risk + target+scope + will (minimal for <60w preflight).
            let txt = format!("{}|{}|{}|{}", risk_str, tpart, will, mode_str);
            (txt, status_color)
        } else {
            let rules_part = if allow_rules > 0 || exclude_rules > 0 {
                format!(" a:{}/e:{}", allow_rules, exclude_rules)
            } else {
                String::new()
            };
            let txt = format!(
                "{}|{}|{}|{}|{}{}",
                mode_str, scope_str, risk_str, tpart, will, rules_part
            );
            (txt, status_color)
        }
    } else {
        let will_hint = match will {
            "confirm" => "Enter: confirm required",
            "deny" => "deny (policy)",
            "warn" => "warn (proceed)",
            _ => "Enter: run",
        };
        let rules_part = if allow_rules > 0 || exclude_rules > 0 {
            format!(" | allow: {} | exclude: {}", allow_rules, exclude_rules)
        } else {
            String::new()
        };
        let txt = if target_short.is_empty() {
            format!(
                "Mode: {} | Scope: {} | Risk: {}{} | {}",
                mode_str, scope_str, risk_str, rules_part, will_hint
            )
        } else {
            format!(
                "Mode: {} | Scope: {} | Risk: {} | Target: {} ({}){} | {}",
                mode_str, scope_str, risk_str, target_short, scope_match, rules_part, will_hint
            )
        };
        (txt, status_color)
    }
}

pub fn get_help_text(app: &App, area: Rect) -> String {
    let is_narrow = area.width < 80;

    if app.overlay.pending_action.is_some() {
        return "[Enter] Confirm [Esc] Cancel".to_string();
    }

    if app
        .get_command_palette()
        .map(|p| p.visible)
        .unwrap_or(false)
    {
        return if is_narrow {
            "[Enter] Run [↑↓] Sel [Esc] Close".to_string()
        } else {
            "[Enter] Run [Up/Down] Select [Esc] Close".to_string()
        };
    }

    if app.overlay.show_search {
        return if is_narrow {
            "[Enter] Search [Bksp] Edit [Esc] Close".to_string()
        } else {
            "[Enter] Search [Backspace] Edit [Esc] Close".to_string()
        };
    }

    if app.overlay.show_help {
        return if is_narrow {
            "[Esc] Close | [j/k] Scroll".to_string()
        } else {
            "[Esc] Close Help | [j/k] Scroll [g/G] Top/End".to_string()
        };
    }

    match app.mode {
        InputMode::Normal => {
            // Phase 6: when global task active, make quit-block and task control hints prominent in help.
            // Status bar already carries the full task strip (tab/state/elapsed/hints); help reinforces
            // that q is blocked and surfaces the core task keys. Paused hints preserved/integrated.
            if app.has_active_task() {
                let pause_resume = if app.is_paused() {
                    if is_narrow {
                        " [Y res]"
                    } else {
                        " [Ctrl+Y] Resume"
                    }
                } else {
                    if is_narrow {
                        " [Z pause]"
                    } else {
                        " [Ctrl+Z] Pause"
                    }
                };
                if is_narrow {
                    format!("[C stop] Task active [q] blocked{pause_resume}")
                } else {
                    format!("[Ctrl+C] Stop task | q blocked while task active{pause_resume}")
                }
            } else if is_narrow {
                format!(
                    "[n/p] Tabs [hjkl] Move [/] Search [^X] Quick{} [q] Quit",
                    if app.is_paused() { " [P]" } else { "" }
                )
            } else {
                format!(
                    "[n/p] Tabs [hjkl] Move [/] Search [Ctrl+X] Quick Switch [Space] Help [q] Quit{}",
                    if app.is_paused() { " [Ctrl+Y] Resume" } else { "" }
                )
            }
        }
        InputMode::Insert => {
            if is_narrow {
                "[Esc] Normal [Tab] Next [Arw] Move [^V] Paste".to_string()
            } else {
                "[Esc] Normal Mode | [Tab/S-Tab] Focus | [Arrows] Move | [Ctrl+V] Paste".to_string()
            }
        }
    }
}

/// Phase 9: very small terminal guard. Below this we render a clear fallback message
/// instead of attempting normal layout (prevents garbled UI). 80x24 good, 60x20 usable,
/// terminals <45 cols or <12 rows trigger fallback (tuned to cover "very small" per plan e.g. ~40x10
/// and the dedicated render test at 40x12; 60x20 must remain usable and not hit this).
/// Policy confirms are still rendered (clamped) even in this path for readability.
pub fn is_terminal_too_small(area: Rect) -> bool {
    area.width < 45 || area.height < 12
}

#[cfg(test)]
mod tests {
    use crate::app::confirmation::PendingPolicyConfirmation;
    use crate::app::create_test_app;
    use crate::help::{CommandPalette, CommandPaletteResult};
    use crate::tabs::{SettingsSection, Tab};
    use crate::test_utils::buffer_to_text;
    use crate::ui::draw;
    use eggsec::config::{
        IntendedUse, OperationDescriptor, OperationMode, OperationRisk, PolicyDecision,
    };
    use ratatui::layout::Rect;
    use ratatui::{backend::TestBackend, Terminal};
    use std::sync::Arc;

    use super::draw_status_bar;
    use super::{clip_status, draw_breadcrumb, without_task_hints};
    use crate::App;

    #[test]
    fn test_render_80x24_layout_has_tab_bar_status_bar_content() {
        let mut app = create_test_app();
        app.current_tab = Tab::Recon;
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(f, &mut app)).unwrap();

        let text = buffer_to_text(terminal.backend().buffer());
        // Tab bar visible (contains "Eggsec" or tab title)
        assert!(
            text.contains("Eggsec") || text.contains("Recon"),
            "80x24 should render tab bar with title"
        );
        // Status bar visible (contains mode indicator)
        assert!(
            text.contains("NOR") || text.contains("INS"),
            "80x24 should render status bar mode indicator"
        );
        // Content area present (has non-space content)
        let buf = terminal.backend().buffer();
        let has_content = buf.content.iter().any(|cell| !cell.symbol().is_empty());
        assert!(has_content, "80x24 should have content in the content area");
    }

    #[test]
    fn test_render_narrow_40x20_shows_too_small_fallback() {
        let mut app = create_test_app();
        let backend = TestBackend::new(40, 20);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(f, &mut app)).unwrap();

        let text = buffer_to_text(terminal.backend().buffer());
        assert!(
            text.contains("Terminal too small") || text.contains("Resize to at least 60x20"),
            "40x20 must show terminal too small fallback"
        );
    }

    #[test]
    fn test_render_settings_theme_section_visible() {
        let mut app = create_test_app();
        app.current_tab = Tab::Settings;
        app.tabs.settings.current_section = SettingsSection::Theme;

        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(f, &mut app)).unwrap();

        let text = buffer_to_text(terminal.backend().buffer());
        // Theme section title visible
        assert!(
            text.contains("Theme Settings"),
            "Settings Theme section should render 'Theme Settings' title"
        );
        // Theme nav item visible
        assert!(
            text.contains("Theme"),
            "Settings nav should show Theme option"
        );
    }

    #[test]
    fn test_render_policy_confirm_overlay() {
        let mut app = create_test_app();
        let desc = OperationDescriptor::new(
            "port-scan".to_string(),
            OperationMode::StandardAssessment,
            OperationRisk::Intrusive,
            vec![IntendedUse::WebAssessment],
            Some("192.168.1.0/24".to_string()),
            vec![],
            vec![],
            false,
            false,
            vec![],
        );
        let decision = PolicyDecision::allowed(
            "port-scan",
            OperationMode::StandardAssessment,
            OperationRisk::Intrusive,
            vec![IntendedUse::WebAssessment],
        );
        app.overlay.pending_policy = Some(PendingPolicyConfirmation {
            descriptor: desc,
            decision,
            required_classes: vec![],
            reason_input: String::new(),
            captured_request: None,
            cli_flags: vec![],
            scroll_offset: 0,
        });

        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(f, &mut app)).unwrap();

        let text = buffer_to_text(terminal.backend().buffer());
        // Popup visible with operation details
        assert!(
            text.contains("Policy Confirmation") || text.contains("port-scan"),
            "Policy confirm popup should show operation or title"
        );
        // Confirm/cancel buttons visible
        assert!(
            text.contains("Proceed") || text.contains("Cancel") || text.contains("Enter"),
            "Policy confirm should show action buttons"
        );
    }

    #[test]
    fn test_render_quick_switch_no_matches() {
        let mut app = create_test_app();
        app.quick_switch.visible = true;
        app.quick_switch.query = "zzzzzzz_nonexistent_tab_xyz".to_string();

        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(f, &mut app)).unwrap();

        let text = buffer_to_text(terminal.backend().buffer());
        // Quick switch popup visible
        assert!(
            text.contains("Tab Search") || text.contains("Filter"),
            "Quick switch popup should be visible"
        );
        // No matches message
        assert!(
            text.contains("No matching tabs") || text.contains("0/0"),
            "Should show no matches for nonexistent query"
        );
    }

    #[test]
    fn test_render_command_palette_disabled_entry() {
        let mut app = create_test_app();
        let entries = Arc::new(vec![
            CommandPaletteResult {
                command: "run-scan".to_string(),
                description: "Start a security scan".to_string(),
                category: "Scanning".to_string(),
                shortcut: None,
            },
            CommandPaletteResult {
                command: "run-stress".to_string(),
                description: "[requires --allow-stress] Stress test target".to_string(),
                category: "Testing".to_string(),
                shortcut: None,
            },
        ]);
        app.command_palette = Some(CommandPalette::new(entries));
        app.command_palette.as_mut().unwrap().visible = true;
        app.command_palette.as_mut().unwrap().selected_index = 1;

        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(f, &mut app)).unwrap();

        let text = buffer_to_text(terminal.backend().buffer());
        // Command palette visible
        assert!(
            text.contains("Command palette"),
            "Command palette should render its title"
        );
        // Both entries visible
        assert!(
            text.contains("run-scan"),
            "First command entry should be visible"
        );
        assert!(
            text.contains("run-stress") || text.contains("stress"),
            "Disabled/greyed command entry should be visible"
        );
        // Query field visible
        assert!(
            text.contains("Query:"),
            "Query field should be visible in command palette"
        );
    }

    #[test]
    fn test_render_80x24_no_garbled_output() {
        let mut app = create_test_app();
        app.current_tab = Tab::Fuzz;
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(f, &mut app)).unwrap();

        let buf = terminal.backend().buffer();
        // Verify buffer dimensions match
        assert_eq!(buf.area.width, 80);
        assert_eq!(buf.area.height, 24);
        // Verify not all spaces (garbled check)
        let space_count = buf.content.iter().filter(|c| c.symbol() == " ").count();
        let total = buf.content.len();
        assert!(
            space_count < total,
            "80x24 buffer should not be all spaces (garbled output check)"
        );
        // Verify no null/unexpected characters in rendered output
        for cell in &buf.content {
            let sym = cell.symbol();
            assert!(
                sym.is_empty() || sym.chars().all(|c| !c.is_control()),
                "Buffer should not contain control characters"
            );
        }
    }

    #[test]
    fn breadcrumb_is_anchored_and_shows_the_tab_trail() {
        let mut app = create_test_app();
        app.current_tab = Tab::Fuzz;
        let theme = app.theme_manager.current().clone();
        let backend = TestBackend::new(100, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal
            .draw(|f| {
                let area = Rect::new(0, 0, 100, 1);
                draw_breadcrumb(f, &app, &theme, area);
            })
            .unwrap();

        let text = buffer_to_text(terminal.backend().buffer());
        // The left rule anchors the trail: the breadcrumb row is one line tall
        // and cannot take a border box, so without it the trail reads as loose
        // text floating between the tab bar and the content area.
        assert!(
            text.contains('▌'),
            "breadcrumb should render a left rule, got {text:?}"
        );
        assert!(
            text.contains("Fuzz"),
            "breadcrumb should name the current tab, got {text:?}"
        );
    }

    /// Status-bar text for `app` rendered at `width` x 24.
    fn status_bar_text(app: &App, width: u16) -> String {
        let theme = app.theme_manager.current().clone();
        let backend = TestBackend::new(width, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal
            .draw(|f| {
                let area = Rect::new(0, 23, width, 1);
                draw_status_bar(f, app, &theme, area);
            })
            .unwrap();
        buffer_to_text(terminal.backend().buffer())
    }

    fn app_with_running_task() -> crate::App {
        let mut app = create_test_app();
        app.task_state.tab = Some(Tab::ScanPorts);
        app.task_state.progress_rx = Some(tokio::sync::mpsc::channel::<(u64, u64)>(1).1);
        app
    }

    #[test]
    fn test_status_bar_shows_success_notification_while_task_runs() {
        let mut app = app_with_running_task();
        app.overlay.notification = Some(crate::app::Notification::new(
            "Export done".to_string(),
            crate::app::NotificationSeverity::Success,
        ));

        let text = status_bar_text(&app, 120);
        assert!(
            text.contains("Task:") && text.contains("running"),
            "the task strip must stay visible, got:\n{}",
            text
        );
        assert!(
            text.contains("Export done"),
            "a success notification must not be dropped while a task runs, got:\n{}",
            text
        );
    }

    #[test]
    fn test_status_bar_clips_notification_to_the_status_field() {
        let mut app = app_with_running_task();
        // Longer than the status field: the strip keeps its width, the message is
        // marked as clipped instead of pushing the progress out of the bar.
        app.overlay.notification = Some(crate::app::Notification::new(
            "Exported to: ./exports/port_scan_results.json".to_string(),
            crate::app::NotificationSeverity::Success,
        ));

        let text = status_bar_text(&app, 120);
        assert!(
            text.contains("Task:"),
            "progress must survive, got:\n{}",
            text
        );
        assert!(
            text.contains('…'),
            "a clipped outcome must be marked, got:\n{}",
            text
        );
        assert!(
            !text.contains("[Ctrl-C stop]"),
            "the duplicated key hints must yield their width to the outcome, got:\n{}",
            text
        );
    }

    #[test]
    fn test_status_bar_shows_warning_notification_while_task_runs_narrow() {
        let mut app = app_with_running_task();
        app.overlay.notification = Some(crate::app::Notification::new(
            "Export done".to_string(),
            crate::app::NotificationSeverity::Warning,
        ));

        // 80 columns is below the compact threshold, where the task strip is
        // rebuilt from scratch; the outcome must still be delivered with it.
        let text = status_bar_text(&app, 80);
        assert!(
            text.contains("Task:"),
            "progress must stay visible on a narrow bar, got:\n{}",
            text
        );
        assert!(
            text.contains("Export done"),
            "a warning must not be dropped on a narrow bar, got:\n{}",
            text
        );
    }

    #[test]
    fn test_status_bar_error_notification_still_overrides_task_strip() {
        let mut app = app_with_running_task();
        app.overlay.notification = Some(crate::app::Notification::new(
            "Export failed: disk full".to_string(),
            crate::app::NotificationSeverity::Error,
        ));

        let text = status_bar_text(&app, 200);
        assert!(
            text.contains("Export failed: disk full"),
            "an error notification keeps precedence over the task strip, got:\n{}",
            text
        );
    }

    #[test]
    fn test_status_bar_expired_notification_falls_back_to_task_strip() {
        let mut app = app_with_running_task();
        let mut notif = crate::app::Notification::new(
            "Exported to: stale".to_string(),
            crate::app::NotificationSeverity::Success,
        );
        // Age the notification past its timeout instead of sleeping.
        notif.created_at = std::time::Instant::now() - std::time::Duration::from_secs(600);
        app.overlay.notification = Some(notif);

        let text = status_bar_text(&app, 200);
        assert!(
            text.contains("Task:"),
            "an expired notification must not displace the task strip, got:\n{}",
            text
        );
        assert!(
            !text.contains("stale"),
            "an expired notification must not be shown, got:\n{}",
            text
        );
    }

    #[test]
    fn test_status_bar_shows_notification_when_no_task_runs() {
        let mut app = create_test_app();
        app.overlay.notification = Some(crate::app::Notification::new(
            "Exported to: ./exports/recon_results.json".to_string(),
            crate::app::NotificationSeverity::Success,
        ));

        let text = status_bar_text(&app, 200);
        assert!(
            text.contains("Exported to: ./exports/recon_results.json"),
            "an idle task strip is replaced by the notification, got:\n{}",
            text
        );
    }

    #[test]
    fn test_without_task_hints_drops_only_the_trailing_hints() {
        assert_eq!(
            without_task_hints("Task: Scan Ports (running) [Ctrl-C stop] [Ctrl-Z pause]"),
            "Task: Scan Ports (running)"
        );
        assert_eq!(
            without_task_hints("Task: Scan Ports (running)"),
            "Task: Scan Ports (running)"
        );
    }

    #[test]
    fn test_clip_status_marks_the_cut() {
        assert_eq!(clip_status("abcdef", 10), "abcdef");
        assert_eq!(clip_status("abcdef", 6), "abcdef");
        assert_eq!(clip_status("abcdef", 4), "abc…");
        assert_eq!(clip_status("abcdef", 1), "…");
        assert_eq!(clip_status("abcdef", 0), "");
    }
}
