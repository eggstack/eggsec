use crate::app::App;
use crate::app::InputMode;
use crate::app::OverlayType;
use crate::tabs::SettingsSection;
use crate::tabs::Tab;

/// A single action hint displayed in the status bar.
pub struct ActionHint {
    pub key: &'static str,
    pub label: &'static str,
}

/// Get context-aware action hints based on current app state.
///
/// Priority order:
/// 1. Overlay-specific hints
/// 2. Running task hints
/// 3. Insert-mode (input focused) hints
/// 4. Tab-specific normal-mode hints
pub fn get_action_hints(app: &App) -> Vec<ActionHint> {
    // Overlay hints come first: the overlay is what the user is looking at, and
    // it needs its own confirm/dismiss keys surfaced. Task hints used to win,
    // which hid "Esc: close" behind "C: stop" and, because Ctrl-C was also
    // swallowed by the overlay, advertised a key that did nothing.
    match app.topmost_overlay() {
        Some(OverlayType::PolicyConfirm) => return policy_confirm_hints(),
        Some(OverlayType::ConfirmPopup) => return confirm_popup_hints(),
        Some(OverlayType::CommandPalette) => return command_palette_hints(),
        Some(OverlayType::QuickSwitch) => return quick_switch_hints(),
        Some(OverlayType::Search) => return search_hints(),
        Some(OverlayType::PlatformDoctor) | Some(OverlayType::Help) => return help_hints(),
        Some(OverlayType::HttpOptions) => return http_options_hints(),
        None => {}
    }

    // Use has_active_task() which checks tab and channel liveness
    // (canonical task identity lives in the runtime session).
    if app.has_active_task() {
        return task_hints(app);
    }

    if app.mode == InputMode::Insert {
        return insert_mode_hints();
    }

    get_tab_hints(app)
}

fn task_hints(app: &App) -> Vec<ActionHint> {
    // These are Ctrl-modified bindings. Showing them bare ("C", "Z", "Y")
    // suggested a bare key that does nothing — bare `y` copies to clipboard.
    if app.is_paused() {
        vec![
            ActionHint {
                key: "Ctrl+C",
                label: "stop",
            },
            ActionHint {
                key: "Ctrl+Y",
                label: "resume",
            },
        ]
    } else {
        vec![
            ActionHint {
                key: "Ctrl+C",
                label: "stop",
            },
            ActionHint {
                key: "Ctrl+Z",
                label: "pause",
            },
        ]
    }
}

fn policy_confirm_hints() -> Vec<ActionHint> {
    vec![
        ActionHint {
            key: "Enter",
            label: "confirm",
        },
        ActionHint {
            key: "Esc",
            label: "cancel",
        },
    ]
}

fn confirm_popup_hints() -> Vec<ActionHint> {
    vec![
        ActionHint {
            key: "y",
            label: "yes",
        },
        ActionHint {
            key: "n",
            label: "no",
        },
    ]
}

fn command_palette_hints() -> Vec<ActionHint> {
    vec![
        ActionHint {
            key: "Enter",
            label: "run",
        },
        ActionHint {
            key: "↑↓/jk",
            label: "select",
        },
        ActionHint {
            key: "Esc",
            label: "close",
        },
    ]
}

fn quick_switch_hints() -> Vec<ActionHint> {
    vec![
        ActionHint {
            key: "Enter",
            label: "go",
        },
        ActionHint {
            key: "↑↓/jk",
            label: "select",
        },
        ActionHint {
            key: "Esc",
            label: "close",
        },
    ]
}

fn search_hints() -> Vec<ActionHint> {
    vec![
        ActionHint {
            key: "Enter",
            label: "search",
        },
        ActionHint {
            key: "Bksp",
            label: "edit",
        },
        ActionHint {
            key: "Esc",
            label: "close",
        },
    ]
}

fn help_hints() -> Vec<ActionHint> {
    vec![
        ActionHint {
            key: "Esc",
            label: "close",
        },
        ActionHint {
            key: "j/k",
            label: "scroll",
        },
        ActionHint {
            key: "g/G",
            label: "top/end",
        },
    ]
}

fn http_options_hints() -> Vec<ActionHint> {
    vec![ActionHint {
        key: "h",
        label: "close",
    }]
}

fn insert_mode_hints() -> Vec<ActionHint> {
    vec![
        ActionHint {
            key: "Esc",
            label: "normal",
        },
        ActionHint {
            key: "Tab",
            label: "next",
        },
        ActionHint {
            key: "Enter",
            label: "confirm",
        },
    ]
}

fn get_tab_hints(app: &App) -> Vec<ActionHint> {
    if app.has_any_tab_selector_open() {
        return selector_hints(app);
    }
    match app.current_tab {
        Tab::Settings => settings_hints(app),
        Tab::History => history_hints(),
        Tab::Dashboard => dashboard_hints(),
        _ => default_normal_hints(app),
    }
}

fn selector_hints(app: &App) -> Vec<ActionHint> {
    if app.current_tab == Tab::Settings
        && app.tabs.settings.current_section == SettingsSection::Theme
    {
        vec![
            ActionHint {
                key: "Enter",
                label: "apply",
            },
            ActionHint {
                key: "↑↓/jk",
                label: "preview",
            },
            ActionHint {
                key: "Esc",
                label: "cancel",
            },
        ]
    } else {
        vec![
            ActionHint {
                key: "Enter",
                label: "select",
            },
            ActionHint {
                key: "↑↓/jk",
                label: "navigate",
            },
            ActionHint {
                key: "Esc",
                label: "cancel",
            },
        ]
    }
}

fn settings_hints(app: &App) -> Vec<ActionHint> {
    let section = app.tabs.settings.current_section;

    match section {
        SettingsSection::Theme => {
            vec![
                ActionHint {
                    key: "r",
                    label: "reload",
                },
                ActionHint {
                    key: "Enter",
                    label: "themes",
                },
                ActionHint {
                    key: "Tab",
                    label: "next",
                },
            ]
        }
        _ => {
            vec![
                ActionHint {
                    key: "s",
                    label: "save",
                },
                ActionHint {
                    key: "r",
                    label: "reset",
                },
                ActionHint {
                    key: "Tab",
                    label: "next",
                },
            ]
        }
    }
}

fn history_hints() -> Vec<ActionHint> {
    vec![
        ActionHint {
            key: "↑↓",
            label: "nav",
        },
        ActionHint {
            key: "d",
            label: "delete",
        },
        ActionHint {
            key: "r",
            label: "clear",
        },
    ]
}

fn dashboard_hints() -> Vec<ActionHint> {
    vec![
        ActionHint {
            key: "Enter",
            label: "open",
        },
        ActionHint {
            key: "n/p",
            label: "tabs",
        },
    ]
}

fn default_normal_hints(app: &App) -> Vec<ActionHint> {
    let has_target = app
        .current_tab_target()
        .map(|t| !t.is_empty())
        .unwrap_or(false);

    if has_target {
        vec![
            ActionHint {
                key: "Enter",
                label: "run",
            },
            ActionHint {
                key: "n/p",
                label: "tabs",
            },
            ActionHint {
                key: "/",
                label: "search",
            },
        ]
    } else {
        vec![
            ActionHint {
                key: "Enter",
                label: "focus",
            },
            ActionHint {
                key: "n/p",
                label: "tabs",
            },
            ActionHint {
                key: "/",
                label: "search",
            },
        ]
    }
}

/// Format action hints into a compact string for the status bar.
/// E.g. "C:stop Z:pause" or "Enter:run n/p:tabs"
pub fn format_hints(hints: &[ActionHint]) -> String {
    hints
        .iter()
        .map(|h| format!("{}:{}", h.key, h.label))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{create_test_app, PendingAction};
    use crate::tabs::Tab;

    #[tokio::test]
    async fn task_running_hints() {
        let mut app = create_test_app();
        app.task_state.tab = Some(Tab::Recon);
        let hints = get_action_hints(&app);
        assert_eq!(hints.len(), 2);
        assert_eq!(hints[0].key, "Ctrl+C");
        assert_eq!(hints[0].label, "stop");
        assert_eq!(hints[1].key, "Ctrl+Z");
        assert_eq!(hints[1].label, "pause");
    }

    #[tokio::test]
    async fn task_paused_hints() {
        let mut app = create_test_app();
        app.task_state.tab = Some(Tab::Recon);
        app.task_state.paused = true;
        let hints = get_action_hints(&app);
        assert_eq!(hints.len(), 2);
        assert_eq!(hints[0].key, "Ctrl+C");
        assert_eq!(hints[0].label, "stop");
        assert_eq!(hints[1].key, "Ctrl+Y");
        assert_eq!(hints[1].label, "resume");
    }

    #[test]
    fn policy_confirm_overlay_hints() {
        use eggsec::config::{OperationDescriptor, OperationMode, OperationRisk, PolicyDecision};

        let mut app = create_test_app();
        let desc = OperationDescriptor::new(
            "fuzz".to_string(),
            OperationMode::StandardAssessment,
            OperationRisk::Intrusive,
            vec![eggsec::config::IntendedUse::WebAssessment],
            Some("https://example.com".to_string()),
            vec![],
            vec![],
            false,
            false,
            vec![],
        );
        let decision = PolicyDecision::denied(
            "fuzz",
            OperationMode::StandardAssessment,
            OperationRisk::Intrusive,
            vec![eggsec::config::IntendedUse::WebAssessment],
            "high risk",
        );
        app.request_policy_confirmation(desc, decision, None);
        let hints = get_action_hints(&app);
        assert_eq!(hints.len(), 2);
        assert_eq!(hints[0].key, "Enter");
        assert_eq!(hints[0].label, "confirm");
        assert_eq!(hints[1].key, "Esc");
        assert_eq!(hints[1].label, "cancel");
    }

    #[test]
    fn confirm_popup_overlay_hints() {
        let mut app = create_test_app();
        app.request_confirmation(PendingAction::ResetTab);
        let hints = get_action_hints(&app);
        assert_eq!(hints.len(), 2);
        assert_eq!(hints[0].key, "y");
        assert_eq!(hints[0].label, "yes");
        assert_eq!(hints[1].key, "n");
        assert_eq!(hints[1].label, "no");
    }

    #[test]
    fn command_palette_overlay_hints() {
        let mut app = create_test_app();
        app.toggle_command_palette();
        let hints = get_action_hints(&app);
        assert_eq!(hints.len(), 3);
        assert_eq!(hints[0].key, "Enter");
        assert_eq!(hints[1].key, "↑↓/jk");
        assert_eq!(hints[2].key, "Esc");
    }

    #[test]
    fn search_overlay_hints() {
        let mut app = create_test_app();
        app.overlay.show_search = true;
        let hints = get_action_hints(&app);
        assert_eq!(hints.len(), 3);
        assert_eq!(hints[0].key, "Enter");
        assert_eq!(hints[0].label, "search");
        assert_eq!(hints[1].key, "Bksp");
        assert_eq!(hints[2].key, "Esc");
    }

    #[test]
    fn help_overlay_hints() {
        let mut app = create_test_app();
        app.overlay.show_help = true;
        let hints = get_action_hints(&app);
        assert_eq!(hints.len(), 3);
        assert_eq!(hints[0].key, "Esc");
        assert_eq!(hints[0].label, "close");
        assert_eq!(hints[1].key, "j/k");
        assert_eq!(hints[1].label, "scroll");
        assert_eq!(hints[2].key, "g/G");
        assert_eq!(hints[2].label, "top/end");
    }

    #[test]
    fn insert_mode_hints() {
        let mut app = create_test_app();
        app.mode = InputMode::Insert;
        let hints = get_action_hints(&app);
        assert_eq!(hints.len(), 3);
        assert_eq!(hints[0].key, "Esc");
        assert_eq!(hints[0].label, "normal");
        assert_eq!(hints[1].key, "Tab");
        assert_eq!(hints[1].label, "next");
        assert_eq!(hints[2].key, "Enter");
        assert_eq!(hints[2].label, "confirm");
    }

    #[test]
    fn settings_tab_hints_non_theme_section() {
        let mut app = create_test_app();
        app.current_tab = Tab::Settings;
        app.tabs.settings.current_section = SettingsSection::Http;
        let hints = get_action_hints(&app);
        assert_eq!(hints.len(), 3);
        assert_eq!(hints[0].key, "s");
        assert_eq!(hints[0].label, "save");
        assert_eq!(hints[1].key, "r");
        assert_eq!(hints[1].label, "reset");
        assert_eq!(hints[2].key, "Tab");
        assert_eq!(hints[2].label, "next");
    }

    #[test]
    fn settings_tab_hints_theme_section() {
        let mut app = create_test_app();
        app.current_tab = Tab::Settings;
        app.tabs.settings.current_section = SettingsSection::Theme;
        let hints = get_action_hints(&app);
        assert_eq!(hints.len(), 3);
        assert_eq!(hints[0].key, "r");
        assert_eq!(hints[0].label, "reload");
        assert_eq!(hints[1].key, "Enter");
        assert_eq!(hints[1].label, "themes");
        assert_eq!(hints[2].key, "Tab");
        assert_eq!(hints[2].label, "next");
    }

    #[test]
    fn settings_tab_hints_theme_selector_open() {
        let mut app = create_test_app();
        app.current_tab = Tab::Settings;
        app.tabs.settings.current_section = SettingsSection::Theme;
        app.tabs.settings.theme_selector.open();
        let hints = get_action_hints(&app);
        assert_eq!(hints.len(), 3);
        assert_eq!(hints[0].key, "Enter");
        assert_eq!(hints[0].label, "apply");
        assert_eq!(hints[1].key, "↑↓/jk");
        assert_eq!(hints[1].label, "preview");
        assert_eq!(hints[2].key, "Esc");
        assert_eq!(hints[2].label, "cancel");
    }

    #[test]
    fn history_tab_hints() {
        let mut app = create_test_app();
        app.current_tab = Tab::History;
        let hints = get_action_hints(&app);
        assert_eq!(hints.len(), 3);
        assert_eq!(hints[0].key, "↑↓");
        assert_eq!(hints[0].label, "nav");
        assert_eq!(hints[1].key, "d");
        assert_eq!(hints[1].label, "delete");
        assert_eq!(hints[2].key, "r");
        assert_eq!(hints[2].label, "clear");
    }

    #[test]
    fn dashboard_tab_hints() {
        let mut app = create_test_app();
        app.current_tab = Tab::Dashboard;
        let hints = get_action_hints(&app);
        assert_eq!(hints.len(), 2);
        assert_eq!(hints[0].key, "Enter");
        assert_eq!(hints[0].label, "open");
        assert_eq!(hints[1].key, "n/p");
        assert_eq!(hints[1].label, "tabs");
    }

    #[test]
    fn recon_tab_default_hints_without_target() {
        let mut app = create_test_app();
        app.current_tab = Tab::Recon;
        let hints = get_action_hints(&app);
        assert_eq!(hints.len(), 3);
        assert_eq!(hints[0].key, "Enter");
        assert_eq!(hints[0].label, "focus");
    }

    #[test]
    fn format_hints_compact() {
        let hints = vec![
            ActionHint {
                key: "Ctrl+C",
                label: "stop",
            },
            ActionHint {
                key: "Ctrl+Z",
                label: "pause",
            },
        ];
        assert_eq!(format_hints(&hints), "Ctrl+C:stop Ctrl+Z:pause");
    }

    #[test]
    fn format_hints_empty() {
        let hints: Vec<ActionHint> = vec![];
        assert_eq!(format_hints(&hints), "");
    }

    #[test]
    fn overlay_overrides_tab_hints() {
        let mut app = create_test_app();
        app.current_tab = Tab::Settings;
        app.overlay.show_help = true;
        let hints = get_action_hints(&app);
        assert_eq!(hints[0].key, "Esc");
        assert_eq!(hints[0].label, "close");
    }

    #[tokio::test]
    async fn overlay_hints_win_over_task_hints() {
        // An open overlay is what the user is looking at, so its dismiss keys
        // must be surfaced even while a task runs. This used to assert the
        // opposite, which hid "Esc: close" behind "C: stop" — and since Ctrl-C
        // was also swallowed by the overlay, that advertised key did nothing.
        // Ctrl+C still reaches the global stop/quit binding from an overlay.
        let mut app = create_test_app();
        app.task_state.tab = Some(Tab::Recon);
        app.overlay.show_help = true;
        let hints = get_action_hints(&app);
        assert_eq!(hints[0].key, "Esc");
        assert_eq!(hints[0].label, "close");
    }

    #[tokio::test]
    async fn running_task_hints_shown_when_no_overlay() {
        let mut app = create_test_app();
        app.task_state.tab = Some(Tab::Recon);
        let hints = get_action_hints(&app);
        assert_eq!(hints[0].key, "Ctrl+C");
        assert_eq!(hints[0].label, "stop");
    }

    #[test]
    fn help_overlay_hints_use_implemented_actions() {
        let mut app = create_test_app();
        app.overlay.show_help = true;
        let hints = get_action_hints(&app);
        assert_eq!(hints.len(), 3);
        assert_eq!(hints[0].key, "Esc");
        assert_eq!(hints[0].label, "close");
        assert_eq!(hints[1].key, "j/k");
        assert_eq!(hints[1].label, "scroll");
        assert_eq!(hints[2].key, "g/G");
        assert_eq!(hints[2].label, "top/end");
    }
}
