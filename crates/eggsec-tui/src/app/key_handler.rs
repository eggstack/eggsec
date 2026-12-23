use crossterm::event::{KeyCode, KeyModifiers};

use super::App;
use super::InputMode;
use super::OverlayController;
use super::UiAction;
use crate::app::overlay::is_ctrl_c;
use crate::tabs::SettingsSection;
use crate::tabs::Tab;

// Phase 1 (tui-architecture-usability-pass.md): KeyHandler now decodes to UiAction
// and delegates mutation to App::apply_action / apply_actions. The public
// handle_key_event signature and all observable behavior for callers are
// unchanged. Existing key-handler tests (lines ~747-875) continue to exercise
// the public path and must pass without modification to their expectations.
// The transient pending_key field remains decode state (1-char lookahead for "gg").
//
// Phase 2: Overlay routing and per-overlay input rules moved to app/overlay.rs
// (OverlayController). decode_topmost_overlay now delegates entirely to it.
// Non-overlay decode (global, normal, insert, gg pending) stays in KeyHandler.

pub struct KeyHandler;

impl KeyHandler {
    pub fn new() -> Self {
        Self
    }

    /// Public entry point. Signature and observable behavior for callers
    /// (runner, tests, etc.) are unchanged.
    ///
    /// Internally this is now a thin compatibility wrapper:
    ///   1. Handle the 1-char pending_key lookahead (gg) with early return
    ///      that skips the unconditional needs_redraw=true (exact historical
    ///      behavior for that path).
    ///   2. Set needs_redraw=true (standard path).
    ///   3. Call pure-ish decode_* methods that return UiAction(s) instead of
    ///      mutating App directly.
    ///   4. Apply the decoded actions via App::apply_action / apply_actions
    ///      (the single mutation point for key-driven UI).
    ///   5. If no handler produced actions, clear needs_redraw (exact
    ///      historical "unhandled key" behavior).
    ///
    /// Phase 1 note: KeyHandler no longer directly performs most business
    /// mutations (setting should_quit, spawning tasks, poking overlay fields,
    /// calling dispatcher methods for navigation, creating notifications for
    /// bookmark/cycle, etc.). Those now live in App::apply_action.
    pub fn handle_key_event(&mut self, app: &mut App, key: &crossterm::event::KeyEvent) {
        // Transient decode state machine for "gg" (pending_key) is still
        // observed here for the early-return path that historically skipped
        // the needs_redraw=true line. We use apply_action even for this path
        // so that MoveTop is routed through the central apply point.
        if let Some(pending) = app.pending_key.take() {
            match (key.modifiers, key.code, pending) {
                (_, KeyCode::Char('g'), KeyCode::Char('g')) if app.mode == InputMode::Normal => {
                    app.apply_action(UiAction::MoveTop);
                    return;
                }
                _ => {}
            }
        }

        app.needs_redraw = true;

        let actions = self.decode_topmost_overlay(app, key);
        if !actions.is_empty() {
            app.apply_actions(actions);
            return;
        }

        let actions = self.decode_global_shortcuts(app, key);
        if !actions.is_empty() {
            app.apply_actions(actions);
            return;
        }

        let actions = self.decode_mode_specific_input(app, key);
        if !actions.is_empty() {
            app.apply_actions(actions);
            return;
        }

        app.needs_redraw = false;
    }

    /// Decode entry point (pub(crate) so tests can directly assert decode
    /// results without going through apply, per the Phase 1 test guidance).
    /// Manages the transient pending_key field on App (decode state only).
    #[allow(dead_code)] // only used in #[cfg(test)] decode tests
    pub(crate) fn decode_key_event(
        &self,
        app: &mut App,
        key: &crossterm::event::KeyEvent,
    ) -> Vec<UiAction> {
        // Replicate the pending gg block so that a direct call to decode
        // observes the same state machine as the public path.
        if let Some(pending) = app.pending_key.take() {
            match (key.modifiers, key.code, pending) {
                (_, KeyCode::Char('g'), KeyCode::Char('g')) if app.mode == InputMode::Normal => {
                    return vec![UiAction::MoveTop];
                }
                _ => {}
            }
        }

        let mut actions = self.decode_topmost_overlay(app, key);
        if !actions.is_empty() {
            return actions;
        }

        actions = self.decode_global_shortcuts(app, key);
        if !actions.is_empty() {
            return actions;
        }

        actions = self.decode_mode_specific_input(app, key);
        if !actions.is_empty() {
            return actions;
        }

        vec![]
    }

    fn decode_global_shortcuts(
        &self,
        app: &App,
        key: &crossterm::event::KeyEvent,
    ) -> Vec<UiAction> {
        // Note: decode receives &App (read-only view). Side effects (clipboard,
        // pending_key clear, notifications) are performed in apply_action.
        // We still read has_active_task, is_paused, topmost etc. for guards.
        match (key.modifiers, key.code) {
            (KeyModifiers::CONTROL, KeyCode::Char('c')) => {
                if app.has_active_task() {
                    vec![UiAction::StopActiveTask {
                        message: "Interrupted by user".to_string(),
                    }]
                } else {
                    vec![UiAction::Quit]
                }
            }
            (KeyModifiers::CONTROL, KeyCode::Char('x')) => {
                if !app.has_active_task() {
                    // pending_key clear is handled by the caller path in handle_key_event
                    // before decode is reached for the non-gg case; we just emit the toggle.
                    vec![UiAction::ToggleQuickSwitch]
                } else {
                    vec![]
                }
            }
            (KeyModifiers::CONTROL, KeyCode::Char('u')) => vec![UiAction::PageUp],
            (KeyModifiers::CONTROL, KeyCode::Char('d')) => vec![UiAction::PageDown],
            (KeyModifiers::NONE, KeyCode::PageUp) => vec![UiAction::PageUp],
            (KeyModifiers::NONE, KeyCode::PageDown) => vec![UiAction::PageDown],
            (KeyModifiers::NONE, KeyCode::Home) => vec![UiAction::Home],
            (KeyModifiers::NONE, KeyCode::End) => vec![UiAction::End],
            (KeyModifiers::NONE, KeyCode::Up) => vec![UiAction::MoveUp],
            (KeyModifiers::NONE, KeyCode::Down) => vec![UiAction::MoveDown],
            (KeyModifiers::NONE, KeyCode::Left) => vec![UiAction::MoveLeft],
            (KeyModifiers::NONE, KeyCode::Right) => vec![UiAction::MoveRight],
            (KeyModifiers::NONE, KeyCode::Esc) => vec![UiAction::Escape],
            (KeyModifiers::CONTROL, KeyCode::Char('/')) => vec![UiAction::ToggleHelp],
            (KeyModifiers::CONTROL, KeyCode::Char('p')) => vec![UiAction::ToggleCommandPalette],
            (KeyModifiers::CONTROL, KeyCode::Char('f')) => {
                // Ctrl-F is special: when search visible it performs, else opens global search.
                // We emit the high-level intent; apply (or a small helper) will decide.
                // For simplicity and to preserve exact behavior we emit a composite
                // that apply_action will interpret via the existing handle_ctrl_f logic
                // by delegating to the old path for now, or we synthesize the right action.
                // Because the old handle_ctrl_f looked at overlay state, we do the same
                // read-only check here and emit the appropriate action(s).
                if app.is_search_visible() {
                    vec![UiAction::SearchPerform]
                } else {
                    vec![UiAction::ToggleSearch { global: true }]
                }
            }
            (KeyModifiers::CONTROL, KeyCode::Char('z')) => {
                // Only meaningful while a task is running. Pausing at idle would
                // leave `paused` set, and `update()` returns before draining the
                // progress/result channels whenever it is set — so the *next* task
                // would never render output and the tab would look wedged.
                if app.has_active_task() {
                    vec![UiAction::TogglePause]
                } else {
                    vec![]
                }
            }
            (KeyModifiers::CONTROL, KeyCode::Char('t')) => vec![UiAction::ToggleTheme],
            (KeyModifiers::CONTROL, KeyCode::Char('g')) => {
                vec![UiAction::ToggleEnforcementPosture]
            }
            (KeyModifiers::CONTROL, KeyCode::Char('v')) => {
                if !app.has_active_task() {
                    // Return RequestPaste so apply does the Clipboard::get + dispatch.
                    vec![UiAction::RequestPaste]
                } else {
                    vec![]
                }
            }
            (KeyModifiers::CONTROL, KeyCode::Char('y')) => {
                if app.is_paused() {
                    vec![UiAction::Resume]
                } else {
                    vec![UiAction::RequestCopy]
                }
            }
            (KeyModifiers::NONE, KeyCode::Tab) => vec![UiAction::FocusNext],
            (KeyModifiers::SHIFT, KeyCode::BackTab) => vec![UiAction::FocusPrev],
            (KeyModifiers::NONE, KeyCode::Enter) => vec![UiAction::Enter],
            _ => vec![],
        }
    }

    fn decode_mode_specific_input(
        &self,
        app: &App,
        key: &crossterm::event::KeyEvent,
    ) -> Vec<UiAction> {
        match app.mode {
            InputMode::Normal => self.decode_normal_mode_input(app, key),
            InputMode::Insert => self.decode_insert_mode_input(app, key),
        }
    }

    fn decode_normal_mode_input(
        &self,
        app: &App,
        key: &crossterm::event::KeyEvent,
    ) -> Vec<UiAction> {
        // Block normal-mode shortcuts when an embedded selector is open.
        // Selectors are not overlays (topmost_overlay returns None), so without
        // this guard, keys like q, r, s, n, p, h/j/k/l, 1-9, etc. all fire
        // their normal actions while the user is navigating a selector dropdown.
        // Navigation keys (Up/Down/Enter/Esc/arrows) are handled by global
        // shortcuts before we get here, so they still work in the selector.
        // j/k are intentionally passed through for Vim-style selector navigation.
        if app.has_any_tab_selector_open() {
            return match (key.modifiers, key.code) {
                (KeyModifiers::NONE, KeyCode::Char('j')) => vec![UiAction::MoveDown],
                (KeyModifiers::NONE, KeyCode::Char('k')) => vec![UiAction::MoveUp],
                _ => vec![UiAction::Noop],
            };
        }

        match (key.modifiers, key.code) {
            (KeyModifiers::NONE, KeyCode::Char('i')) => vec![UiAction::EnterInsertMode],
            (KeyModifiers::NONE, KeyCode::Char('q')) => {
                // q only quits when no active task (exact historical guard)
                if !app.has_active_task() {
                    vec![UiAction::Quit]
                } else {
                    vec![]
                }
            }
            (KeyModifiers::NONE, KeyCode::Char(' ')) => vec![UiAction::ToggleHelp],
            (KeyModifiers::NONE, KeyCode::Char('y')) => vec![UiAction::RequestCopy],
            (KeyModifiers::CONTROL, KeyCode::Char('b')) => {
                vec![UiAction::ToggleBookmark(app.current_tab)]
            }
            (KeyModifiers::NONE, KeyCode::Char('h')) => vec![UiAction::MoveLeft],
            (KeyModifiers::NONE, KeyCode::Char('j')) => vec![UiAction::MoveDown],
            (KeyModifiers::NONE, KeyCode::Char('k')) => vec![UiAction::MoveUp],
            (KeyModifiers::NONE, KeyCode::Char('l')) => vec![UiAction::MoveRight],

            (KeyModifiers::NONE, KeyCode::Char('G')) => vec![UiAction::MoveBottom],
            (KeyModifiers::NONE, KeyCode::Char('g')) => vec![UiAction::BeginGgSequence],
            (KeyModifiers::NONE, KeyCode::Char('w')) => vec![UiAction::MoveWordForward],
            (KeyModifiers::NONE, KeyCode::Char('b')) => vec![UiAction::MoveWordBackward],
            (KeyModifiers::SHIFT, KeyCode::Char('B')) => vec![UiAction::MoveWordBackward],
            #[cfg(feature = "wireless")]
            (KeyModifiers::NONE, KeyCode::Char('n'))
                if app.current_tab == Tab::Wireless
                    && app.mode != crate::app::input::InputMode::Insert
                    && !app.has_active_task()
                    && app.tabs.wireless.surface
                        == crate::tabs::wireless::WirelessSurface::LocalLab =>
            {
                vec![UiAction::InputChar('n')]
            }
            (KeyModifiers::NONE, KeyCode::Char('n')) => vec![UiAction::NextTab],
            (KeyModifiers::NONE, KeyCode::Char('N')) => vec![UiAction::PrevTab],
            #[cfg(feature = "wireless")]
            (KeyModifiers::NONE, KeyCode::Char('p'))
                if matches!(app.current_tab, Tab::Wireless | Tab::Ble)
                    && !app.has_active_task() =>
            {
                vec![UiAction::OpenPacketCaptureHandoff]
            }
            #[cfg(feature = "wireless")]
            (KeyModifiers::NONE, KeyCode::Char('f'))
                if app.current_tab == Tab::Wireless
                    && app.mode != crate::app::input::InputMode::Insert
                    && !app.has_active_task()
                    && app.tabs.wireless.focus_area
                        == crate::tabs::wireless::WirelessFocusArea::Results =>
            {
                use crate::tabs::wireless_device::DeviceScanKind;
                vec![UiAction::DispatchDeviceScan(DeviceScanKind::Fingerprint)]
            }
            #[cfg(feature = "wireless")]
            (KeyModifiers::SHIFT, KeyCode::Char('S'))
                if app.current_tab == Tab::Wireless
                    && app.mode != crate::app::input::InputMode::Insert
                    && !app.has_active_task()
                    && app.tabs.wireless.focus_area
                        == crate::tabs::wireless::WirelessFocusArea::Results =>
            {
                use crate::tabs::wireless_device::DeviceScanKind;
                vec![UiAction::DispatchDeviceScan(DeviceScanKind::PortScanFull)]
            }
            #[cfg(feature = "wireless")]
            (KeyModifiers::SHIFT, KeyCode::Char('R'))
                if app.current_tab == Tab::Wireless
                    && app.mode != crate::app::input::InputMode::Insert
                    && !app.has_active_task()
                    && app.tabs.wireless.focus_area
                        == crate::tabs::wireless::WirelessFocusArea::Results =>
            {
                use crate::tabs::wireless_device::DeviceScanKind;
                vec![UiAction::DispatchDeviceScan(DeviceScanKind::Recon)]
            }
            (KeyModifiers::NONE, KeyCode::Char('p')) => vec![UiAction::PrevTab],
            (KeyModifiers::SHIFT, KeyCode::Char('H')) => vec![UiAction::PrevTab],
            (KeyModifiers::SHIFT, KeyCode::Char('L')) => vec![UiAction::NextTab],
            (KeyModifiers::SHIFT, KeyCode::Char('E')) => vec![UiAction::CycleExportFormat],
            (KeyModifiers::NONE, KeyCode::Char('/')) => {
                vec![UiAction::ToggleSearch { global: false }]
            }
            (KeyModifiers::NONE, KeyCode::Char('r')) => {
                if !app.has_active_task() {
                    // In Settings > Theme with selector closed, reload themes
                    // instead of requesting a tab reset.
                    if app.current_tab == Tab::Settings
                        && app.tabs.settings.current_section == SettingsSection::Theme
                        && !app.tabs.settings.theme_selector.is_open()
                    {
                        vec![UiAction::ReloadThemes]
                    } else {
                        // The old handle_reset would request the appropriate PendingAction.
                        // We emit the high-level ResetCurrent; apply_action maps it to the
                        // correct request_confirmation based on current tab.
                        vec![UiAction::ResetCurrent]
                    }
                } else {
                    vec![]
                }
            }
            (KeyModifiers::NONE, KeyCode::Char('s')) => {
                if !app.has_active_task() && app.current_tab == Tab::Settings {
                    vec![UiAction::SaveSettings]
                } else {
                    vec![]
                }
            }
            (KeyModifiers::NONE, KeyCode::Char('d')) => {
                if !app.has_active_task() && app.current_tab == Tab::History {
                    vec![UiAction::DeleteHistoryEntry]
                } else {
                    vec![]
                }
            }
            #[cfg(feature = "wireless")]
            (KeyModifiers::NONE, KeyCode::Char('e'))
                if app.current_tab == Tab::Wireless
                    && app.mode != crate::app::input::InputMode::Insert
                    && !app.has_active_task()
                    && app.tabs.wireless.surface
                        == crate::tabs::wireless::WirelessSurface::LanDiscover =>
            {
                vec![UiAction::InputChar('e')]
            }
            (KeyModifiers::NONE, KeyCode::Char('e')) => vec![UiAction::ExportResults],
            #[cfg(feature = "wireless")]
            (KeyModifiers::NONE, KeyCode::Char('m'))
                if app.current_tab == Tab::Wireless && !app.has_active_task() =>
            {
                vec![UiAction::InputChar('m')]
            }
            // Tab jump: 1-9 maps to visible indices 0-8; 0 maps to visible index 9 (10th tab)
            (KeyModifiers::NONE, KeyCode::Char(c @ '1'..='9')) => {
                let idx = c.to_digit(10).unwrap() as usize - 1;
                if let Some(tab) = Tab::from_visible_index(idx) {
                    vec![UiAction::SelectTab(tab)]
                } else {
                    vec![]
                }
            }
            (KeyModifiers::NONE, KeyCode::Char('0')) => {
                if let Some(tab) = Tab::from_visible_index(9) {
                    vec![UiAction::SelectTab(tab)]
                } else {
                    vec![]
                }
            }
            _ => vec![],
        }
    }

    fn decode_insert_mode_input(
        &self,
        _app: &App,
        key: &crossterm::event::KeyEvent,
    ) -> Vec<UiAction> {
        match (key.modifiers, key.code) {
            (KeyModifiers::CONTROL, KeyCode::Char(' ')) => vec![UiAction::Autocomplete],
            (KeyModifiers::NONE, KeyCode::Backspace) => vec![UiAction::Backspace],
            (KeyModifiers::NONE, KeyCode::Delete) => vec![UiAction::Delete],
            (KeyModifiers::NONE, KeyCode::Char(c)) => vec![UiAction::InputChar(c)],
            _ => vec![],
        }
    }

    fn decode_topmost_overlay(&self, app: &App, key: &crossterm::event::KeyEvent) -> Vec<UiAction> {
        if app.topmost_overlay().is_none() {
            return vec![];
        }
        let ctrl = OverlayController::new();
        let actions = ctrl.decode(app, key);
        if actions.is_empty() {
            // `OverlayController::decode` returns empty in exactly two cases:
            // Ctrl-C, which must bubble out to the global quit/stop binding,
            // and no overlay. Synthesising a Noop for the first swallowed
            // Ctrl-C, so it never reached the global layer.
            if is_ctrl_c(key) {
                return vec![];
            }
            vec![UiAction::Noop]
        } else {
            actions
        }
    }

    // The old clamp is no longer needed; the logic lives in apply_action for
    // QuickSwitchInput variants that mutate selection.
}

impl Default for KeyHandler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{create_test_app, PendingAction, QuickSwitchInput};
    use crossterm::event::KeyEvent;

    fn press(handler: &mut KeyHandler, app: &mut App, code: KeyCode) {
        handler.handle_key_event(app, &KeyEvent::new(code, KeyModifiers::NONE));
    }

    fn press_ctrl(handler: &mut KeyHandler, app: &mut App, c: char) {
        handler.handle_key_event(app, &KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL));
    }

    #[test]
    fn ctrl_z_is_a_noop_when_no_task_is_running() {
        // Regression: pausing at idle left `paused` set, and `update()` returns
        // before draining the progress/result channels while it is set, so the
        // *next* task produced no output and the tab looked permanently wedged.
        let mut app = create_test_app();
        assert!(!app.has_active_task());
        let mut handler = KeyHandler::new();

        let key = KeyEvent::new(KeyCode::Char('z'), KeyModifiers::CONTROL);
        let actions = handler.decode_global_shortcuts(&app, &key);

        assert!(
            actions.is_empty(),
            "Ctrl+Z must not toggle pause with no active task"
        );
    }

    #[test]
    fn ctrl_z_toggles_pause_while_a_task_is_running() {
        use crate::tabs::Tab;

        let mut app = create_test_app();
        app.task_state.tab = Some(Tab::ScanPorts);
        let mut handler = KeyHandler::new();

        let key = KeyEvent::new(KeyCode::Char('z'), KeyModifiers::CONTROL);
        let actions = handler.decode_global_shortcuts(&app, &key);

        assert!(matches!(actions.first(), Some(UiAction::TogglePause)));
    }

    #[test]
    fn test_quick_switch_down_is_not_stolen_by_tab_content() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();

        press_ctrl(&mut handler, &mut app, 'x');
        assert!(app.is_quick_switch_visible());

        press(&mut handler, &mut app, KeyCode::Down);

        assert_eq!(app.quick_switch.selected, 1);
    }

    #[test]
    fn test_quick_switch_paging_and_home_end_are_overlay_local() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();

        press_ctrl(&mut handler, &mut app, 'x');
        press(&mut handler, &mut app, KeyCode::End);
        assert_eq!(
            app.quick_switch.selected,
            app.get_quick_switch_results().len().saturating_sub(1)
        );

        press_ctrl(&mut handler, &mut app, 'u');
        assert!(app.quick_switch.selected < app.get_quick_switch_results().len());

        press(&mut handler, &mut app, KeyCode::Home);
        assert_eq!(app.quick_switch.selected, 0);
    }

    #[test]
    fn test_command_palette_down_is_not_stolen_by_tab_content() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();

        press_ctrl(&mut handler, &mut app, 'p');
        assert!(app.is_command_palette_visible());

        press(&mut handler, &mut app, KeyCode::Down);

        let palette = app.command_palette.as_ref().expect("palette should exist");
        let expected = if palette.results.len() > 1 { 1 } else { 0 };
        assert_eq!(palette.selected_index, expected);
    }

    #[test]
    fn test_command_palette_j_k_navigate_like_arrows() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();

        press_ctrl(&mut handler, &mut app, 'p');
        assert!(app.is_command_palette_visible());

        press(&mut handler, &mut app, KeyCode::Char('j'));
        let after_j = app
            .command_palette
            .as_ref()
            .expect("palette should exist")
            .selected_index;
        let expected = if app
            .command_palette
            .as_ref()
            .expect("palette should exist")
            .results
            .len()
            > 1
        {
            1
        } else {
            0
        };
        assert_eq!(after_j, expected);

        press(&mut handler, &mut app, KeyCode::Char('k'));
        assert_eq!(
            app.command_palette
                .as_ref()
                .expect("palette should exist")
                .selected_index,
            0
        );
    }

    #[test]
    fn test_quick_switch_j_k_navigate_like_arrows() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();

        press_ctrl(&mut handler, &mut app, 'x');
        assert!(app.is_quick_switch_visible());

        press(&mut handler, &mut app, KeyCode::Char('j'));
        let expected = if app.get_quick_switch_results().len() > 1 {
            1
        } else {
            0
        };
        assert_eq!(app.quick_switch.selected, expected);

        press(&mut handler, &mut app, KeyCode::Char('k'));
        assert_eq!(app.quick_switch.selected, 0);
    }

    #[test]
    fn test_search_ctrl_u_clears_query_instead_of_paging_content() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();

        app.overlay.show_search = true;
        app.search.query = "needle".to_string();

        press_ctrl(&mut handler, &mut app, 'u');

        assert!(app.search.query.is_empty());
        assert!(app.overlay.show_search);
    }

    #[test]
    fn test_confirm_popup_blocks_navigation_keys() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();
        let initial_tab = app.current_tab;

        app.request_confirmation(PendingAction::ResetTab);
        press(&mut handler, &mut app, KeyCode::Right);

        assert_eq!(app.current_tab, initial_tab);
        assert!(app.is_confirm_popup_visible());
    }

    #[test]
    fn test_backspace_does_not_edit_in_normal_mode() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();
        app.current_tab = Tab::Recon;
        app.mode = InputMode::Normal;
        app.tabs.recon.core.inputs.focus(0);
        app.tabs.recon.core.inputs.fields[0].value = "abc".to_string();
        app.tabs.recon.core.inputs.fields[0].cursor_pos =
            app.tabs.recon.core.inputs.fields[0].value.len();

        press(&mut handler, &mut app, KeyCode::Backspace);

        assert_eq!(app.tabs.recon.core.inputs.fields[0].value, "abc");
    }

    #[test]
    fn test_delete_edits_only_in_insert_mode() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();
        app.current_tab = Tab::Recon;
        app.tabs.recon.core.inputs.focus(0);
        app.tabs.recon.core.inputs.fields[0].value = "abc".to_string();
        app.tabs.recon.core.inputs.fields[0].cursor_pos = 1;

        app.mode = InputMode::Normal;
        press(&mut handler, &mut app, KeyCode::Delete);
        assert_eq!(app.tabs.recon.core.inputs.fields[0].value, "abc");

        app.mode = InputMode::Insert;
        press(&mut handler, &mut app, KeyCode::Delete);
        assert_eq!(app.tabs.recon.core.inputs.fields[0].value, "ac");
    }

    #[test]
    fn test_quick_switch_clamps_selection_after_filter_input() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();

        press_ctrl(&mut handler, &mut app, 'x');
        app.quick_switch.selected = app.get_quick_switch_results().len().saturating_sub(1);
        app.quick_switch.query = "recon".to_string();
        app.quick_switch.selected = app.get_quick_switch_results().len().saturating_sub(1);

        // Shrink results to a smaller set and ensure selection is clamped
        press(&mut handler, &mut app, KeyCode::Char('x'));

        let len = app.get_quick_switch_results().len();
        if len == 0 {
            assert_eq!(app.quick_switch.selected, 0);
        } else {
            assert!(app.quick_switch.selected < len);
        }
    }

    #[test]
    fn test_ctrl_c_stops_active_task_even_if_current_tab_not_running() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();
        app.current_tab = Tab::Dashboard;
        app.task_state.tab = Some(Tab::Recon);

        press_ctrl(&mut handler, &mut app, 'c');

        assert!(!app.should_quit);
        assert!(app.task_state.tab.is_none());
    }

    #[test]
    fn test_quit_is_blocked_when_active_task_exists() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();
        app.task_state.tab = Some(Tab::Recon);

        press(&mut handler, &mut app, KeyCode::Char('q'));

        assert!(!app.should_quit);
    }

    // ---------------------------------------------------------------------
    // Phase 1 decode-focused tests (per tui-architecture-usability-pass.md)
    // These assert on the UiAction(s) produced by decode_key_event (which
    // is pub(crate) for testability) and, where useful, that apply_action
    // produces the expected state change. The original handle_key_event
    // tests above continue to exercise the public path unchanged.
    // ---------------------------------------------------------------------

    #[test]
    fn test_decode_ctrl_c_stops_when_task_active() {
        let mut app = create_test_app();
        let handler = KeyHandler::new();
        app.task_state.tab = Some(Tab::Recon);

        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
        );
        assert_eq!(
            actions,
            vec![UiAction::StopActiveTask {
                message: "Interrupted by user".to_string()
            }]
        );
    }

    #[test]
    fn test_decode_ctrl_c_quits_when_no_task() {
        let mut app = create_test_app();
        let handler = KeyHandler::new();
        // no task

        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL),
        );
        assert_eq!(actions, vec![UiAction::Quit]);
    }

    #[test]
    fn test_decode_q_quits_only_when_no_task() {
        let mut app = create_test_app();
        let handler = KeyHandler::new();

        // no task -> quit
        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE),
        );
        assert_eq!(actions, vec![UiAction::Quit]);

        // with task -> no action from q (blocked)
        app.task_state.tab = Some(Tab::Recon);
        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE),
        );
        assert!(actions.is_empty());
    }

    #[test]
    fn test_decode_quick_switch_down_is_overlay_local() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();

        // open quick switch via the public path so state is set up exactly as before
        handler.handle_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('x'), KeyModifiers::CONTROL),
        );
        assert!(app.is_quick_switch_visible());

        let actions =
            handler.decode_key_event(&mut app, &KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
        assert_eq!(
            actions,
            vec![UiAction::QuickSwitchInput(QuickSwitchInput::Down)]
        );
        // Apply and verify selection moved (overlay-local, not a tab MoveDown)
        app.apply_actions(actions);
        assert_eq!(app.quick_switch.selected, 1);
    }

    #[test]
    fn test_decode_search_ctrl_u_clears_query() {
        let mut app = create_test_app();
        let handler = KeyHandler::new();

        app.overlay.show_search = true;
        app.search.query = "needle".to_string();

        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL),
        );
        assert_eq!(actions, vec![UiAction::SearchQueryClear]);

        app.apply_actions(actions);
        assert!(app.search.query.is_empty());
        assert!(app.overlay.show_search);
    }

    #[test]
    fn test_decode_confirm_popup_blocks_navigation() {
        let mut app = create_test_app();
        let handler = KeyHandler::new();
        let initial_tab = app.current_tab;

        app.request_confirmation(PendingAction::ResetTab);

        // Right arrow IS bound in ConfirmPopup (toggles button), but does NOT
        // navigate tabs or close the popup.
        let actions =
            handler.decode_key_event(&mut app, &KeyEvent::new(KeyCode::Right, KeyModifiers::NONE));
        assert_eq!(actions, vec![UiAction::ConfirmButtonToggle]);

        // State should be unchanged (no tab navigation, popup still visible)
        assert_eq!(app.current_tab, initial_tab);
        assert!(app.is_confirm_popup_visible());
    }

    #[test]
    fn test_first_g_sets_pending_state_without_moving() {
        let mut app = create_test_app();
        let handler = KeyHandler::new();

        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE),
        );
        assert_eq!(actions, vec![UiAction::BeginGgSequence]);
        // Apply the action and verify pending_key is set
        app.apply_action(UiAction::BeginGgSequence);
        assert_eq!(app.pending_key, Some(KeyCode::Char('g')));
    }

    #[test]
    fn test_gg_emits_move_top() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();

        // First g sets pending
        handler.handle_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE),
        );
        assert_eq!(app.pending_key, Some(KeyCode::Char('g')));

        // Second g should trigger MoveTop
        handler.handle_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE),
        );
        assert!(app.pending_key.is_none());
    }

    #[test]
    fn test_non_g_key_clears_pending_state() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();

        // First g sets pending
        handler.handle_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('g'), KeyModifiers::NONE),
        );
        assert_eq!(app.pending_key, Some(KeyCode::Char('g')));

        // Pressing a non-g key should clear pending state
        handler.handle_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE),
        );
        assert!(app.pending_key.is_none());
    }

    #[test]
    fn test_decode_normal_backspace_delete_do_not_edit() {
        let mut app = create_test_app();
        let handler = KeyHandler::new();
        app.current_tab = Tab::Recon;
        app.mode = InputMode::Normal;
        app.tabs.recon.core.inputs.focus(0);
        app.tabs.recon.core.inputs.fields[0].value = "abc".to_string();
        app.tabs.recon.core.inputs.fields[0].cursor_pos =
            app.tabs.recon.core.inputs.fields[0].value.len();

        // Backspace in normal -> empty actions (no edit)
        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Backspace, KeyModifiers::NONE),
        );
        assert!(actions.is_empty());

        // Delete in normal -> empty actions (no edit)
        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Delete, KeyModifiers::NONE),
        );
        assert!(actions.is_empty());

        assert_eq!(app.tabs.recon.core.inputs.fields[0].value, "abc");
    }

    #[test]
    fn test_decode_ctrl_space_emits_autocomplete() {
        let mut app = create_test_app();
        let handler = KeyHandler::new();
        app.mode = InputMode::Insert;

        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char(' '), KeyModifiers::CONTROL),
        );
        assert_eq!(actions, vec![UiAction::Autocomplete]);
    }

    #[test]
    fn test_ctrl_space_autocomplete_in_insert_mode() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();
        app.mode = InputMode::Insert;

        app.needs_redraw = false;
        handler.handle_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char(' '), KeyModifiers::CONTROL),
        );

        assert!(app.needs_redraw);
    }

    #[test]
    fn test_r_in_settings_theme_reloads_themes() {
        let mut app = create_test_app();
        let handler = KeyHandler::new();
        app.current_tab = Tab::Settings;
        app.tabs.settings.current_section = SettingsSection::Theme;

        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE),
        );
        assert_eq!(actions, vec![UiAction::ReloadThemes]);
    }

    #[test]
    fn test_r_in_settings_non_theme_resets() {
        let mut app = create_test_app();
        let handler = KeyHandler::new();
        app.current_tab = Tab::Settings;
        app.tabs.settings.current_section = SettingsSection::Http;

        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE),
        );
        assert_eq!(actions, vec![UiAction::ResetCurrent]);
    }

    #[test]
    fn test_r_in_settings_theme_with_selector_open_is_noop() {
        let mut app = create_test_app();
        let handler = KeyHandler::new();
        app.current_tab = Tab::Settings;
        app.tabs.settings.current_section = SettingsSection::Theme;
        app.tabs.settings.theme_selector.open();

        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE),
        );
        assert_eq!(actions, vec![UiAction::Noop]);
    }

    #[test]
    fn test_q_with_settings_selector_open_is_noop() {
        let mut app = create_test_app();
        let handler = KeyHandler::new();
        app.current_tab = Tab::Settings;
        app.tabs.settings.theme_selector.open();

        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE),
        );
        assert_eq!(actions, vec![UiAction::Noop]);
        assert!(!app.should_quit);
    }

    #[test]
    fn test_s_with_settings_selector_open_is_noop() {
        let mut app = create_test_app();
        let handler = KeyHandler::new();
        app.current_tab = Tab::Settings;
        app.tabs.settings.theme_selector.open();

        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE),
        );
        assert_eq!(actions, vec![UiAction::Noop]);
    }

    #[test]
    fn test_n_with_settings_selector_open_is_noop() {
        let mut app = create_test_app();
        let handler = KeyHandler::new();
        app.current_tab = Tab::Settings;
        app.tabs.settings.theme_selector.open();
        let original_tab = app.current_tab;

        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE),
        );
        assert_eq!(actions, vec![UiAction::Noop]);
        assert_eq!(app.current_tab, original_tab);
    }

    #[test]
    fn test_proxy_rotation_selector_open_blocks_shortcuts() {
        let mut app = create_test_app();
        let handler = KeyHandler::new();
        app.current_tab = Tab::Settings;
        app.tabs.settings.current_section = SettingsSection::Proxy;
        app.tabs.settings.proxy_rotation_selector.open();

        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE),
        );
        assert_eq!(actions, vec![UiAction::Noop]);
    }

    #[test]
    fn test_severity_selector_open_blocks_shortcuts() {
        let mut app = create_test_app();
        let handler = KeyHandler::new();
        app.current_tab = Tab::Settings;
        app.tabs.settings.current_section = SettingsSection::Notifications;
        app.tabs.settings.severity_selector.open();

        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE),
        );
        assert_eq!(actions, vec![UiAction::Noop]);
    }

    #[test]
    fn test_global_shortcuts_still_work_with_selector_open() {
        let mut app = create_test_app();
        let handler = KeyHandler::new();
        app.current_tab = Tab::Settings;
        app.tabs.settings.theme_selector.open();

        // Enter should still be decoded (global shortcut)
        let actions =
            handler.decode_key_event(&mut app, &KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(actions, vec![UiAction::Enter]);

        // Esc should still be decoded (global shortcut)
        let actions =
            handler.decode_key_event(&mut app, &KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert_eq!(actions, vec![UiAction::Escape]);

        // Up/Down should still be decoded (global shortcuts)
        let actions =
            handler.decode_key_event(&mut app, &KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
        assert_eq!(actions, vec![UiAction::MoveUp]);

        let actions =
            handler.decode_key_event(&mut app, &KeyEvent::new(KeyCode::Down, KeyModifiers::NONE));
        assert_eq!(actions, vec![UiAction::MoveDown]);
    }

    #[test]
    fn test_j_k_navigate_settings_selector() {
        let mut app = create_test_app();
        let handler = KeyHandler::new();
        app.current_tab = Tab::Settings;
        app.tabs.settings.theme_selector.open();

        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE),
        );
        assert_eq!(actions, vec![UiAction::MoveDown]);

        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('k'), KeyModifiers::NONE),
        );
        assert_eq!(actions, vec![UiAction::MoveUp]);
    }

    #[test]
    fn test_theme_selector_j_previews_and_escape_reverts() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();
        app.current_tab = Tab::Settings;
        app.tabs.settings.current_section = SettingsSection::Theme;
        app.handle_focus_next();
        app.tabs.settings.theme_selector.open();

        assert_eq!(app.current_theme().name, "cyber-red");
        assert_eq!(
            app.tabs.settings.applied_theme_id.as_deref(),
            Some("cyber-red")
        );

        handler.handle_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE),
        );

        assert_eq!(
            app.tabs.settings.theme_selector.selected_value(),
            Some("dark")
        );
        assert_eq!(app.current_theme().name, "dark");
        assert_eq!(
            app.tabs.settings.applied_theme_id.as_deref(),
            Some("cyber-red"),
            "Preview must not commit the applied theme"
        );

        handler.handle_key_event(&mut app, &KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));

        assert_eq!(
            app.tabs.settings.theme_selector.selected_value(),
            Some("cyber-red")
        );
        assert_eq!(app.current_theme().name, "cyber-red");
    }

    #[test]
    fn test_selector_not_on_settings_does_not_block() {
        let mut app = create_test_app();
        let handler = KeyHandler::new();
        // On a non-Settings tab, selector open check should not trigger
        app.current_tab = Tab::Recon;

        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE),
        );
        assert_eq!(actions, vec![UiAction::Quit]);
    }

    #[test]
    fn test_apply_reload_themes_spawns_loader() {
        let mut app = create_test_app();
        app.current_tab = Tab::Settings;
        app.tabs.settings.current_section = SettingsSection::Theme;

        app.apply_action(UiAction::ReloadThemes);
        // The loader should be spawned (handle + rx set) since we're not already loading.
        assert!(app.theme_load.handle.is_some());
        assert!(app.theme_load.rx.is_some());
        // Clean up the thread.
        if let Err(e) = app.theme_load.handle.take().unwrap().join() {
            tracing::warn!("Theme loader thread panicked: {:?}", e);
        }
    }

    #[test]
    fn test_apply_reload_themes_blocked_with_active_task() {
        let mut app = create_test_app();
        app.current_tab = Tab::Settings;
        app.tabs.settings.current_section = SettingsSection::Theme;
        app.task_state.tab = Some(Tab::Recon);

        app.apply_action(UiAction::ReloadThemes);
        assert!(!app.theme_load.is_running());
    }

    #[test]
    fn test_apply_reload_themes_blocked_on_wrong_section() {
        let mut app = create_test_app();
        app.current_tab = Tab::Settings;
        app.tabs.settings.current_section = SettingsSection::Http;

        app.apply_action(UiAction::ReloadThemes);
        assert!(!app.theme_load.is_running());
    }

    #[test]
    fn test_numeric_tab_jump_1_selects_recon() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();

        press(&mut handler, &mut app, KeyCode::Char('1'));

        let all = Tab::all();
        assert_eq!(app.current_tab, all[0]);
    }

    /// Regression: the overlay layer returned an empty vec for Ctrl-C so it
    /// could bubble to the global quit/stop binding, but the caller rewrote
    /// that empty result into a `Noop`, which is non-empty, so the early
    /// return fired and Ctrl-C did nothing while any overlay was open.
    #[test]
    fn ctrl_c_reaches_the_global_layer_while_an_overlay_is_open() {
        for label in ["help", "palette"] {
            let mut app = create_test_app();
            let handler = KeyHandler::new();

            if label == "help" {
                app.overlay.show_help = true;
            } else {
                app.apply_action(UiAction::ToggleCommandPalette);
            }
            assert!(app.topmost_overlay().is_some(), "{label} should be topmost");

            // Decoding the overlay layer alone must not produce a blocking Noop.
            let key = crossterm::event::KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
            let actions = handler.decode_topmost_overlay(&app, &key);
            assert!(
                actions.is_empty(),
                "{label} overlay must let Ctrl-C bubble, got {actions:?}"
            );
            assert!(!actions.iter().any(|a| matches!(a, UiAction::Noop)));
        }
    }

    #[test]
    fn toggle_help_via_space_and_ctrl_slash() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();
        assert!(!app.is_help_visible());

        press(&mut handler, &mut app, KeyCode::Char(' '));
        assert!(app.is_help_visible());

        handler.handle_key_event(&mut app, &KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(!app.is_help_visible());

        press_ctrl(&mut handler, &mut app, '/');
        assert!(app.is_help_visible());
    }

    #[test]
    fn ctrl_c_still_quits_when_help_overlay_is_open() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();
        app.overlay.show_help = true;

        let key = crossterm::event::KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
        handler.handle_key_event(&mut app, &key);

        assert!(app.should_quit, "Ctrl-C must still quit with help open");
    }

    #[test]
    fn test_numeric_tab_jump_2_selects_second_tab() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();

        press(&mut handler, &mut app, KeyCode::Char('2'));

        let all = Tab::all();
        assert_eq!(app.current_tab, all[1]);
    }

    #[test]
    fn test_numeric_tab_jump_0_selects_tenth_tab() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();

        press(&mut handler, &mut app, KeyCode::Char('0'));

        let all = Tab::all();
        assert!(all.len() > 9, "need at least 10 tabs for 0-jump");
        assert_eq!(app.current_tab, all[9]);
    }

    #[test]
    fn test_numeric_tab_jump_all_digits_match_visible_indices() {
        let all = Tab::all();
        for digit in '1'..='9' {
            let idx = digit.to_digit(10).unwrap() as usize - 1;
            if let Some(expected) = all.get(idx) {
                let mut app = create_test_app();
                let mut handler = KeyHandler::new();
                press(&mut handler, &mut app, KeyCode::Char(digit));
                assert_eq!(
                    app.current_tab, *expected,
                    "digit '{digit}' should select visible index {idx}"
                );
            }
        }
        // Test '0' separately
        if let Some(expected) = all.get(9) {
            let mut app = create_test_app();
            let mut handler = KeyHandler::new();
            press(&mut handler, &mut app, KeyCode::Char('0'));
            assert_eq!(app.current_tab, *expected);
        }
    }

    #[test]
    fn test_numeric_tab_jump_beyond_available_is_noop() {
        let mut app = create_test_app();
        let mut handler = KeyHandler::new();
        let original = app.current_tab;

        let all = Tab::all();
        // If there are only 21 tabs (no features), pressing '9' (index 8) should work
        // but pressing digits beyond the tab count should not change the tab
        if all.len() < 10 {
            press(&mut handler, &mut app, KeyCode::Char('0'));
            assert_eq!(app.current_tab, original);
        }
    }

    #[test]
    fn test_lowercase_b_decodes_move_word_backward() {
        let mut app = create_test_app();
        let handler = KeyHandler::new();
        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('b'), KeyModifiers::NONE),
        );
        assert_eq!(actions, vec![UiAction::MoveWordBackward]);
    }

    #[test]
    fn test_shifted_b_decodes_move_word_backward() {
        let mut app = create_test_app();
        let handler = KeyHandler::new();
        let actions = handler.decode_key_event(
            &mut app,
            &KeyEvent::new(KeyCode::Char('B'), KeyModifiers::SHIFT),
        );
        assert_eq!(actions, vec![UiAction::MoveWordBackward]);
    }
}
