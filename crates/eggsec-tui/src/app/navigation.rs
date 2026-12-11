impl super::App {
    pub(super) fn next_tab(&mut self) {
        self.clear_search_on_tab_switch();
        self.clear_tab_scoped_notification();
        self.current_tab = self.current_tab.next();
        self.adjust_tab_scroll();
    }

    pub(super) fn prev_tab(&mut self) {
        self.clear_search_on_tab_switch();
        self.clear_tab_scoped_notification();
        self.current_tab = self.current_tab.prev();
        self.adjust_tab_scroll();
    }

    fn clear_tab_scoped_notification(&mut self) {
        self.overlay.notification = None;
    }

    pub(super) fn adjust_tab_scroll(&mut self) {
        use super::tabs::TabWindow;
        let tab_index = self.current_tab.visible_index().unwrap_or(0);
        let window = TabWindow::for_width(
            self.last_tab_area_width,
            self.current_tab,
            self.tab_scroll_offset,
        );
        if tab_index < window.start {
            self.tab_scroll_offset = tab_index as u16;
        } else if tab_index >= window.end {
            self.tab_scroll_offset = (tab_index.saturating_sub(window.max_visible) + 1) as u16;
        }
    }

    fn clear_search_on_tab_switch(&mut self) {
        if self.overlay.show_search {
            self.restore_search();
            self.overlay.show_search = false;
            self.search.query.clear();
        }
    }

    pub(super) fn toggle_help(&mut self) {
        self.overlay.show_help = !self.overlay.show_help;
        if self.overlay.show_help {
            self.overlay.show_platform_doctor = false;
            self.overlay.help_tab = Some(self.current_tab);
            self.overlay.help_scroll_offset = 0;
        } else {
            self.overlay.help_tab = None;
        }
    }

    pub(super) fn toggle_platform_doctor(&mut self) {
        self.overlay.show_platform_doctor = !self.overlay.show_platform_doctor;
        if self.overlay.show_platform_doctor {
            self.overlay.show_help = false;
            self.overlay.help_tab = None;
            let report = eggsec::platform::PlatformReport::collect();
            let human = report.format_human();
            self.overlay.platform_doctor_lines = human
                .lines()
                .map(|line| line.to_string())
                .collect();
            self.overlay.platform_doctor_scroll_offset = 0;
        } else {
            self.overlay.platform_doctor_lines.clear();
        }
    }

    pub(super) fn toggle_search(&mut self, is_global: bool) {
        if self.overlay.show_search {
            self.restore_search();
        }
        self.overlay.show_search = !self.overlay.show_search;
        if self.overlay.show_search {
            self.search.query.clear();
            self.search.is_global = is_global;
        }
    }

    pub(super) fn perform_search(&mut self) {
        if self.search.query.is_empty() {
            return;
        }

        if self.search.is_global {
            // Perform global search using GlobalSearch
            if let Some(ref mut search) = self.search.global_search {
                let data = vec![
                    ("Recon", self.tabs.recon.target().to_string()),
                    ("Fingerprint", self.tabs.fingerprint.target().to_string()),
                    ("Fuzz", self.tabs.fuzz.target().to_string()),
                    ("WAF", self.tabs.waf.target().to_string()),
                    ("Scan", self.tabs.scan.target().to_string()),
                    (
                        "Scan Endpoints",
                        self.tabs.scan_endpoints.target().to_string(),
                    ),
                    ("Scan Ports", self.tabs.scan_ports.target().to_string()),
                    ("Stress", self.tabs.stress.target().to_string()),
                ];
                search.search_from_strings(&self.search.query, &data);
            }
            // Keep search open to show results
        } else if self.current_tab == super::tabs::Tab::History {
            let query = self.search.query.clone();
            let mut h = self.history.lock();
            {
                self.search.backup = Some(h.entries.clone());

                let results: Vec<_> = h.search(&query).into_iter().cloned().collect();
                h.entries.clear();
                for entry in results {
                    h.entries.push_front(entry);
                }
                if !h.entries.is_empty() {
                    h.selected = Some(0);
                    h.update_results_view();
                }
            }
            self.overlay.show_search = false;
        }
    }

    pub(super) fn restore_search(&mut self) {
        if self.current_tab == super::tabs::Tab::History {
            if let Some(backup) = self.search.backup.take() {
                let mut h = self.history.lock();
                {
                    h.entries = backup;
                    h.selected = Some(0);
                    h.update_results_view();
                }
            }
        }
    }

    pub(crate) fn get_current_help(&self) -> String {
        super::tabs::spec_for(self.current_tab)
            .map(|s| s.help_text.to_string())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::super::create_test_app;
    use crate::tabs::Tab;

    #[test]
    fn test_next_tab_cycles_forward() {
        let mut app = create_test_app();
        let initial_tab = app.current_tab;
        app.next_tab();
        assert_ne!(app.current_tab, initial_tab);
        assert_eq!(app.current_tab, initial_tab.next());
    }

    #[test]
    fn test_prev_tab_cycles_backward() {
        let mut app = create_test_app();
        let initial_tab = app.current_tab;
        app.prev_tab();
        assert_ne!(app.current_tab, initial_tab);
        assert_eq!(app.current_tab, initial_tab.prev());
    }

    #[test]
    fn test_toggle_help() {
        let mut app = create_test_app();
        assert!(!app.overlay.show_help);
        assert!(!app.is_help_visible());

        app.toggle_help();
        assert!(app.overlay.show_help);
        assert!(app.is_help_visible());
        assert_eq!(app.overlay.help_tab, Some(Tab::Recon));

        app.toggle_help();
        assert!(!app.overlay.show_help);
        assert!(!app.is_help_visible());
        assert_eq!(app.overlay.help_tab, None);
    }

    #[test]
    fn test_toggle_help_preserves_current_tab() {
        let mut app = create_test_app();
        app.current_tab = Tab::ScanPorts;
        app.toggle_help();
        assert!(app.is_help_visible());
        assert_eq!(app.overlay.help_tab, Some(Tab::ScanPorts));

        app.current_tab = Tab::Fuzz;
        app.toggle_help();
        assert!(!app.is_help_visible());
        assert_eq!(app.overlay.help_tab, None);
    }

    #[test]
    fn test_toggle_search() {
        let mut app = create_test_app();
        assert!(!app.overlay.show_search);

        app.toggle_search(true);
        assert!(app.overlay.show_search);
        assert!(app.search.is_global);

        app.toggle_search(false);
        assert!(!app.overlay.show_search);
    }

    #[test]
    fn test_toggle_search_clears_query_on_open() {
        let mut app = create_test_app();
        app.search.query = "test query".to_string();
        app.toggle_search(false);
        assert!(app.overlay.show_search);
        assert!(app.search.query.is_empty());
    }

    #[test]
    fn test_toggle_search_global_sets_search_is_global() {
        let mut app = create_test_app();
        assert!(!app.overlay.show_search);

        app.toggle_search(true);
        assert!(app.overlay.show_search);
        assert!(app.search.is_global);

        app.toggle_search(false);
        assert!(!app.overlay.show_search);
        // After closing, search_is_global should retain its value until next open
    }

    #[test]
    fn test_toggle_search_local_sets_search_is_global_false() {
        let mut app = create_test_app();

        app.toggle_search(false);
        assert!(app.overlay.show_search);
        assert!(!app.search.is_global);
    }

    #[test]
    fn test_search_query_backspace_removes_char() {
        let mut app = create_test_app();
        app.overlay.show_search = true;
        app.search.query = "test".to_string();

        app.search.query.pop();
        assert_eq!(app.search.query, "tes");
    }

    #[test]
    fn test_search_query_clear() {
        let mut app = create_test_app();
        app.overlay.show_search = true;
        app.search.query = "test query".to_string();

        app.search.query.clear();
        assert!(app.search.query.is_empty());
    }

    #[test]
    fn test_perform_search_empty_query_returns_early() {
        let mut app = create_test_app();
        app.overlay.show_search = true;
        app.search.query = "".to_string();

        // Should return early without panic
        app.perform_search();
        // Query should still be empty
        assert!(app.search.query.is_empty());
    }

    #[test]
    fn test_is_help_visible() {
        let mut app = create_test_app();
        assert!(!app.is_help_visible());

        app.overlay.show_help = true;
        assert!(app.is_help_visible());

        app.overlay.show_help = false;
        assert!(!app.is_help_visible());
    }

    #[test]
    fn test_get_current_help_returns_non_empty_string() {
        let app = create_test_app();
        let help = app.get_current_help();
        assert!(!help.is_empty());
    }

    #[test]
    fn test_get_current_help_different_per_tab() {
        let mut app = create_test_app();

        app.current_tab = Tab::Recon;
        let recon_help = app.get_current_help();
        assert!(recon_help.contains("Recon"));

        app.current_tab = Tab::Fuzz;
        let fuzz_help = app.get_current_help();
        assert!(fuzz_help.contains("Fuzz"));

        app.current_tab = Tab::Waf;
        let waf_help = app.get_current_help();
        assert!(waf_help.contains("WAF"));
    }

    #[test]
    fn test_navigation_clears_search_on_tab_switch() {
        let mut app = create_test_app();
        app.overlay.show_search = true;
        app.search.query = "test query".to_string();

        app.next_tab();

        assert!(!app.overlay.show_search);
        assert!(app.search.query.is_empty());
    }

    #[test]
    fn test_prev_navigation_clears_search_on_tab_switch() {
        let mut app = create_test_app();
        app.overlay.show_search = true;
        app.search.query = "test query".to_string();

        app.prev_tab();

        assert!(!app.overlay.show_search);
        assert!(app.search.query.is_empty());
    }

    #[test]
    fn test_tab_visible_index() {
        use crate::tabs::Tab;
        let all_tabs = Tab::all();
        for (i, tab) in all_tabs.iter().enumerate() {
            assert_eq!(
                tab.visible_index(),
                Some(i),
                "Tab {:?} should have visible_index {}",
                tab,
                i
            );
        }
    }

    #[test]
    fn test_tab_from_visible_index() {
        use crate::tabs::Tab;
        let all_tabs = Tab::all();
        for (i, tab) in all_tabs.iter().enumerate() {
            assert_eq!(
                Tab::from_visible_index(i),
                Some(*tab),
                "from_visible_index({}) should return {:?}",
                i,
                tab
            );
        }
        assert_eq!(Tab::from_visible_index(999), None);
    }

    #[test]
    fn test_tab_stable_id_roundtrip() {
        use crate::tabs::Tab;
        let all_tabs = Tab::all();
        for tab in all_tabs {
            let id = tab.stable_id();
            assert_eq!(
                Tab::from_stable_id(id),
                Some(*tab),
                "stable_id {:?} should roundtrip",
                id
            );
        }
    }

    #[test]
    fn test_tab_from_stable_id_invalid() {
        use crate::tabs::Tab;
        assert_eq!(Tab::from_stable_id("nonexistent"), None);
        assert_eq!(Tab::from_stable_id(""), None);
    }

    #[test]
    fn test_tab_from_discriminant() {
        use crate::tabs::Tab;
        for (_i, tab) in Tab::all().iter().enumerate() {
            assert_eq!(
                Tab::from_discriminant(*tab as usize),
                Some(*tab),
                "from_discriminant({}) should return {:?}",
                *tab as usize,
                tab
            );
        }
        assert_eq!(Tab::from_discriminant(999), None);
        assert_eq!(Tab::from_discriminant(0), Some(Tab::Recon));
        assert_eq!(Tab::from_discriminant(27), Some(Tab::Vuln));
    }

    #[test]
    fn test_tab_window_calculation_80_cols() {
        use crate::tabs::{Tab, TabWindow};
        let window = TabWindow::for_width(80, Tab::Recon, 0);
        // 7 tabs: ratatui renders each as title + left pad + right pad + a
        // 1-column divider, so 7 of these titles occupy 70 of the 76 available
        // columns while an 8th (WafStress) would need 82 and get clipped.
        assert_eq!(window.max_visible, 7);
        assert_eq!(window.start, 0);
        assert!(window.end <= window.total_tabs);
        assert!(window.selected_visible < window.max_visible);
    }

    #[test]
    fn test_tab_window_calculation_40_cols() {
        use crate::tabs::{Tab, TabWindow};
        let window = TabWindow::for_width(40, Tab::Recon, 0);
        assert_eq!(window.max_visible, 3);
        assert!(window.start <= window.total_tabs);
    }

    // Phase 9: very narrow widths still produce a valid window (max_visible >=1); draw_tabs switches
    // to breadcrumb when width<60 OR max_visible<=1 (per plan "or similar"). Existing narrow tests + render
    // cover the degradation path. Keep a sanity check that computation remains stable (no panic, contains current).
    #[test]
    fn test_tab_window_very_narrow_stable() {
        use crate::tabs::{Tab, TabWindow};
        let window = TabWindow::for_width(25, Tab::Recon, 0);
        assert!(window.max_visible >= 1);
        assert!(window.start <= window.total_tabs);
        let idx = Tab::Recon.visible_index().unwrap_or(0);
        assert!(window.start <= idx && idx < window.end);
    }

    #[test]
    fn test_tab_window_calculation_120_cols() {
        use crate::tabs::{Tab, TabWindow};
        let window = TabWindow::for_width(120, Tab::Recon, 0);
        assert_eq!(window.max_visible, 11);
    }

    /// Renders the real tab bar and asserts every tab the window claims to show
    /// is actually visible on screen. This is the end-to-end guard: the window
    /// arithmetic can be internally consistent and still overflow the buffer.
    #[test]
    fn rendered_tab_bar_shows_every_tab_the_window_claims() {
        use ratatui::backend::TestBackend;
        use ratatui::Terminal;

        for (w, tab) in [
            (80u16, Tab::Recon),
            (80, Tab::Waf),
            (100, Tab::Scan),
            (120, Tab::Dashboard),
        ] {
            let mut app = create_test_app();
            app.current_tab = tab;
            let backend = TestBackend::new(w, 24);
            let mut terminal = Terminal::new(backend).expect("terminal");
            terminal
                .draw(|f| crate::ui::draw(f, &mut app))
                .expect("draw");

            let window = crate::tabs::TabWindow::for_width(w - 2, tab, app.tab_scroll_offset);
            let buf = terminal.backend().buffer().clone();
            // tab_area is 3 rows tall at y=1: top border, titles, bottom border.
            let row: String = (0..w)
                .map(|x| buf[(x, 2)].symbol().chars().next().unwrap_or(' '))
                .collect();

            for t in &crate::tabs::Tab::all()[window.start..window.end] {
                assert!(
                    row.contains(t.title()),
                    "at {w} cols the window claims {} tabs but {t:?} ({:?}) is not on screen: |{row}|",
                    window.end - window.start,
                    t.title()
                );
            }
        }
    }

    /// Regression: the tab bar must never render more columns than the
    /// widgets area can hold. Counting titles alone let the bar overflow, so
    /// ratatui clipped the right-hand tabs and the selected tab could vanish.
    #[test]
    fn test_tab_bar_never_overflows_its_area() {
        use crate::tabs::{Tab, TabWindow};
        for term_width in [60u16, 70, 80, 100, 120, 160, 200] {
            let window = TabWindow::for_width(term_width, Tab::Scan, 0);
            // The Tabs widget area is the tab area minus the block borders.
            let widgets_area_width = (term_width as usize).saturating_sub(4);
            let rendered: usize = Tab::all()[window.start..window.end]
                .iter()
                .map(|t| t.title().len() + 3)
                .sum::<usize>()
                .saturating_sub(1);
            assert!(
                rendered <= widgets_area_width,
                "tab bar overflows at {term_width} cols: needs {rendered}, has {widgets_area_width}"
            );
            // And the selection must land inside the rendered window.
            let idx = Tab::Scan.visible_index().unwrap_or(0);
            assert!(window.start <= idx && idx < window.end);
        }
    }

    #[test]
    fn test_tab_window_has_correct_flags() {
        use crate::tabs::{Tab, TabWindow};
        let first_window = TabWindow::for_width(80, Tab::Recon, 0);
        assert!(!first_window.has_prev, "First tab should not have prev");
        assert!(
            first_window.has_next || first_window.end < first_window.total_tabs,
            "Should have next or be at end"
        );

        let last_tab = Tab::all().last().copied().unwrap_or(Tab::Recon);
        let last_window = TabWindow::for_width(80, last_tab, 0);
        assert!(last_window.has_next == (last_window.end < last_window.total_tabs));
    }

    #[test]
    fn test_tab_window_scroll_stays_in_bounds() {
        use crate::tabs::{Tab, TabWindow};
        let tabs = Tab::all();
        for tab in tabs {
            let window = TabWindow::for_width(80, *tab, 0);
            assert!(window.start <= window.end);
            assert!(window.end <= window.total_tabs);
            assert!(window.selected_visible < window.max_visible || window.max_visible == 0);
        }
    }

    #[test]
    fn test_adjust_tab_scroll_keeps_tab_visible() {
        use crate::tabs::{Tab, TabWindow};
        let mut app = create_test_app();

        app.current_tab = Tab::Dashboard;
        app.adjust_tab_scroll();
        let window = TabWindow::for_width(80, app.current_tab, app.tab_scroll_offset);
        let tab_idx = app.current_tab.visible_index().unwrap_or(0);
        assert!(
            tab_idx >= window.start && tab_idx < window.end,
            "Current tab should be visible after adjust_tab_scroll"
        );
    }

    #[test]
    fn test_tab_window_always_contains_current_tab() {
        use crate::tabs::{Tab, TabWindow};
        let tabs = Tab::all();
        for tab in tabs {
            for width in [40, 60, 80, 100, 120] {
                let window = TabWindow::for_width(width, *tab, 0);
                let tab_idx = tab.visible_index().unwrap_or(0);
                assert!(
                    window.start <= tab_idx && tab_idx < window.end,
                    "Tab {:?} at index {} should be visible in window [{}, {}) for width {}",
                    tab,
                    tab_idx,
                    window.start,
                    window.end,
                    width
                );
            }
        }
    }

    #[test]
    fn test_tab_window_handles_stale_offset() {
        use crate::tabs::{Tab, TabWindow};
        let tabs = Tab::all();
        let stale_offset = 1000u16;
        for tab in tabs {
            let window = TabWindow::for_width(80, *tab, stale_offset);
            let tab_idx = tab.visible_index().unwrap_or(0);
            assert!(
                window.start <= tab_idx && tab_idx < window.end,
                "Tab {:?} should be visible even with stale offset",
                tab
            );
        }
    }

    #[test]
    fn test_bookmark_api_uses_stable_ids() {
        use crate::tabs::Tab;
        let mut app = create_test_app();

        app.toggle_bookmark(Tab::Dashboard);
        assert!(app.is_bookmarked(Tab::Dashboard));
        assert!(!app.is_bookmarked(Tab::Recon));

        let bookmark_ids = app.get_bookmarked_tab_ids();
        assert_eq!(bookmark_ids.len(), 1);
        assert_eq!(bookmark_ids[0], "dashboard");

        app.toggle_bookmark(Tab::Settings);
        assert!(app.is_bookmarked(Tab::Settings));

        let bookmark_ids = app.get_bookmarked_tab_ids();
        assert_eq!(bookmark_ids.len(), 2);
        assert!(bookmark_ids.contains(&"dashboard".to_string()));
        assert!(bookmark_ids.contains(&"settings".to_string()));
    }

    #[test]
    fn test_adjust_tab_scroll_with_stored_width() {
        use crate::tabs::{Tab, TabWindow};
        let mut app = create_test_app();

        app.last_tab_area_width = 60;
        app.current_tab = Tab::Dashboard;
        app.tab_scroll_offset = 0;
        app.adjust_tab_scroll();

        let window = TabWindow::for_width(
            app.last_tab_area_width,
            app.current_tab,
            app.tab_scroll_offset,
        );
        let tab_idx = app.current_tab.visible_index().unwrap_or(0);
        assert!(
            window.start <= tab_idx && tab_idx < window.end,
            "Current tab should be visible after adjust_tab_scroll with stored width"
        );
    }

    #[test]
    fn test_next_tab_cycles_through_all_tabs() {
        let all_tabs = Tab::all();
        for target_tab in all_tabs {
            let mut app = create_test_app();
            app.current_tab = Tab::Recon;
            let mut found = false;
            for _ in 0..all_tabs.len() {
                if app.current_tab == *target_tab {
                    found = true;
                    break;
                }
                app.next_tab();
            }
            assert!(
                found,
                "Tab {:?} should be reachable via next_tab()",
                target_tab
            );
        }
    }

    #[test]
    fn test_prev_tab_cycles_through_all_tabs() {
        let all_tabs = Tab::all();
        for target_tab in all_tabs {
            let mut app = create_test_app();
            app.current_tab = Tab::Dashboard;
            let mut found = false;
            for _ in 0..all_tabs.len() {
                if app.current_tab == *target_tab {
                    found = true;
                    break;
                }
                app.prev_tab();
            }
            assert!(
                found,
                "Tab {:?} should be reachable via prev_tab()",
                target_tab
            );
        }
    }

    #[test]
    fn test_cluster_reachable_via_next_tab() {
        let mut app = create_test_app();
        app.current_tab = Tab::Scan;
        let mut found = false;
        // Iterate at most the full tab-list length so the bound holds
        // regardless of which feature-gated tabs are compiled in.
        for _ in 0..Tab::all().len() {
            if app.current_tab == Tab::Cluster {
                found = true;
                break;
            }
            app.next_tab();
        }
        assert!(found, "Cluster tab should be reachable via next_tab()");
    }

    #[test]
    fn test_cluster_reachable_via_prev_tab() {
        let mut app = create_test_app();
        app.current_tab = Tab::Load;
        let mut found = false;
        for _ in 0..Tab::all().len() {
            if app.current_tab == Tab::Cluster {
                found = true;
                break;
            }
            app.prev_tab();
        }
        assert!(found, "Cluster tab should be reachable via prev_tab()");
    }
}

#[cfg(test)]
mod render_tests {
    use ratatui::{backend::TestBackend, Terminal};

    use super::super::create_test_app;
    use crate::tabs::Tab;
    use crate::ui;

    #[test]
    fn test_render_at_80x24_no_panic() {
        let mut app = create_test_app();
        app.current_tab = Tab::Fuzz;
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("Failed to create terminal");
        terminal
            .draw(|f| ui::draw(f, &mut app))
            .expect("test render failed");
    }

    #[test]
    fn test_render_at_40x20_no_panic() {
        let mut app = create_test_app();
        let backend = TestBackend::new(40, 20);
        let mut terminal = Terminal::new(backend).expect("Failed to create terminal");
        terminal
            .draw(|f| ui::draw(f, &mut app))
            .expect("test render failed");
    }

    #[test]
    fn test_render_at_60x20_no_panic() {
        let mut app = create_test_app();
        app.current_tab = Tab::Dashboard;
        let backend = TestBackend::new(60, 20);
        let mut terminal = Terminal::new(backend).expect("Failed to create terminal");
        terminal
            .draw(|f| ui::draw(f, &mut app))
            .expect("test render failed");
    }

    #[test]
    fn test_render_at_120x24_no_panic() {
        let mut app = create_test_app();
        app.current_tab = Tab::Settings;
        let backend = TestBackend::new(120, 24);
        let mut terminal = Terminal::new(backend).expect("Failed to create terminal");
        terminal
            .draw(|f| ui::draw(f, &mut app))
            .expect("test render failed");
    }

    #[test]
    fn test_render_stale_offset_at_80x24() {
        let mut app = create_test_app();
        app.tab_scroll_offset = 100;
        app.current_tab = Tab::Scan;
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("Failed to create terminal");
        terminal
            .draw(|f| ui::draw(f, &mut app))
            .expect("test render failed");
    }

    #[test]
    fn test_render_narrow_30_width() {
        let mut app = create_test_app();
        let backend = TestBackend::new(30, 20);
        let mut terminal = Terminal::new(backend).expect("Failed to create terminal");
        terminal
            .draw(|f| ui::draw(f, &mut app))
            .expect("test render failed");
    }

    #[test]
    fn test_render_height_12_minimal() {
        let mut app = create_test_app();
        let backend = TestBackend::new(80, 12);
        let mut terminal = Terminal::new(backend).expect("Failed to create terminal");
        terminal
            .draw(|f| ui::draw(f, &mut app))
            .expect("test render failed");
    }

    #[test]
    fn test_render_tab_bar_at_various_widths() {
        let widths = [30u16, 40, 60, 80, 120];
        for width in widths {
            let mut app = create_test_app();
            app.current_tab = Tab::Recon;
            let backend = TestBackend::new(width, 24);
            let mut terminal = Terminal::new(backend).expect("Failed to create terminal");
            terminal
                .draw(|f| ui::draw(f, &mut app))
                .expect("test render failed");
        }
    }

    #[test]
    fn test_render_late_tab_near_end_of_tabs() {
        let mut app = create_test_app();
        let all_tabs = Tab::all();
        if let Some(last_tab) = all_tabs.last() {
            app.current_tab = *last_tab;
            let backend = TestBackend::new(80, 24);
            let mut terminal = Terminal::new(backend).expect("Failed to create terminal");
            terminal
                .draw(|f| ui::draw(f, &mut app))
                .expect("test render failed");
        }
    }

    #[test]
    fn test_render_recon_tab_has_content() {
        let mut app = create_test_app();
        app.current_tab = Tab::Recon;
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("Failed to create terminal");
        terminal
            .draw(|f| ui::draw(f, &mut app))
            .expect("test render failed");
        let buf = terminal.backend().buffer();
        let has_content = buf.content.iter().any(|cell| !cell.symbol().is_empty());
        assert!(has_content, "Recon tab should render some content");
    }

    #[test]
    fn test_render_fuzz_tab_has_content() {
        let mut app = create_test_app();
        app.current_tab = Tab::Fuzz;
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("Failed to create terminal");
        terminal
            .draw(|f| ui::draw(f, &mut app))
            .expect("test render failed");
        let buf = terminal.backend().buffer();
        let has_content = buf.content.iter().any(|cell| !cell.symbol().is_empty());
        assert!(has_content, "Fuzz tab should render some content");
    }

    #[test]
    fn test_render_dashboard_tab_has_content() {
        let mut app = create_test_app();
        app.current_tab = Tab::Dashboard;
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("Failed to create terminal");
        terminal
            .draw(|f| ui::draw(f, &mut app))
            .expect("test render failed");
        let buf = terminal.backend().buffer();
        let has_content = buf.content.iter().any(|cell| !cell.symbol().is_empty());
        assert!(has_content, "Dashboard tab should render some content");
    }

    #[test]
    fn test_render_settings_tab_has_content() {
        let mut app = create_test_app();
        app.current_tab = Tab::Settings;
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("Failed to create terminal");
        terminal
            .draw(|f| ui::draw(f, &mut app))
            .expect("test render failed");
        let buf = terminal.backend().buffer();
        let has_content = buf.content.iter().any(|cell| !cell.symbol().is_empty());
        assert!(has_content, "Settings tab should render some content");
    }

    #[test]
    fn test_render_waf_tab_has_content() {
        let mut app = create_test_app();
        app.current_tab = Tab::Waf;
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("Failed to create terminal");
        terminal
            .draw(|f| ui::draw(f, &mut app))
            .expect("test render failed");
        let buf = terminal.backend().buffer();
        let has_content = buf.content.iter().any(|cell| !cell.symbol().is_empty());
        assert!(has_content, "WAF tab should render some content");
    }

    #[test]
    fn test_render_buffer_not_all_spaces() {
        let mut app = create_test_app();
        app.current_tab = Tab::Fuzz;
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).expect("Failed to create terminal");
        terminal
            .draw(|f| ui::draw(f, &mut app))
            .expect("test render failed");
        let buf = terminal.backend().buffer();
        let space_count = buf
            .content
            .iter()
            .filter(|cell| cell.symbol() == " ")
            .count();
        let total = buf.content.len();
        assert!(
            space_count < total,
            "Buffer should have non-space content (spaces: {}, total: {})",
            space_count,
            total
        );
    }

    #[test]
    fn test_render_at_large_width_has_content() {
        let mut app = create_test_app();
        app.current_tab = Tab::Scan;
        let backend = TestBackend::new(200, 40);
        let mut terminal = Terminal::new(backend).expect("Failed to create terminal");
        terminal
            .draw(|f| ui::draw(f, &mut app))
            .expect("test render failed");
        let buf = terminal.backend().buffer();
        let has_content = buf.content.iter().any(|cell| !cell.symbol().is_empty());
        assert!(has_content, "Scan tab at large size should render content");
    }

    #[test]
    fn test_render_all_tabs_produce_content() {
        let all_tabs = Tab::all();
        for tab in all_tabs {
            let mut app = create_test_app();
            app.current_tab = *tab;
            let backend = TestBackend::new(80, 24);
            let mut terminal = Terminal::new(backend).expect("Failed to create terminal");
            terminal
                .draw(|f| ui::draw(f, &mut app))
                .expect("test render failed");
            let buf = terminal.backend().buffer();
            let has_content = buf.content.iter().any(|cell| !cell.symbol().is_empty());
            assert!(has_content, "Tab {:?} should render some content", tab);
        }
    }
}
