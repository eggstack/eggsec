use rustc_hash::FxHashMap;
use std::sync::Arc;

use crate::help::{CommandPaletteResult, HelpCommand, HelpSection};
use crate::tabs::Tab;

pub struct StaticHelpData {
    pub sections: FxHashMap<Tab, HelpSection>,
    pub global_commands: Vec<HelpCommand>,
    pub command_palette_entries: Arc<Vec<CommandPaletteResult>>,
}

/// Palette command name for each tab. These names are the command dispatch
/// contract, so they stay hand-written and are deliberately *not* the tabs'
/// `stable_id`s (e.g. "ports" -> `Tab::ScanPorts`). Tab ordering here is
/// irrelevant; the jump shortcut comes from the tab's real visible index.
const TAB_PALETTE_COMMANDS: &[(&str, Tab)] = &[
    ("recon", Tab::Recon),
    ("load", Tab::Load),
    ("ports", Tab::ScanPorts),
    ("endpoints", Tab::ScanEndpoints),
    ("fingerprint", Tab::Fingerprint),
    ("fuzz", Tab::Fuzz),
    ("waf", Tab::Waf),
    ("wafstress", Tab::WafStress),
    ("pipeline", Tab::Scan),
    ("resume", Tab::Resume),
    ("proxy", Tab::Proxy),
    ("packet", Tab::Packet),
    ("graphql", Tab::GraphQl),
    ("oauth", Tab::OAuth),
    ("auth-test", Tab::Auth),
    ("cluster", Tab::Cluster),
    ("stress", Tab::Stress),
    ("report", Tab::Report),
    ("nse", Tab::Nse),
    ("settings", Tab::Settings),
    ("history", Tab::History),
    ("dashboard", Tab::Dashboard),
    ("hunt", Tab::Hunt),
    ("browser", Tab::Browser),
    ("compliance", Tab::Compliance),
    ("storage", Tab::Storage),
    ("integrations", Tab::Integrations),
    ("workflow", Tab::Workflow),
    ("vuln", Tab::Vuln),
    ("wireless", Tab::Wireless),
    #[cfg(feature = "wireless")]
    ("ble", Tab::Ble),
    ("db-pentest", Tab::DbPentest),
    ("intercept", Tab::Intercept),
    ("c2", Tab::C2),
];

/// The single-key shortcut that jumps to `tab` in normal mode, or `None` when
/// the tab has no digit shortcut (feature-gated out, or past the 10th visible
/// tab, which `Ctrl+X` quick switch covers).
///
/// Mirrors `KeyHandler::decode_normal_mode_input`: `1`-`9` select visible
/// indices 0-8 and `0` selects index 9.
fn tab_jump_shortcut(tab: Tab) -> Option<String> {
    let index = tab.visible_index()?;
    match index {
        // `1`-`9` select visible indices 0-8, in order.
        0..=8 => Some(char::from(b'1' + u8::try_from(index).unwrap_or(0)).to_string()),
        // `0` selects the 10th visible tab.
        9 => Some("0".to_string()),
        // Past the 10th visible tab there is no digit binding; Ctrl+X quick
        // switch is the documented route.
        _ => None,
    }
}

pub fn get_static_help_data() -> StaticHelpData {
    let mut sections = FxHashMap::default();

    sections.insert(
        Tab::Recon,
        HelpSection {
            title: "Reconnaissance".to_string(),
            content: "Gather target information: subdomains, DNS records, technologies, SSL certificates, wayback data, cloud assets, threat intelligence, and CVEs.".to_string(),
            commands: vec![
                HelpCommand { key: "Enter".to_string(), description: "Start scan".to_string(), category: "Action".to_string() },
                HelpCommand { key: "e".to_string(), description: "Export results".to_string(), category: "Export".to_string() },
                HelpCommand { key: "Tab".to_string(), description: "Toggle target input".to_string(), category: "Navigation".to_string() },
            ],
        },
    );

    sections.insert(
        Tab::Load,
        HelpSection {
            title: "Load Testing".to_string(),
            content:
                "HTTP load testing with configurable concurrency, duration, and request patterns. Use Tab to navigate between target input, method selector, and results."
                    .to_string(),
            commands: vec![
                HelpCommand {
                    key: "Enter".to_string(),
                    description: "Start load test".to_string(),
                    category: "Action".to_string(),
                },
                HelpCommand {
                    key: "Tab".to_string(),
                    description: "Move focus".to_string(),
                    category: "Navigation".to_string(),
                },
                HelpCommand {
                    key: "Ctrl+Z".to_string(),
                    description: "Pause/Resume task".to_string(),
                    category: "Control".to_string(),
                },
                HelpCommand {
                    key: "Space".to_string(),
                    description: "Toggle help (global shortcut, not tab-specific)".to_string(),
                    category: "Control".to_string(),
                },
            ],
        },
    );

    sections.insert(
        Tab::ScanPorts,
        HelpSection {
            title: "Port Scanning".to_string(),
            content: "TCP/UDP port scanning. The tab exposes no scan-type control; the canonical SYN scan applies. Use --spoof for decoy scanning.".to_string(),
            commands: vec![
                HelpCommand { key: "Enter".to_string(), description: "Start scan".to_string(), category: "Action".to_string() },
            ],
        },
    );

    sections.insert(
        Tab::ScanEndpoints,
        HelpSection {
            title: "Endpoint Discovery".to_string(),
            content: "Directory and file discovery using wordlists. Supports recursive scanning."
                .to_string(),
            commands: vec![HelpCommand {
                key: "Enter".to_string(),
                description: "Start scan".to_string(),
                category: "Action".to_string(),
            }],
        },
    );

    sections.insert(
        Tab::Fingerprint,
        HelpSection {
            title: "Service Fingerprinting".to_string(),
            content: "Identify services and technologies running on target ports.".to_string(),
            commands: vec![HelpCommand {
                key: "Enter".to_string(),
                description: "Start fingerprinting".to_string(),
                category: "Action".to_string(),
            }],
        },
    );

    sections.insert(
        Tab::Fuzz,
        HelpSection {
            title: "Fuzzing".to_string(),
            content: "Web application fuzzing with multiple payload types: SQLi, XSS, Command Injection, SSTI, XXE, etc. Tab cycles through target input, method selector, payload selector, and results."
                .to_string(),
            commands: vec![
                HelpCommand { key: "Enter".to_string(), description: "Start fuzzing".to_string(), category: "Action".to_string() },
                HelpCommand { key: "Tab".to_string(), description: "Move focus".to_string(), category: "Navigation".to_string() },
                HelpCommand { key: "Up/Down".to_string(), description: "Navigate selector".to_string(), category: "Navigation".to_string() },
                HelpCommand { key: "Esc".to_string(), description: "Close selector".to_string(), category: "Navigation".to_string() },
            ],
        },
    );

    sections.insert(
        Tab::Waf,
        HelpSection {
            title: "WAF Detection".to_string(),
            content:
                "Detect and identify Web Application Firewalls. Use payload testing to bypass."
                    .to_string(),
            commands: vec![HelpCommand {
                key: "Enter".to_string(),
                description: "Start detection".to_string(),
                category: "Action".to_string(),
            }],
        },
    );

    sections.insert(
        Tab::WafStress,
        HelpSection {
            title: "WAF Stress Testing".to_string(),
            content: "Stress test WAFs with high-volume requests to test resilience.".to_string(),
            commands: vec![HelpCommand {
                key: "Enter".to_string(),
                description: "Start stress test".to_string(),
                category: "Action".to_string(),
            }],
        },
    );

    sections.insert(
        Tab::Scan,
        HelpSection {
            title: "Pipeline Scan".to_string(),
            content:
                "Run multiple scan types in sequence: port scan -> endpoint discovery -> fuzzing. Tab cycles through profile selector, target input, and results."
                    .to_string(),
            commands: vec![
                HelpCommand {
                    key: "Enter".to_string(),
                    description: "Start pipeline".to_string(),
                    category: "Action".to_string(),
                },
                HelpCommand {
                    key: "Tab".to_string(),
                    description: "Move focus".to_string(),
                    category: "Navigation".to_string(),
                },
                HelpCommand {
                    key: "Up/Down".to_string(),
                    description: "Navigate selector".to_string(),
                    category: "Navigation".to_string(),
                },
            ],
        },
    );

    sections.insert(
        Tab::Resume,
        HelpSection {
            title: "Session Resume".to_string(),
            content: "Resume a previous scan session from saved state.".to_string(),
            commands: vec![
                HelpCommand {
                    key: "Enter".to_string(),
                    description: "Load session".to_string(),
                    category: "Action".to_string(),
                },
                HelpCommand {
                    key: "l".to_string(),
                    description: "List sessions".to_string(),
                    category: "View".to_string(),
                },
            ],
        },
    );

    sections.insert(
        Tab::Proxy,
        HelpSection {
            title: "Proxy".to_string(),
            content: "Start an HTTP proxy server to intercept and modify traffic.".to_string(),
            commands: vec![
                HelpCommand {
                    key: "Enter".to_string(),
                    description: "Start proxy".to_string(),
                    category: "Action".to_string(),
                },
                HelpCommand {
                    key: "s".to_string(),
                    description: "View statistics".to_string(),
                    category: "View".to_string(),
                },
            ],
        },
    );

    sections.insert(
        Tab::Packet,
        HelpSection {
            title: "Packet Crafting".to_string(),
            content: "Craft and send raw packets with custom headers and payloads.".to_string(),
            commands: vec![HelpCommand {
                key: "Enter".to_string(),
                description: "Send packet".to_string(),
                category: "Action".to_string(),
            }],
        },
    );

    sections.insert(
        Tab::GraphQl,
        HelpSection {
            title: "GraphQL Testing".to_string(),
            content:
                "Test GraphQL endpoints for introspection, query injection, and depth limit bypass."
                    .to_string(),
            commands: vec![
                HelpCommand {
                    key: "Enter".to_string(),
                    description: "Start test".to_string(),
                    category: "Action".to_string(),
                },
                HelpCommand {
                    key: "i".to_string(),
                    description: "Introspection".to_string(),
                    category: "Test".to_string(),
                },
            ],
        },
    );

    sections.insert(
        Tab::OAuth,
        HelpSection {
            title: "OAuth Testing".to_string(),
            content: "Test OAuth/OIDC authorization endpoints for security misconfigurations."
                .to_string(),
            commands: vec![HelpCommand {
                key: "Enter".to_string(),
                description: "Start test".to_string(),
                category: "Action".to_string(),
            }],
        },
    );

    sections.insert(
        Tab::Auth,
        HelpSection {
            title: "Auth Test".to_string(),
            content: "Authentication control validation (defense-lab only)".to_string(),
            commands: vec![
                HelpCommand {
                    key: "Enter".to_string(),
                    description: "Start authentication testing".to_string(),
                    category: "Action".to_string(),
                },
                HelpCommand {
                    key: "Esc".to_string(),
                    description: "Stop testing".to_string(),
                    category: "Control".to_string(),
                },
                HelpCommand {
                    key: "Tab".to_string(),
                    description: "Next field".to_string(),
                    category: "Navigation".to_string(),
                },
                HelpCommand {
                    key: "Shift+Tab".to_string(),
                    description: "Previous field".to_string(),
                    category: "Navigation".to_string(),
                },
            ],
        },
    );

    sections.insert(
        Tab::C2,
        HelpSection {
            title: "C2 Campaign".to_string(),
            content: "C2 campaign simulation (defense-lab only). Beacons, tasking, OPSEC scoring, attack graph.".to_string(),
            commands: vec![
                HelpCommand { key: "Enter".to_string(), description: "Start C2 simulation".to_string(), category: "Action".to_string() },
                HelpCommand { key: "Esc".to_string(), description: "Stop simulation".to_string(), category: "Control".to_string() },
                HelpCommand { key: "Tab".to_string(), description: "Next field".to_string(), category: "Navigation".to_string() },
                HelpCommand { key: "Shift+Tab".to_string(), description: "Previous field".to_string(), category: "Navigation".to_string() },
            ],
        },
    );

    sections.insert(
        Tab::Cluster,
        HelpSection {
            title: "Cluster".to_string(),
            content: "Manage distributed scanning cluster. Worker mode connects to a coordinator; Coordinator mode runs the master node. Use Tab to navigate between Mode selector, Inputs, and Results."
                .to_string(),
            commands: vec![
                HelpCommand {
                    key: "Tab".to_string(),
                    description: "Move focus to next area".to_string(),
                    category: "Navigation".to_string(),
                },
                HelpCommand {
                    key: "Enter".to_string(),
                    description: "Select/open selector".to_string(),
                    category: "Action".to_string(),
                },
                HelpCommand {
                    key: "Esc".to_string(),
                    description: "Close dropdown".to_string(),
                    category: "Navigation".to_string(),
                },
                HelpCommand {
                    key: "Up/Down".to_string(),
                    description: "Navigate selector options".to_string(),
                    category: "Navigation".to_string(),
                },
            ],
        },
    );

    sections.insert(
        Tab::Stress,
        HelpSection {
            title: "Stress Testing".to_string(),
            content:
                "Stress test targets with high-volume requests. Supports various attack patterns."
                    .to_string(),
            commands: vec![HelpCommand {
                key: "Enter".to_string(),
                description: "Start stress test".to_string(),
                category: "Action".to_string(),
            }],
        },
    );

    sections.insert(
        Tab::Report,
        HelpSection {
            title: "Reporting".to_string(),
            content: "Generate reports in various formats: JSON, HTML, Markdown, SARIF, JUnit. Tab cycles through format selector, input fields, and results."
                .to_string(),
            commands: vec![
                HelpCommand {
                    key: "Enter".to_string(),
                    description: "Generate report".to_string(),
                    category: "Action".to_string(),
                },
                HelpCommand {
                    key: "Tab".to_string(),
                    description: "Move focus".to_string(),
                    category: "Navigation".to_string(),
                },
                HelpCommand {
                    key: "Up/Down".to_string(),
                    description: "Navigate selector".to_string(),
                    category: "Navigation".to_string(),
                },
            ],
        },
    );

    sections.insert(
        Tab::Nse,
        HelpSection {
            title: "NSE Scripts".to_string(),
            content: "Run Nmap NSE scripts for advanced enumeration.".to_string(),
            commands: vec![HelpCommand {
                key: "Enter".to_string(),
                description: "Run scripts".to_string(),
                category: "Action".to_string(),
            }],
        },
    );

    sections.insert(
        Tab::Settings,
        HelpSection {
            title: "Settings".to_string(),
            content:
                "Configure global options: HTTP settings, timeouts, proxies, API keys, wordlists."
                    .to_string(),
            commands: vec![
                HelpCommand {
                    key: "s".to_string(),
                    description: "Save settings".to_string(),
                    category: "Action".to_string(),
                },
                HelpCommand {
                    key: "r".to_string(),
                    description: "Reset to defaults".to_string(),
                    category: "Action".to_string(),
                },
            ],
        },
    );

    sections.insert(
        Tab::History,
        HelpSection {
            title: "History".to_string(),
            content: "View scan history and results from previous sessions.".to_string(),
            commands: vec![
                HelpCommand {
                    key: "Enter".to_string(),
                    description: "View details".to_string(),
                    category: "View".to_string(),
                },
                HelpCommand {
                    key: "d".to_string(),
                    description: "Delete entry".to_string(),
                    category: "Action".to_string(),
                },
                HelpCommand {
                    key: "r".to_string(),
                    description: "Clear all".to_string(),
                    category: "Action".to_string(),
                },
            ],
        },
    );

    sections.insert(
        Tab::Dashboard,
        HelpSection {
            title: "Dashboard".to_string(),
            content: "Overview of all scan results, findings summary, and statistics.".to_string(),
            commands: vec![
                HelpCommand {
                    key: "Enter".to_string(),
                    description: "View details".to_string(),
                    category: "View".to_string(),
                },
                HelpCommand {
                    key: "f".to_string(),
                    description: "Filter by severity".to_string(),
                    category: "Filter".to_string(),
                },
            ],
        },
    );

    sections.insert(
        Tab::Hunt,
        HelpSection {
            title: "Vulnerability Hunting".to_string(),
            content: "Advanced vulnerability hunting with intelligent discovery rules.".to_string(),
            commands: vec![HelpCommand {
                key: "Enter".to_string(),
                description: "Start hunting".to_string(),
                category: "Action".to_string(),
            }],
        },
    );

    sections.insert(
        Tab::Browser,
        HelpSection {
            title: "Headless Browser".to_string(),
            content: "Headless browser testing for modern single-page applications.".to_string(),
            commands: vec![HelpCommand {
                key: "Enter".to_string(),
                description: "Open browser".to_string(),
                category: "Action".to_string(),
            }],
        },
    );

    sections.insert(
        Tab::Compliance,
        HelpSection {
            title: "Compliance".to_string(),
            content: "Generate compliance reports for various standards (OWASP, PCI, etc.)."
                .to_string(),
            commands: vec![HelpCommand {
                key: "Enter".to_string(),
                description: "Run check".to_string(),
                category: "Action".to_string(),
            }],
        },
    );

    sections.insert(
        Tab::Storage,
        HelpSection {
            title: "Database Storage".to_string(),
            content: "Manage database storage for scan results and findings.".to_string(),
            commands: vec![HelpCommand {
                key: "Enter".to_string(),
                description: "Query DB".to_string(),
                category: "Action".to_string(),
            }],
        },
    );

    sections.insert(
        Tab::Integrations,
        HelpSection {
            title: "Integrations".to_string(),
            content: "Integrate with issue trackers and external security tools.".to_string(),
            commands: vec![HelpCommand {
                key: "Enter".to_string(),
                description: "Sync findings".to_string(),
                category: "Action".to_string(),
            }],
        },
    );

    sections.insert(
        Tab::Workflow,
        HelpSection {
            title: "Workflow".to_string(),
            content: "Manage security finding lifecycles and remediation workflows.".to_string(),
            commands: vec![HelpCommand {
                key: "Enter".to_string(),
                description: "Update status".to_string(),
                category: "Action".to_string(),
            }],
        },
    );

    sections.insert(
        Tab::Vuln,
        HelpSection {
            title: "Vulnerability Management".to_string(),
            content: "Track and prioritize vulnerabilities across multiple targets.".to_string(),
            commands: vec![HelpCommand {
                key: "Enter".to_string(),
                description: "Manage findings".to_string(),
                category: "Action".to_string(),
            }],
        },
    );

    #[cfg(feature = "wireless")]
    sections.insert(
        Tab::Wireless,
        HelpSection {
            title: "Wireless Scanning".to_string(),
            content: "Scan wireless networks for security issues. Detects Open, WEP, WPA, WPA2, WPA3, and Enterprise (802.1X) networks.".to_string(),
            commands: vec![
                HelpCommand { key: "Enter".to_string(), description: "Start scan; on results, rescan or port-scan selection".to_string(), category: "Action".to_string() },
                HelpCommand { key: "m".to_string(), description: "Cycle Wi‑Fi / LAN / adapter inventory".to_string(), category: "Navigation".to_string() },
                HelpCommand { key: "j/k".to_string(), description: "Select network or LAN host in results".to_string(), category: "Navigation".to_string() },
                HelpCommand { key: "p".to_string(), description: "Open Packet capture for selection".to_string(), category: "Navigation".to_string() },
                HelpCommand { key: "Tab".to_string(), description: "Toggle focus".to_string(), category: "Navigation".to_string() },
                HelpCommand { key: "Esc".to_string(), description: "Stop scan".to_string(), category: "Control".to_string() },
            ],
        },
    );

    #[cfg(feature = "wireless")]
    sections.insert(
        Tab::Ble,
        HelpSection {
            title: "BLE discovery".to_string(),
            content:
                "Passive Bluetooth Low Energy device discovery (bluetoothctl / system_profiler)."
                    .to_string(),
            commands: vec![
                HelpCommand {
                    key: "Enter".to_string(),
                    description: "Start or repeat BLE scan".to_string(),
                    category: "Action".to_string(),
                },
                HelpCommand {
                    key: "j/k".to_string(),
                    description: "Select device".to_string(),
                    category: "Navigation".to_string(),
                },
                HelpCommand {
                    key: "p".to_string(),
                    description: "Open Packet capture with BLE filter".to_string(),
                    category: "Navigation".to_string(),
                },
                HelpCommand {
                    key: "Esc".to_string(),
                    description: "Stop scan".to_string(),
                    category: "Control".to_string(),
                },
            ],
        },
    );

    // Phase 2.6: every visible tab must have a help section derived from the
    // same surface spec. DbPentest/Intercept were missing (palette drift).
    #[cfg(feature = "db-pentest")]
    sections.insert(
        Tab::DbPentest,
        HelpSection {
            title: "Db Pentest".to_string(),
            content: "Direct database pentesting (Postgres/MySQL/MSSQL) — defense-lab only."
                .to_string(),
            commands: vec![
                HelpCommand {
                    key: "Enter".to_string(),
                    description: "Run db pentest".to_string(),
                    category: "Action".to_string(),
                },
                HelpCommand {
                    key: "Tab".to_string(),
                    description: "Toggle focus".to_string(),
                    category: "Navigation".to_string(),
                },
                HelpCommand {
                    key: "Esc".to_string(),
                    description: "Stop".to_string(),
                    category: "Control".to_string(),
                },
            ],
        },
    );

    #[cfg(feature = "web-proxy")]
    sections.insert(
        Tab::Intercept,
        HelpSection {
            title: "Intercept".to_string(),
            content: "Interactive web proxy traffic interception (defense-lab only).".to_string(),
            commands: vec![
                HelpCommand {
                    key: "Enter".to_string(),
                    description: "Start/stop intercept".to_string(),
                    category: "Action".to_string(),
                },
                HelpCommand {
                    key: "Tab".to_string(),
                    description: "Toggle focus".to_string(),
                    category: "Navigation".to_string(),
                },
                HelpCommand {
                    key: "Esc".to_string(),
                    description: "Stop".to_string(),
                    category: "Control".to_string(),
                },
            ],
        },
    );

    let global_commands = vec![
        HelpCommand {
            key: "Ctrl+C".to_string(),
            description: "Stop current operation".to_string(),
            category: "Control".to_string(),
        },
        HelpCommand {
            key: "q".to_string(),
            description: "Quit application (when idle)".to_string(),
            category: "Control".to_string(),
        },
        HelpCommand {
            key: "s".to_string(),
            description: "Save settings (Settings tab)".to_string(),
            category: "Settings".to_string(),
        },
        HelpCommand {
            key: "r".to_string(),
            description: "Reset current tab".to_string(),
            category: "Navigation".to_string(),
        },
        HelpCommand {
            key: "Space, Ctrl+/".to_string(),
            description: "Toggle help".to_string(),
            category: "Navigation".to_string(),
        },
        HelpCommand {
            key: "Ctrl+P".to_string(),
            description: "Open command palette".to_string(),
            category: "Navigation".to_string(),
        },
        HelpCommand {
            key: "/".to_string(),
            description: "Toggle search".to_string(),
            category: "Navigation".to_string(),
        },
        HelpCommand {
            key: "Ctrl+U/D".to_string(),
            description: "Page up/down".to_string(),
            category: "Navigation".to_string(),
        },
        HelpCommand {
            key: "gg/G".to_string(),
            description: "Go to top/bottom".to_string(),
            category: "Navigation".to_string(),
        },
        HelpCommand {
            key: "Ctrl+Z".to_string(),
            description: "Pause/Resume".to_string(),
            category: "Control".to_string(),
        },
        HelpCommand {
            key: "Ctrl+T".to_string(),
            description: "Cycle to next theme (alphabetical)".to_string(),
            category: "Settings".to_string(),
        },
        HelpCommand {
            key: "Ctrl+V".to_string(),
            description: "Paste from clipboard".to_string(),
            category: "Edit".to_string(),
        },
    ];

    let mut palette_entries: Vec<CommandPaletteResult> = vec![
        CommandPaletteResult {
            command: "quit".to_string(),
            description: "Exit the application".to_string(),
            category: "System".to_string(),
            shortcut: Some("q".to_string()),
        },
        CommandPaletteResult {
            command: "stop".to_string(),
            description: "Stop active task (alias: stop-task)".to_string(),
            category: "System".to_string(),
            shortcut: Some("Ctrl+C".to_string()),
        },
        CommandPaletteResult {
            command: "pause".to_string(),
            description: "Pause active task".to_string(),
            category: "System".to_string(),
            shortcut: Some("Ctrl+Z".to_string()),
        },
        CommandPaletteResult {
            command: "resume".to_string(),
            description: "Resume paused task".to_string(),
            category: "System".to_string(),
            shortcut: Some("Ctrl+Y".to_string()),
        },
        CommandPaletteResult {
            command: "resume-task".to_string(),
            description: "Resume paused task".to_string(),
            category: "System".to_string(),
            shortcut: Some("Ctrl+Y".to_string()),
        },
        CommandPaletteResult {
            command: "pause-task".to_string(),
            description: "Pause active task".to_string(),
            category: "System".to_string(),
            shortcut: Some("Ctrl+Z".to_string()),
        },
        CommandPaletteResult {
            command: "jump-active".to_string(),
            description: "Jump to active task tab (if any)".to_string(),
            category: "System".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "doctor".to_string(),
            description: "Show platform prerequisites (doctor)".to_string(),
            category: "System".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "reset".to_string(),
            description: "Reset current tab".to_string(),
            category: "Navigation".to_string(),
            shortcut: Some("r".to_string()),
        },
        CommandPaletteResult {
            command: "save".to_string(),
            description: "Save settings".to_string(),
            category: "Settings".to_string(),
            shortcut: Some("s".to_string()),
        },
        CommandPaletteResult {
            command: "help".to_string(),
            description: "Toggle help overlay".to_string(),
            category: "Navigation".to_string(),
            shortcut: Some("Space, Ctrl+/".to_string()),
        },
        CommandPaletteResult {
            command: "help-current".to_string(),
            description: "Open help for current tab".to_string(),
            category: "Navigation".to_string(),
            shortcut: Some("Space, Ctrl+/".to_string()),
        },
        CommandPaletteResult {
            command: "search".to_string(),
            description: "Toggle search (local)".to_string(),
            category: "Navigation".to_string(),
            shortcut: Some("/".to_string()),
        },
        CommandPaletteResult {
            command: "global-search".to_string(),
            description: "Toggle global search".to_string(),
            category: "Navigation".to_string(),
            shortcut: Some("Ctrl+F".to_string()),
        },
        CommandPaletteResult {
            command: "open-search".to_string(),
            description: "Toggle search".to_string(),
            category: "Navigation".to_string(),
            shortcut: Some("/".to_string()),
        },
        CommandPaletteResult {
            command: "palette".to_string(),
            description: "Open command palette".to_string(),
            category: "Navigation".to_string(),
            shortcut: Some("Ctrl+P".to_string()),
        },
        CommandPaletteResult {
            command: "export".to_string(),
            description: "Export results".to_string(),
            category: "Data".to_string(),
            shortcut: Some("e".to_string()),
        },
        CommandPaletteResult {
            command: "cycle-export".to_string(),
            description: "Cycle export format".to_string(),
            category: "Data".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "theme".to_string(),
            description: "Cycle to next theme (alphabetical)".to_string(),
            category: "Appearance".to_string(),
            shortcut: Some("Ctrl+T".to_string()),
        },
        CommandPaletteResult {
            command: "recon".to_string(),
            description: "Go to Reconnaissance".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "load".to_string(),
            description: "Go to Load Testing".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "ports".to_string(),
            description: "Go to Port Scanning".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "endpoints".to_string(),
            description: "Go to Endpoint Discovery".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "fingerprint".to_string(),
            description: "Go to Service Fingerprinting".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "fuzz".to_string(),
            description: "Go to Fuzzing".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "waf".to_string(),
            description: "Go to WAF Detection".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "wafstress".to_string(),
            description: "Go to WAF Stress Testing".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "pipeline".to_string(),
            description: "Go to Pipeline Scan".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "resume".to_string(),
            description: "Go to Session Resume".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "proxy".to_string(),
            description: "Go to Proxy".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "packet".to_string(),
            description: "Go to Packet Crafting".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "graphql".to_string(),
            description: "Go to GraphQL Testing".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "oauth".to_string(),
            description: "Go to OAuth Testing".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "cluster".to_string(),
            description: "Go to Cluster".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "auth-test".to_string(),
            description: "Go to Auth Test".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "stress".to_string(),
            description: "Go to Stress Testing".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "report".to_string(),
            description: "Go to Reporting".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "nse".to_string(),
            description: "Go to NSE Scripts".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "settings".to_string(),
            description: "Go to Settings".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "history".to_string(),
            description: "Go to History".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "dashboard".to_string(),
            description: "Go to Dashboard".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "hunt".to_string(),
            description: "Go to Vulnerability Hunting".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "browser".to_string(),
            description: "Go to Headless Browser".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "compliance".to_string(),
            description: "Go to Compliance".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "storage".to_string(),
            description: "Go to Database Storage".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "integrations".to_string(),
            description: "Go to Integrations".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "workflow".to_string(),
            description: "Go to Workflow".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "vuln".to_string(),
            description: "Go to Vulnerability Management".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        // Phase 2: previously missing tab entries now derived from the same
        // surface metadata (`TabSpec::palette_command`). They are filtered by
        // `filter_commands_by_availability` when the feature is disabled.
        CommandPaletteResult {
            command: "wireless".to_string(),
            description: "Go to Wireless".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        #[cfg(feature = "wireless")]
        CommandPaletteResult {
            command: "ble".to_string(),
            description: "Go to BLE discovery".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "db-pentest".to_string(),
            description: "Go to Db Pentest".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "intercept".to_string(),
            description: "Go to Intercept".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "c2".to_string(),
            description: "Go to C2".to_string(),
            category: "Tabs".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "next-tab".to_string(),
            description: "Go to next tab".to_string(),
            category: "Navigation".to_string(),
            shortcut: Some("n".to_string()),
        },
        CommandPaletteResult {
            command: "prev-tab".to_string(),
            description: "Go to previous tab".to_string(),
            category: "Navigation".to_string(),
            shortcut: Some("p".to_string()),
        },
        CommandPaletteResult {
            command: "page-up".to_string(),
            description: "Page up".to_string(),
            category: "Navigation".to_string(),
            shortcut: Some("Ctrl+U".to_string()),
        },
        CommandPaletteResult {
            command: "page-down".to_string(),
            description: "Page down".to_string(),
            category: "Navigation".to_string(),
            shortcut: Some("Ctrl+D".to_string()),
        },
        CommandPaletteResult {
            command: "http-options".to_string(),
            description: "View HTTP options".to_string(),
            category: "Settings".to_string(),
            shortcut: None,
        },
        CommandPaletteResult {
            command: "run".to_string(),
            description: "Run current tab/action (Enter)".to_string(),
            category: "Action".to_string(),
            shortcut: Some("Enter".to_string()),
        },
        CommandPaletteResult {
            command: "run-current".to_string(),
            description: "Run current tab/action".to_string(),
            category: "Action".to_string(),
            shortcut: Some("Enter".to_string()),
        },
        CommandPaletteResult {
            command: "quick-switch".to_string(),
            description: "Open quick switch".to_string(),
            category: "Navigation".to_string(),
            shortcut: Some("Ctrl+X".to_string()),
        },
        CommandPaletteResult {
            command: "open-quick".to_string(),
            description: "Open quick switch".to_string(),
            category: "Navigation".to_string(),
            shortcut: Some("Ctrl+X".to_string()),
        },
        CommandPaletteResult {
            command: "copy-cli".to_string(),
            description: "Copy CLI equivalent of current tab".to_string(),
            category: "Data".to_string(),
            shortcut: None,
        },
        // Phase 2.8: `reload-scope` removed from discoverable palette/help.
        // Safe live reload is out of scope; direct `reload-scope` invocation
        // explains the restart-required contract. Do not re-add here.
        CommandPaletteResult {
            command: "save-settings".to_string(),
            description: "Save settings (contextual on Settings)".to_string(),
            category: "Settings".to_string(),
            shortcut: Some("s".to_string()),
        },
        CommandPaletteResult {
            command: "clear-history".to_string(),
            description: "Clear history (contextual on History)".to_string(),
            category: "Data".to_string(),
            shortcut: Some("r".to_string()),
        },
        CommandPaletteResult {
            command: "delete-history".to_string(),
            description: "Delete history entry (contextual on History)".to_string(),
            category: "Data".to_string(),
            shortcut: Some("d".to_string()),
        },
    ];

    // Tab jump shortcuts are derived from the same rule the key handler uses,
    // rather than hand-numbered. The hand-written table was off by one for
    // every tab and advertised two-digit shortcuts ("10".."27") that no single
    // keystroke can produce.
    for entry in &mut palette_entries {
        if let Some(tab) = TAB_PALETTE_COMMANDS
            .iter()
            .find(|(cmd, _)| *cmd == entry.command.as_str())
            .map(|(_, tab)| *tab)
        {
            entry.shortcut = tab_jump_shortcut(tab);
        }
    }

    let command_palette_entries = Arc::new(palette_entries);

    StaticHelpData {
        sections,
        global_commands,
        command_palette_entries,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: the tab jump column was hand-numbered from zero, so every
    /// label was off by one against the key handler (which maps 1-9 to visible
    /// indices 0-8 and 0 to index 9), and tabs past the tenth advertised
    /// two-digit shortcuts no single keystroke can produce.
    #[test]
    fn tab_palette_shortcuts_match_the_key_handler_mapping() {
        let entries = get_static_help_data();
        for tab in Tab::all() {
            let entry = entries
                .command_palette_entries
                .iter()
                .find(|e| {
                    TAB_PALETTE_COMMANDS
                        .iter()
                        .any(|(cmd, t)| *t == *tab && *cmd == e.command.as_str())
                })
                .unwrap_or_else(|| panic!("no palette command for {tab:?}"));

            let index = tab
                .visible_index()
                .unwrap_or_else(|| panic!("{tab:?} has no visible index"));
            let expected: Option<String> = match index {
                0..=8 => Some(char::from(b'1' + u8::try_from(index).unwrap_or(0)).to_string()),
                9 => Some("0".to_string()),
                _ => None,
            };
            assert_eq!(
                entry.shortcut, expected,
                "wrong shortcut advertised for {tab:?} (visible index {index})"
            );
            // No entry may advertise a multi-character digit sequence, which
            // cannot be typed as a single key.
            if let Some(s) = &entry.shortcut {
                assert!(
                    !(s.len() > 1 && s.chars().all(|c| c.is_ascii_digit())),
                    "{tab:?} advertises unpressable shortcut {s:?}"
                );
            }
        }
    }

    /// Every advertised shortcut must be a real binding. Ctrl+Q was advertised
    /// for quick switch while the handler binds Ctrl+X, so the documented key
    /// did nothing.
    #[test]
    fn quick_switch_advertises_the_implemented_binding() {
        let entries = get_static_help_data();
        for cmd in ["quick-switch", "open-quick"] {
            let entry = entries
                .command_palette_entries
                .iter()
                .find(|e| e.command == cmd)
                .unwrap_or_else(|| panic!("missing {cmd}"));
            assert_eq!(entry.shortcut.as_deref(), Some("Ctrl+X"), "for {cmd}");
        }
        assert!(
            !entries
                .command_palette_entries
                .iter()
                .any(|e| e.shortcut.as_deref() == Some("Ctrl+Q")),
            "Ctrl+Q is not a binding anywhere in the key handler"
        );
    }
}
