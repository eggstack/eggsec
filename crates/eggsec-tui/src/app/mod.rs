pub(crate) mod action;
pub(crate) mod action_hints;
pub(crate) mod apply;
pub(crate) mod bookmarks;
pub(crate) mod command;
pub(crate) mod confirmation;
pub(crate) mod dispatch;
pub(crate) mod enforcement;
pub(crate) mod enforcement_facade;
pub(crate) mod error;
pub(crate) mod export;
pub(crate) mod help_config;
pub(crate) mod input;
pub(crate) mod key_handler;
pub(crate) mod navigation;
pub(crate) mod operation;
mod options;
pub(crate) mod overlay;
pub(crate) mod palette;
pub(crate) mod runner;
pub(crate) mod runtime_adapter;
pub(crate) mod state;
pub(crate) mod state_update;
#[cfg(test)]
pub(crate) mod surface_wiring;
pub(crate) mod tab_error;
pub(crate) mod tab_store;
pub(crate) mod task_dispatcher;
pub(crate) mod task_management;
pub(crate) mod task_runtime;
pub(crate) mod theme_runtime;
#[cfg(feature = "wireless")]
pub(crate) mod wireless_handoff;

pub use crate::state::create_shared_history;
pub use bookmarks::{get_bookmarked_tab_ids, is_bookmarked, toggle_bookmark};
pub use confirmation::PendingAction;
pub use enforcement::{TuiEnforcementState, TuiPreflightOutcomeKind, TuiPreflightResult};
pub use input::InputMode;
pub use key_handler::KeyHandler;
pub use notifications::{Notification, NotificationSeverity};
pub use options::GlobalHttpOptions;
pub use runner::{run, run_with_mode};
pub use state::{OverlayState, QuickSwitchState, SearchState, TaskState, ThemeLoadState};
pub use tab_store::TabStore;

pub(crate) use action::{CommandPaletteInput, QuickSwitchInput, UiAction};
pub(crate) use overlay::OverlayController;

pub(crate) mod notifications;

use crate::help::{CommandPalette, HelpManager};
use crate::runtime_client::RuntimeEventReceiverHandle;
use crate::runtime_client::TuiRuntimeClient;
use crate::session::{SessionConfig, SessionManager};
use crate::state::SharedHistory;
use crate::tabs;
use crate::tabs::{Tab, TabInput};
use crate::theme::{display_theme_name, ThemeManager};
use crate::RuntimeMode;
use crossterm::event::KeyCode;
use dispatch::TabDispatcher;
use eggsec::config::{
    confirmation_classes_for, ApprovedOperation, EnforcementError, ExecutionPolicy, LoadedScope,
    OperationDescriptor,
};
use eggsec::types::OutputFormat;
use rustc_hash::FxHashSet;

/// Generates simple delegation methods on App that forward to the current tab's
/// TabInput dispatcher, guarded by the help overlay check.
macro_rules! app_delegate {
    ($( pub fn $name:ident(&mut self) ; )*) => {
        $(
            pub fn $name(&mut self) {
                if self.overlay.show_help {
                    return;
                }
                self.dispatcher_mut().$name();
            }
        )*
    };
}

pub struct App {
    pub current_tab: Tab,
    pub should_quit: bool,
    pub mode: InputMode,
    pub session_manager: crate::session::SessionManager,
    pub last_auto_save: std::time::Instant,
    pub theme_manager: crate::theme::ThemeManager,
    pub tabs: TabStore,
    pub http_options: GlobalHttpOptions,
    pub history: SharedHistory,
    pub overlay: OverlayState,
    pub search: SearchState,
    pub quick_switch: QuickSwitchState,
    pub task_state: TaskState,
    pub pending_key: Option<KeyCode>,
    pub export_format: OutputFormat,
    pub help_manager: HelpManager,
    pub command_palette: Option<CommandPalette>,
    pub needs_redraw: bool,
    pub tab_scroll_offset: u16,
    pub last_tab_area_width: u16,
    pub bookmarks: FxHashSet<String>,
    pub theme_load: ThemeLoadState,

    /// Enforcement facade — owns evaluation, approval, and cached tokens.
    pub enforcement_state: enforcement_facade::EnforcementFacade,

    // -- Phase 5: runtime binding --
    /// Canonical runtime binding. Always present after init; holds the
    /// runtime handle. Session ID and event receiver are populated on
    /// first task submission.
    pub(crate) runtime_binding: RuntimeBinding,

    // -- Async bridges (temporary, cleared after sync in update()) --
    /// Pending session ID from async runtime creation.
    pub(crate) runtime_pending_session_id:
        Option<std::sync::Arc<std::sync::Mutex<Option<eggsec_runtime::SessionId>>>>,
    /// Pending event receiver from async runtime subscription.
    pub(crate) runtime_pending_event_rx:
        Option<std::sync::Arc<tokio::sync::Mutex<Option<eggsec_runtime::RuntimeEventReceiver>>>>,
    /// Pending submission failure message from the async submit bridge.
    ///
    /// Drained by `update()` into the per-tab error surface so a failed submit
    /// (or a submit that timed out) is visible in-frame instead of only in
    /// `tracing` output the rich TUI never shows.
    pub(crate) runtime_pending_error: Option<std::sync::Arc<std::sync::Mutex<Option<String>>>>,

    // -- Phase 3: executor context for dispatcher --
    /// Shared executor context holding per-task channel senders.
    /// The `TuiExecutor` reads this via `ArcSwap` before dispatching.
    pub(crate) executor_context:
        std::sync::Arc<arc_swap::ArcSwap<task_runtime::TuiDispatcherContext>>,

    // -- Phase 4: runtime event reducer --
    /// Maps runtime TaskIds to originating tabs and applies lifecycle events.
    pub(crate) runtime_adapter: runtime_adapter::TuiRuntimeAdapter,

    // -- Phase 8: runtime mode --
    /// Current runtime mode (embedded or daemon).
    pub(crate) runtime_mode: RuntimeMode,
    /// Runtime client for daemon mode. `None` when in embedded mode.
    pub(crate) runtime_client: Option<std::sync::Arc<dyn TuiRuntimeClient + Send + Sync>>,
}

/// Canonical runtime binding for the TUI.
///
/// Always present after init; holds the runtime handle. Session ID and
/// event receiver are populated on first task submission. The TUI queries
/// this for task lifecycle state rather than maintaining duplicate fields.
pub(crate) struct RuntimeBinding {
    /// Runtime handle for task lifecycle management.
    pub runtime: std::sync::Arc<eggsec_runtime::Runtime>,
    /// Session ID bound to the TUI's execution surface. `None` until first task.
    pub session_id: Option<eggsec_runtime::SessionId>,
    /// Receiver for runtime lifecycle events. `None` until first task.
    pub events: Option<eggsec_runtime::RuntimeEventReceiver>,
    /// Daemon event receiver handle for remote mode. `None` in embedded mode.
    pub daemon_event_handle: Option<RuntimeEventReceiverHandle>,
}

impl App {
    pub fn new(history: SharedHistory) -> Self {
        Self::new_inner(history, true)
    }

    pub fn new_for_testing(history: SharedHistory) -> Self {
        let session_manager = SessionManager::new(SessionConfig::default());
        let surface = eggsec::config::ExecutionSurface::TuiManual;
        let loaded_scope = LoadedScope::default_empty();
        let enforcement = eggsec::config::EnforcementContext::for_surface(
            surface,
            ExecutionPolicy::default(),
            loaded_scope.clone(),
        );
        let (dummy_progress_tx, _dummy_progress_rx) = tokio::sync::mpsc::channel(1);
        let (dummy_result_tx, _dummy_result_rx) = tokio::sync::mpsc::channel(1);
        let executor_context = std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(
            task_runtime::TuiDispatcherContext {
                progress_tx: dummy_progress_tx,
                result_tx: dummy_result_tx,
                scope: None,
            },
        )));
        let executor = task_runtime::TuiExecutor::new(executor_context.clone());
        let runtime = std::sync::Arc::new(eggsec_runtime::Runtime::new(
            eggsec_runtime::RuntimeConfig::default(),
            executor,
        ));
        let mut app = Self {
            current_tab: Tab::Recon,
            should_quit: false,
            mode: InputMode::Normal,
            session_manager,
            last_auto_save: std::time::Instant::now(),
            theme_manager: ThemeManager::new(),
            tabs: TabStore::new(),
            http_options: GlobalHttpOptions::default(),
            history,
            overlay: OverlayState::default(),
            search: SearchState::default(),
            quick_switch: QuickSwitchState::default(),
            task_state: TaskState::default(),
            pending_key: None,
            tab_scroll_offset: 0,
            last_tab_area_width: 80,
            export_format: OutputFormat::Json,
            help_manager: HelpManager::new(),
            command_palette: None,
            needs_redraw: true,
            bookmarks: FxHashSet::default(),
            theme_load: ThemeLoadState::default(),
            enforcement_state: enforcement_facade::EnforcementFacade::new(
                TuiEnforcementState::new(surface, loaded_scope, enforcement),
            ),
            runtime_binding: RuntimeBinding {
                runtime,
                session_id: None,
                events: None,
                daemon_event_handle: None,
            },
            runtime_pending_session_id: None,
            runtime_pending_event_rx: None,
            runtime_pending_error: None,
            executor_context,
            runtime_adapter: runtime_adapter::TuiRuntimeAdapter::new(),
            runtime_mode: RuntimeMode::default(),
            runtime_client: None,
        };
        app.update_settings_theme_selector();
        crate::theme::sync_theme_to_thread_local(app.theme_manager.current());
        app
    }

    fn new_inner(history: SharedHistory, restore_session: bool) -> Self {
        let session_manager = SessionManager::new(SessionConfig::default());

        let restored_state = if restore_session {
            match session_manager.load_latest_session() {
                Ok(state) => state,
                Err(e) => {
                    tracing::warn!("Failed to load previous session: {:?}", e);
                    None
                }
            }
        } else {
            None
        };

        let restored_bookmarks: FxHashSet<String> = if let Some(ref state) = restored_state {
            let mut bookmarks = FxHashSet::default();
            for bookmark_id in &state.bookmarks {
                if let Some(tab) = Tab::from_stable_id(bookmark_id) {
                    bookmarks.insert(tab.stable_id().to_string());
                }
            }
            for &idx in &state.legacy_bookmarks {
                if let Some(tab) = Tab::from_index(idx) {
                    if tab.visible_index().is_some() {
                        bookmarks.insert(tab.stable_id().to_string());
                    }
                }
            }
            bookmarks
        } else {
            FxHashSet::default()
        };

        let restored_current_tab = restored_state
            .as_ref()
            .and_then(|s| {
                s.current_tab_id
                    .as_ref()
                    .and_then(|id| Tab::from_stable_id(id))
            })
            .or_else(|| {
                restored_state
                    .as_ref()
                    .and_then(|s| s.legacy_current_tab)
                    .and_then(Tab::from_index)
            });

        let (dummy_progress_tx, _dummy_progress_rx) = tokio::sync::mpsc::channel(1);
        let (dummy_result_tx, _dummy_result_rx) = tokio::sync::mpsc::channel(1);
        let executor_context = std::sync::Arc::new(arc_swap::ArcSwap::new(std::sync::Arc::new(
            task_runtime::TuiDispatcherContext {
                progress_tx: dummy_progress_tx,
                result_tx: dummy_result_tx,
                scope: None,
            },
        )));
        let executor = task_runtime::TuiExecutor::new(executor_context.clone());
        let runtime = std::sync::Arc::new(eggsec_runtime::Runtime::new(
            eggsec_runtime::RuntimeConfig::default(),
            executor,
        ));
        let mut app = Self {
            current_tab: restored_current_tab.unwrap_or(Tab::Recon),
            should_quit: false,
            mode: InputMode::Normal,
            session_manager,
            last_auto_save: std::time::Instant::now(),
            theme_manager: ThemeManager::new(),
            tabs: TabStore::new(),
            http_options: GlobalHttpOptions::default(),
            history,
            overlay: OverlayState::default(),
            search: SearchState::default(),
            quick_switch: QuickSwitchState::default(),
            task_state: TaskState::default(),
            pending_key: None,
            tab_scroll_offset: 0,
            last_tab_area_width: 80,
            export_format: OutputFormat::Json,
            help_manager: HelpManager::new(),
            command_palette: None,
            needs_redraw: true,
            bookmarks: restored_bookmarks,
            theme_load: ThemeLoadState::default(),
            enforcement_state: {
                let loaded_scope = LoadedScope::default_empty();
                let enforcement = eggsec::config::EnforcementContext::for_surface(
                    eggsec::config::ExecutionSurface::TuiManual,
                    ExecutionPolicy::default(),
                    loaded_scope.clone(),
                );
                enforcement_facade::EnforcementFacade::new(TuiEnforcementState::new(
                    eggsec::config::ExecutionSurface::TuiManual,
                    loaded_scope,
                    enforcement,
                ))
            },
            runtime_binding: RuntimeBinding {
                runtime,
                session_id: None,
                events: None,
                daemon_event_handle: None,
            },
            runtime_pending_session_id: None,
            runtime_pending_event_rx: None,
            runtime_pending_error: None,
            executor_context,
            runtime_adapter: runtime_adapter::TuiRuntimeAdapter::new(),
            runtime_mode: RuntimeMode::default(),
            runtime_client: None,
        };

        // Saved sessions can reference packaged/user themes that are not registered until
        // the background loader finishes. Defer one retry instead of blocking startup.
        if let Some(state) = &restored_state {
            if !app.theme_manager.set_theme(&state.theme_name) {
                tracing::warn!(
                    theme = %state.theme_name,
                    "theme unavailable at startup; will retry after theme load"
                );
                app.theme_load.deferred_theme_name = Some(state.theme_name.clone());
            }
        }

        // The restored tab becomes the first tab the user interacts with, so give
        // its input area a focusable field before the first draw.
        app.sync_input_focus_for_current_tab();
        crate::theme::sync_theme_to_thread_local(app.theme_manager.current());

        // Sync settings with current theme and built-in list before the background loader runs.
        app.update_settings_theme_selector();

        // Spawn background theme loading (non-blocking, non-fatal)
        app.spawn_theme_loader();

        app
    }

    /// Apply a non-default runtime mode to the TUI.
    ///
    /// Sets the runtime mode and creates a daemon client if in daemon mode.
    /// This must be called before the event loop starts.
    pub fn apply_runtime_mode(&mut self, mode: &RuntimeMode) {
        self.runtime_mode = mode.clone();
        if let RuntimeMode::Daemon {
            ref socket_path, ..
        } = mode
        {
            let socket = socket_path.clone();
            // Synchronous connect from the TUI setup path: reuse the ambient
            // runtime when present (the CLI binary runs under
            // `#[tokio::main]`, where a nested `Runtime::new` panics).
            // See `runner::block_on_ambient`.
            match runner::block_on_ambient(async {
                crate::runtime_client::DaemonRuntimeClient::connect(&socket).await
            }) {
                Ok(Ok(client)) => {
                    self.runtime_client = Some(std::sync::Arc::new(client));
                    tracing::info!("Connected to daemon at {}", socket);
                }
                Ok(Err(e)) => {
                    tracing::error!("Failed to connect to daemon at {}: {}", socket, e);
                }
                Err(e) => {
                    tracing::error!("Failed to drive daemon connect for {}: {}", socket, e);
                }
            }
        }
    }

    pub fn cycle_export_format(&mut self) {
        self.export_format = match self.export_format {
            OutputFormat::Pretty => OutputFormat::Json,
            OutputFormat::Json => OutputFormat::Compact,
            OutputFormat::Compact => OutputFormat::Csv,
            OutputFormat::Csv => OutputFormat::Html,
            OutputFormat::Html => OutputFormat::Markdown,
            OutputFormat::Markdown => OutputFormat::Sarif,
            OutputFormat::Sarif => OutputFormat::Junit,
            OutputFormat::Junit => OutputFormat::Pretty,
        };
    }

    pub fn get_export_extension(&self) -> &str {
        match self.export_format {
            OutputFormat::Pretty => "txt",
            OutputFormat::Json => "json",
            OutputFormat::Compact => "json",
            OutputFormat::Csv => "csv",
            OutputFormat::Html => "html",
            OutputFormat::Markdown => "md",
            OutputFormat::Sarif => "sarif",
            OutputFormat::Junit => "xml",
        }
    }

    /// Returns true when a task is in progress **on any tab**.
    ///
    /// Previous implementation only checked the *current* tab's state, which
    /// returned `false` when the user navigated away from the running tab.
    /// This made the status bar display "Ready" while a scan was still
    /// actively running in the background.
    pub fn is_running(&self) -> bool {
        // A running task is also visible in the task_state regardless of which
        // tab is focused.
        if self.task_state.tab.is_some() {
            return true;
        }
        self.current_tab.as_tab_state(self).is_running()
    }

    fn dispatcher_mut(&mut self) -> TabDispatcher<'_> {
        if self.current_tab == Tab::History {
            return TabDispatcher::new_locked(self.history.lock());
        }

        let mut tab = self.current_tab;
        let tab_input: &mut dyn TabInput = tab.as_tab_input(self);
        TabDispatcher::new(tab_input)
    }

    pub fn handle_enter(&mut self) {
        if self.overlay.show_help {
            self.overlay.show_help = false;
            return;
        }
        if self.overlay.show_platform_doctor {
            self.overlay.show_platform_doctor = false;
            self.overlay.platform_doctor_lines.clear();
            return;
        }

        // Dashboard Enter jumps to Recon tab (first scan tab)
        if self.current_tab == super::tabs::Tab::Dashboard {
            self.current_tab = super::tabs::Tab::Recon;
            return;
        }

        #[cfg(feature = "wireless")]
        if self.try_dispatch_wireless_selected_device_scan() {
            return;
        }

        // Pre-dispatch policy gate for direct-launch tabs: evaluate BEFORE starting
        // side effects. This prevents retroactive policy enforcement after the tab
        // is already running. The `ApprovedOperation` token is cached in
        // the enforcement facade so `evaluate_policy_and_dispatch()` can reuse it
        // without redundant evaluation. Reuse requires exact descriptor binding
        // plus unchanged scope/policy/surface/override generation.
        if self.is_direct_launch_tab(self.current_tab) {
            if let Some(desc) = self.build_current_operation_descriptor() {
                match self.try_approve(desc.clone()) {
                    Ok(approved) => {
                        self.enforcement_state.set_cached_approval(approved);
                        // Proceed to start the tab
                    }
                    Err(EnforcementError::ConfirmationRequired {
                        decision,
                        required_classes: _,
                    }) => {
                        // Block before any side effect; show confirmation overlay
                        self.request_policy_confirmation(desc, decision, None);
                        return;
                    }
                    Err(EnforcementError::Denied { decision })
                    | Err(EnforcementError::ManualOverrideUnavailable { decision, .. }) => {
                        // Block; show error without starting the tab
                        self.set_error_for_current_tab(crate::app::tab_error::TabError::Target(
                            decision.to_human_readable(),
                        ));
                        return;
                    }
                    Err(EnforcementError::SurfaceProfileMismatch { .. }) => {
                        // Configuration error; show generic error
                        self.set_error_for_current_tab(crate::app::tab_error::TabError::Target(
                            "surface/profile mismatch — this is a configuration error".to_string(),
                        ));
                        return;
                    }
                }
            }
        }

        let is_running = {
            let mut dispatcher = self.dispatcher_mut();
            dispatcher.handle_enter();
            let input_focused = dispatcher.is_input_focused();
            let running = dispatcher.is_running();
            drop(dispatcher);
            self.mode = if input_focused {
                InputMode::Insert
            } else {
                InputMode::Normal
            };
            running
        };

        if self.current_tab == Tab::ScanPorts && !is_running {
            use crate::tabs::AppState;
            if let AppState::Error(ref msg) = self.tabs.scan_ports.core.state {
                self.overlay.notification = Some(Notification::new(
                    msg.clone(),
                    NotificationSeverity::Warning,
                ));
            }
        }

        // Apply theme change from settings selector if pending
        if self.current_tab == super::tabs::Tab::Settings {
            if let Some(theme_name) = self.tabs.settings.take_pending_theme() {
                if self.theme_manager.set_theme(&theme_name) {
                    self.theme_load.mark_user_changed();
                    crate::theme::sync_theme_to_thread_local(self.theme_manager.current());
                    self.update_settings_theme_selector();
                    self.needs_redraw = true;
                    self.overlay.notification = Some(Notification::new(
                        format!(
                            "Theme: {}",
                            display_theme_name(&self.theme_manager.current().name)
                        ),
                        NotificationSeverity::Info,
                    ));
                    // Best-effort quick-save so the theme choice persists
                    // across restarts without requiring [s] Save.
                    if let Err(e) = self.session_manager.save_quick(self) {
                        tracing::debug!("Quick-save after theme apply failed: {}", e);
                    }
                } else {
                    tracing::warn!("Unknown theme selected: {}", theme_name);
                    self.overlay.notification = Some(Notification::new(
                        format!("Theme not available: {}", theme_name),
                        NotificationSeverity::Warning,
                    ));
                }
            }
        }

        if is_running {
            self.publish_storage_password_env();
            match self.build_current_task() {
                Some(task_config) => {
                    if let Some(desc) = self.build_current_operation_descriptor() {
                        self.evaluate_policy_and_dispatch(desc, Some(task_config));
                    } else {
                        // Fail closed. Spawning without a descriptor would skip
                        // `EnforcementContext::evaluate()` entirely, so a tab
                        // that builds a request but declares no operation would
                        // run with no scope or policy check at all. Today every
                        // operation-less tab returns `None` above and never
                        // reaches here, so this is a guard on the invariant
                        // rather than a live path.
                        self.set_error_for_current_tab(crate::app::tab_error::TabError::Target(
                            "cannot start: no operation descriptor for this tab".to_string(),
                        ));
                        tracing::warn!(
                            tab = ?self.current_tab,
                            "refusing to spawn without an operation descriptor"
                        );
                    }
                }
                None => {
                    // The tab entered its running state but produced no
                    // dispatchable request (empty/unusable target, or a tab
                    // with no wired run surface). Clear the running state so
                    // the spinner does not stick and input is not left dead.
                    self.set_error_for_current_tab(crate::app::tab_error::TabError::Target(
                        "nothing to run: check the target and required fields".to_string(),
                    ));
                }
            }
        }
    }

    /// Publish the storage tab's password field into the process environment
    /// under the name the request will reference.
    ///
    /// The password is kept off the wire on purpose: `RunRequest` is persisted
    /// verbatim into the daemon's SQLite snapshot store, so a password field
    /// would sit at rest in plaintext. Only `password_env` — the variable
    /// *name* — crosses the wire, and the engine resolves it at execution.
    ///
    /// A blank field clears the variable so a previously typed password cannot
    /// silently outlive the field that set it. When the TUI is attached to a
    /// remote daemon the variable is set in the TUI process only, so the daemon
    /// resolves nothing and logs a warning before connecting without it.
    #[cfg(feature = "database")]
    fn publish_storage_password_env(&self) {
        use std::sync::atomic::{AtomicBool, Ordering};

        static UNSAFE_ENV_WARNED: AtomicBool = AtomicBool::new(false);
        if !matches!(self.current_tab, Tab::Storage) {
            return;
        }
        let password = self.tabs.storage.password().to_string();
        if password.is_empty() {
            std::env::remove_var(crate::app::task_management::EGGSEC_STORAGE_PASSWORD_ENV);
            return;
        }
        // Safety: the rich TUI is single-threaded, and this is set immediately
        // before the request is built in the same call, with no other thread
        // reading storage credentials. Rust 2024 makes `set_var` unsafe for
        // exactly this reason, so the justification is recorded here.
        if !UNSAFE_ENV_WARNED.swap(true, Ordering::Relaxed) {
            tracing::debug!(
                env_var = crate::app::task_management::EGGSEC_STORAGE_PASSWORD_ENV,
                "publishing storage password to process environment for this dispatch"
            );
        }
        unsafe {
            std::env::set_var(
                crate::app::task_management::EGGSEC_STORAGE_PASSWORD_ENV,
                password,
            )
        };
    }

    #[cfg(not(feature = "database"))]
    fn publish_storage_password_env(&self) {}

    /// Central policy evaluation + dispatch. Uses the `ApprovedOperation` token
    /// to structurally gate `spawn_task()`. Handles `EnforcementError` variants
    /// for confirmation/denial flows.
    ///
    /// If a cached `ApprovedOperation` from the pre-dispatch gate exists (set in
    /// `handle_enter()`), it is consumed here to avoid redundant evaluation.
    fn evaluate_policy_and_dispatch(
        &mut self,
        desc: OperationDescriptor,
        request: Option<eggsec_runtime::RunRequest>,
    ) {
        let approved = self
            .enforcement_state
            .evaluate_and_try_approve(desc.clone());

        match approved {
            Ok(approved_op) => {
                if let Some(req) = request {
                    self.spawn_task(Some(req), Some(approved_op));
                }
            }
            Err(EnforcementError::ConfirmationRequired {
                decision,
                required_classes: _,
            }) => {
                // Stop the tab before showing confirmation overlay
                {
                    let mut tab = self.current_tab;
                    tab.as_tab_input(self).stop();
                }
                self.request_policy_confirmation(desc, decision, request);
            }
            Err(EnforcementError::Denied { decision })
            | Err(EnforcementError::ManualOverrideUnavailable { decision, .. }) => {
                {
                    let mut tab = self.current_tab;
                    tab.as_tab_input(self).stop();
                }
                self.set_error_for_current_tab(crate::app::tab_error::TabError::Target(
                    decision.to_human_readable(),
                ));
            }
            Err(EnforcementError::SurfaceProfileMismatch { .. }) => {
                {
                    let mut tab = self.current_tab;
                    tab.as_tab_input(self).stop();
                }
                self.set_error_for_current_tab(crate::app::tab_error::TabError::Target(
                    "surface/profile mismatch — this is a configuration error".to_string(),
                ));
            }
        }
    }

    /// Attempt to approve an operation using the appropriate enforcement path
    /// based on the current TUI surface.
    // `EnforcementError` embeds a full `PolicyDecision` and is deliberately
    // kept unboxed (see `eggsec_policy::decision::EnforcementError`), so the
    // large `Err` payload is inherent to the API rather than a defect here.
    #[allow(clippy::result_large_err)]
    fn try_approve(
        &mut self,
        desc: OperationDescriptor,
    ) -> Result<ApprovedOperation, EnforcementError> {
        self.enforcement_state.try_approve(desc)
    }

    pub fn handle_escape(&mut self) {
        if self.overlay.show_help {
            self.overlay.show_help = false;
            return;
        }
        if self.overlay.show_platform_doctor {
            self.overlay.show_platform_doctor = false;
            self.overlay.platform_doctor_lines.clear();
            return;
        }
        if self.is_search_visible() {
            self.toggle_search(false);
            return;
        }
        if self.overlay.show_http_options {
            self.overlay.show_http_options = false;
            return;
        }
        if self.mode == InputMode::Insert {
            self.mode = InputMode::Normal;
        }
        self.dispatcher_mut().handle_escape();
        self.maybe_refresh_theme_preview();
    }

    pub fn handle_char(&mut self, c: char) {
        if self.overlay.show_help {
            return;
        }
        self.dispatcher_mut().handle_char(c);
    }

    app_delegate! {
        pub fn handle_backspace(&mut self);
        pub fn handle_delete(&mut self);
    }

    pub fn handle_autocomplete(&mut self) -> bool {
        if self.overlay.show_help || self.mode != InputMode::Insert {
            return false;
        }
        self.dispatcher_mut().handle_autocomplete()
    }

    pub fn handle_up(&mut self) {
        if self.overlay.show_help {
            return;
        }
        self.dispatcher_mut().handle_up();
        self.maybe_refresh_theme_preview();
    }

    pub fn handle_down(&mut self) {
        if self.overlay.show_help {
            return;
        }
        self.dispatcher_mut().handle_down();
        self.maybe_refresh_theme_preview();
    }

    /// If the Settings tab's theme selector moved, temporarily apply the
    /// selected theme so every panel previews the same theme uniformly.
    fn maybe_refresh_theme_preview(&mut self) {
        if self.current_tab == Tab::Settings && self.tabs.settings.needs_theme_preview_refresh {
            self.tabs.settings.needs_theme_preview_refresh = false;
            let selected_id = self
                .tabs
                .settings
                .theme_selector
                .selected_value()
                .map(|s| s.to_string())
                .unwrap_or_else(|| self.theme_manager.current_id().to_string());
            if self.theme_manager.set_theme(&selected_id) {
                crate::theme::sync_theme_to_thread_local(self.theme_manager.current());
                self.tabs.settings.resolved_theme_colors =
                    Some(self.theme_manager.current().colors.clone());
                self.needs_redraw = true;
            } else {
                self.tabs.settings.resolved_theme_colors = self
                    .theme_manager
                    .get_theme(&selected_id)
                    .map(|t| t.colors.clone());
            }
        }
    }

    pub fn handle_left(&mut self) {
        if self.overlay.show_help {
            return;
        }
        if !self.dispatcher_mut().handle_left() {
            tracing::trace!("handle_left at left edge");
        }
    }

    pub fn handle_right(&mut self) {
        if self.overlay.show_help {
            return;
        }
        if !self.dispatcher_mut().handle_right() {
            tracing::trace!("handle_right at right edge");
        }
    }

    pub fn handle_focus_next(&mut self) {
        if self.overlay.show_help {
            return;
        }
        let input_focused = {
            let mut dispatcher = self.dispatcher_mut();
            dispatcher.handle_focus_next();
            dispatcher.is_input_focused()
        };
        if input_focused {
            self.mode = InputMode::Insert;
        } else {
            self.mode = InputMode::Normal;
        }
    }

    pub fn handle_focus_prev(&mut self) {
        if self.overlay.show_help {
            return;
        }
        let input_focused = {
            let mut dispatcher = self.dispatcher_mut();
            dispatcher.handle_focus_prev();
            dispatcher.is_input_focused()
        };
        if input_focused {
            self.mode = InputMode::Insert;
        } else {
            self.mode = InputMode::Normal;
        }
    }

    pub fn handle_left_or_prev_tab(&mut self) -> bool {
        if self.overlay.show_help {
            return false;
        }
        if self.dispatcher_mut().is_at_left_edge() {
            false
        } else {
            self.dispatcher_mut().handle_left();
            true
        }
    }

    pub fn handle_right_or_next_tab(&mut self) -> bool {
        if self.overlay.show_help {
            return false;
        }
        if self.dispatcher_mut().is_at_right_edge() {
            false
        } else {
            self.dispatcher_mut().handle_right();
            true
        }
    }

    pub fn reset_current_tab(&mut self) {
        self.dispatcher_mut().reset();
    }

    pub fn save_settings(&mut self) {
        if self.current_tab == Tab::Settings {
            self.tabs.settings.save_config();
        }
    }

    pub fn delete_history_entry(&mut self) {
        let mut h = self.history.lock();
        h.delete_selected();
    }

    pub fn clear_all_history(&mut self) {
        let mut h = self.history.lock();
        h.clear_all();
    }

    pub fn request_confirmation(&mut self, action: PendingAction) {
        self.overlay.confirm_button_index = 0;
        self.overlay.pending_action = Some(action);
    }

    pub fn confirm_action(&mut self) {
        if let Some(action) = self.overlay.pending_action.take() {
            action.execute(self);
        }
    }

    pub fn cancel_action(&mut self) {
        self.overlay.pending_action = None;
    }

    /// Set current tab only if it's available for the current feature set.
    /// Returns true if the tab was set, false if unavailable.
    pub fn set_current_tab_if_available(&mut self, tab: Tab) -> bool {
        if Tab::all().contains(&tab) {
            if self.current_tab != tab {
                self.overlay.notification = None;
            }
            self.current_tab = tab;
            self.sync_input_focus_for_current_tab();
            true
        } else {
            false
        }
    }

    pub fn is_platform_doctor_visible(&self) -> bool {
        self.overlay.show_platform_doctor
    }

    /// Make the active tab's first input field focusable when that tab's focus
    /// area is its input area.
    ///
    /// Called on every tab-entry path. Tabs default their focus area to inputs
    /// while `InputGroup::new()` leaves every field unfocused, so without this
    /// the app opens a tab showing a focus ring on a field that cannot be typed
    /// into: `i` flips the mode indicator to insert and every keystroke is
    /// discarded. Idempotent, and it never steals a field the user already
    /// focused or one the user deliberately blurred.
    pub fn sync_input_focus_for_current_tab(&mut self) {
        // Resume is the one tab whose content is read from outside its own
        // state: the list of saved checkpoints must reflect the session store
        // as it is *now*, not as it was when the tab was last built. Every
        // tab-entry path funnels through here, so this is the single place
        // that needs to know.
        if self.current_tab == Tab::Resume {
            self.tabs.resume.refresh();
        }
        self.dispatcher_mut().ensure_input_focus();
    }

    pub fn is_confirm_popup_visible(&self) -> bool {
        self.overlay.pending_action.is_some()
    }

    /// Policy confirmation (RequireConfirmation) is pending.
    pub fn is_policy_confirm_visible(&self) -> bool {
        self.overlay.pending_policy.is_some()
    }

    /// Request a policy confirmation overlay for a RequireConfirmation outcome.
    /// Captures the descriptor, decision, computed classes, and the would-be TaskConfig.
    pub fn request_policy_confirmation(
        &mut self,
        descriptor: OperationDescriptor,
        decision: eggsec::config::PolicyDecision,
        captured_request: Option<eggsec_runtime::RunRequest>,
    ) {
        let required = confirmation_classes_for(
            &descriptor,
            &decision,
            &self.enforcement_state.state().enforcement.execution_policy,
        );
        let cli_flags = self
            .enforcement_state
            .state()
            .last_preflight
            .as_ref()
            .map(|pf| pf.suggested_cli_flags.clone())
            .unwrap_or_default();
        self.overlay.pending_policy = Some(crate::app::confirmation::PendingPolicyConfirmation {
            descriptor,
            decision,
            required_classes: required,
            reason_input: String::new(),
            captured_request,
            cli_flags,
            scroll_offset: 0,
        });
        self.needs_redraw = true;
    }

    /// Confirm the pending policy override (if any) and spawn the captured task if permitted.
    /// Mirrors CLI CommandContext::evaluate_and_enforce_operation narrow --yes + dedicated flags logic.
    pub fn confirm_policy_action(&mut self) {
        if let Some(pending) = self.overlay.pending_policy.take() {
            let result = self.enforcement_state.confirm_override(
                &pending.descriptor,
                &pending.required_classes,
                if pending.reason_input.trim().is_empty() {
                    None
                } else {
                    Some(pending.reason_input.clone())
                },
            );
            match result {
                Ok((approved_op, outcome, required_classes, decision)) => {
                    let classes_vec =
                        eggsec::config::confirmation_class_strings(&pending.required_classes);
                    self.enforcement_state.audit_confirmed_override(
                        &pending.descriptor,
                        &outcome,
                        &required_classes,
                        &self.enforcement_state.state().manual_override,
                    );
                    tracing::warn!(
                        operation = %decision.operation,
                        target = ?decision.target_original,
                        classes = ?classes_vec,
                        reason = ?self.enforcement_state.state().manual_override.reason,
                        "manual enforcement override accepted (TUI)"
                    );
                    self.overlay.notification = Some(crate::app::notifications::Notification::new(
                        format!("Policy override accepted for: {}", decision.operation),
                        crate::app::notifications::NotificationSeverity::Warning,
                    ));
                    if let Some(req) = pending.captured_request {
                        self.spawn_task(Some(req), Some(approved_op));
                    }
                }
                Err(EnforcementError::Denied { decision }) => {
                    self.set_error_for_current_tab(crate::app::tab_error::TabError::Target(
                        decision.to_human_readable(),
                    ));
                }
                Err(EnforcementError::ConfirmationRequired { decision, .. }) => {
                    self.set_error_for_current_tab(crate::app::tab_error::TabError::Target(
                        decision.to_human_readable(),
                    ));
                }
                Err(EnforcementError::ManualOverrideUnavailable { decision, .. }) => {
                    self.set_error_for_current_tab(crate::app::tab_error::TabError::Target(
                        decision.to_human_readable(),
                    ));
                }
                Err(EnforcementError::SurfaceProfileMismatch { .. }) => {
                    self.set_error_for_current_tab(crate::app::tab_error::TabError::Target(
                        "surface/profile mismatch — this is a configuration error".to_string(),
                    ));
                }
            }
            self.enforcement_state.state_mut().last_preflight = None;
            self.needs_redraw = true;
        }
    }

    /// Cancel/dismiss the pending policy confirmation (no task spawned).
    pub fn cancel_policy_action(&mut self) {
        if self.overlay.pending_policy.is_some() {
            self.overlay.pending_policy = None;
            self.needs_redraw = true;
        }
    }

    pub fn page_up(&mut self) {
        const PAGE_SIZE: usize = 10;
        self.dispatcher_mut().page_up(PAGE_SIZE);
    }

    pub fn page_down(&mut self) {
        const PAGE_SIZE: usize = 10;
        self.dispatcher_mut().page_down(PAGE_SIZE);
    }

    app_delegate! {
        pub fn handle_word_forward(&mut self);
        pub fn handle_word_backward(&mut self);
        pub fn handle_home(&mut self);
        pub fn handle_end(&mut self);
        pub fn handle_top(&mut self);
        pub fn handle_bottom(&mut self);
    }

    pub fn toggle_bookmark(&mut self, tab: Tab) {
        bookmarks::toggle_bookmark(&mut self.bookmarks, tab);
    }

    pub fn is_bookmarked(&self, tab: Tab) -> bool {
        bookmarks::is_bookmarked(&self.bookmarks, tab)
    }

    pub fn get_bookmarked_tab_ids(&self) -> Vec<String> {
        bookmarks::get_bookmarked_tab_ids(&self.bookmarks)
    }

    pub fn toggle_pause(&mut self) {
        self.task_state.paused = !self.task_state.paused;
    }

    pub fn is_paused(&self) -> bool {
        self.task_state.paused
    }

    pub fn resume(&mut self) {
        self.task_state.paused = false;
    }

    pub fn auto_save_if_due(&mut self) {
        // Don't auto-save while a task is running. The task state is
        // transient and saving mid-scan can write a snapshot that doesn't
        // match the disk reality. The save will fire on the next tick
        // after the task completes.
        if self.task_state.tab.is_some() {
            return;
        }
        let interval_secs = self.session_manager.auto_save_interval();
        if self.last_auto_save.elapsed().as_secs() >= interval_secs {
            if let Err(e) = self.session_manager.save_quick(self) {
                tracing::warn!("Auto-save failed: {:?}", e);
            }
            self.last_auto_save = std::time::Instant::now();
        }
    }

    pub fn toggle_theme(&mut self) {
        self.theme_manager.toggle();
        self.theme_load.mark_user_changed();
        crate::theme::sync_theme_to_thread_local(self.theme_manager.current());
        self.update_settings_theme_selector();
        self.needs_redraw = true;
        // Acknowledge the change so the user knows Ctrl+T worked.
        // Use the human-readable display name (e.g. "Catppuccin Mocha") rather
        // than the raw canonical ID (e.g. "catppuccin-mocha").
        self.overlay.notification = Some(Notification::new(
            format!(
                "Theme: {}",
                display_theme_name(&self.theme_manager.current().name)
            ),
            NotificationSeverity::Info,
        ));
    }

    pub fn update_settings_theme_selector(&mut self) {
        let themes: Vec<(String, String)> = self
            .theme_manager
            .list_themes()
            .iter()
            .map(|id| (id.to_string(), display_theme_name(id)))
            .collect();
        let current_id = self.theme_manager.current_id().to_string();
        self.tabs.settings.applied_theme_id = Some(current_id.clone());
        self.tabs
            .settings
            .set_available_themes(&themes, &current_id);
        // Resolve the selected theme's colors for preview rendering.
        let selected_id = self
            .tabs
            .settings
            .theme_selector
            .selected_value()
            .map(|s| s.to_string())
            .unwrap_or_else(|| current_id.clone());
        self.tabs.settings.resolved_theme_colors = self
            .theme_manager
            .get_theme(&selected_id)
            .map(|t| t.colors.clone());
    }

    pub fn current_theme(&self) -> &crate::theme::Theme {
        self.theme_manager.current()
    }

    pub fn toggle_quick_switch(&mut self) {
        if self.is_any_overlay_active() {
            return;
        }
        self.quick_switch.visible = true;
        self.quick_switch.query.clear();
        self.quick_switch.selected = 0;
        self.needs_redraw = true;
    }

    pub fn close_quick_switch(&mut self) {
        self.quick_switch.visible = false;
        self.quick_switch.query.clear();
        self.needs_redraw = true;
    }

    pub fn is_quick_switch_visible(&self) -> bool {
        self.quick_switch.visible
    }

    pub fn get_quick_switch_results(&self) -> Vec<&'static Tab> {
        let query = self.quick_switch.query.to_lowercase();
        if query.is_empty() {
            return Tab::all().iter().collect();
        }

        use crate::utils::fuzzy::fuzzy_score;
        let mut scored: Vec<(u32, &'static Tab)> = Tab::all()
            .iter()
            .filter_map(|tab| {
                let title_lower = tab.title().to_lowercase();
                let stable_id_lower = tab.stable_id().to_lowercase();
                let desc_lower = tab.description().to_lowercase();
                let score = fuzzy_score(&title_lower, &query)
                    .max(fuzzy_score(&stable_id_lower, &query))
                    .max(fuzzy_score(&desc_lower, &query));

                if score > 0 {
                    Some((score, tab))
                } else {
                    None
                }
            })
            .collect();

        scored.sort_by_key(|b| std::cmp::Reverse(b.0));
        scored.into_iter().map(|(_, tab)| tab).collect()
    }

    /// Check if command palette is visible
    pub fn is_command_palette_visible(&self) -> bool {
        self.command_palette
            .as_ref()
            .map(|p| p.visible)
            .unwrap_or(false)
    }

    /// Check if search popup is visible
    pub fn is_search_visible(&self) -> bool {
        self.overlay.show_search
    }

    /// Check if HTTP options popup is visible
    pub fn is_http_options_visible(&self) -> bool {
        self.overlay.show_http_options
    }

    /// Check if help popup is visible
    pub fn is_help_visible(&self) -> bool {
        self.overlay.show_help
    }

    /// Get the topmost overlay based on precedence:
    /// 1. Policy confirmation (pending_policy) - highest, for RequireConfirmation + manual override
    /// 2. Confirm popup (pending_action) - UI destructive actions
    /// 3. Command palette
    /// 4. Quick switch
    /// 5. Search
    /// 6. HTTP options
    /// 7. Help
    ///    Returns None if no overlay is active
    pub fn topmost_overlay(&self) -> Option<OverlayType> {
        if self.is_policy_confirm_visible() {
            Some(OverlayType::PolicyConfirm)
        } else if self.is_confirm_popup_visible() {
            Some(OverlayType::ConfirmPopup)
        } else if self.is_command_palette_visible() {
            Some(OverlayType::CommandPalette)
        } else if self.is_quick_switch_visible() {
            Some(OverlayType::QuickSwitch)
        } else if self.is_search_visible() {
            Some(OverlayType::Search)
        } else if self.is_http_options_visible() {
            Some(OverlayType::HttpOptions)
        } else if self.is_platform_doctor_visible() {
            Some(OverlayType::PlatformDoctor)
        } else if self.is_help_visible() {
            Some(OverlayType::Help)
        } else {
            None
        }
    }

    /// Check if any overlay is active (blocks tab content interaction)
    pub fn is_any_overlay_active(&self) -> bool {
        self.topmost_overlay().is_some()
    }

    /// Returns true if any embedded selector is currently open on the active tab.
    /// Embedded selectors are not overlays (topmost_overlay returns None when
    /// only a selector is open), so this guard prevents normal-mode shortcuts
    /// from leaking into actions while the user is navigating a selector.
    /// j/k are intentionally passed through for Vim-style selector navigation.
    pub fn has_any_tab_selector_open(&self) -> bool {
        self.current_tab.as_tab_state(self).has_selector_open()
    }

    // ---------------------------------------------------------------------
    // Phase 1: UiAction apply layer — moved to apply.rs
    // ---------------------------------------------------------------------
}

/// Represents the type of overlay currently shown
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayType {
    /// Policy enforcement confirmation (RequireConfirmation under ManualPermissive).
    /// Highest precedence; user must provide matching manual override (narrow --yes or dedicated allow-*).
    PolicyConfirm,
    ConfirmPopup,
    CommandPalette,
    QuickSwitch,
    Search,
    HttpOptions,
    PlatformDoctor,
    Help,
}

/// Shared test helper: create a fresh `App` for unit tests.
#[cfg(test)]
pub(crate) fn create_test_app() -> App {
    App::new_for_testing(create_shared_history())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tabs::{SettingsSection, Tab};
    use crossterm::event::KeyCode;

    fn make_theme(name: &str) -> crate::theme::Theme {
        let colors = crate::theme::builtin::dark_theme().colors;
        crate::theme::Theme {
            mode: crate::theme::ThemeMode::Dark,
            name: name.to_string(),
            colors,
        }
    }

    fn make_theme_record(name: &str) -> crate::theme::install::LoadedThemeRecord {
        crate::theme::install::LoadedThemeRecord {
            result: Ok(make_theme(name)),
            file_stem: name.to_string(),
            source: crate::theme::ThemeSource::Custom,
            contrast_warnings: Vec::new(),
        }
    }

    fn make_theme_install_report(
        loaded_themes: Vec<crate::theme::install::LoadedThemeRecord>,
    ) -> crate::theme::install::ThemeInstallReport {
        let adjusted = loaded_themes
            .iter()
            .filter(|r| !r.contrast_warnings.is_empty())
            .count();
        crate::theme::install::ThemeInstallReport {
            theme_dir: None,
            installed: 0,
            skipped_existing: 0,
            loaded: loaded_themes.iter().filter(|r| r.result.is_ok()).count(),
            adjusted,
            errors: Vec::new(),
            loaded_themes,
        }
    }

    #[test]
    fn test_app_new_has_default_values() {
        let app = create_test_app();
        assert_eq!(app.current_tab, Tab::Recon);
        assert!(!app.should_quit);
        assert_eq!(app.mode, InputMode::Normal);
        assert!(!app.overlay.show_help);
        assert!(!app.overlay.show_search);
        assert!(app.search.query.is_empty());
        assert!(app.overlay.pending_action.is_none());
    }

    #[test]
    fn test_app_struct_fields_are_consolidated() {
        let app = create_test_app();
        // Verify App no longer has config_path or help_context fields
        // (these were dead code removed in favor of SettingsTab.config_path)
        // SettingsTab.config_path has its own default and is the single source of truth.
        assert_eq!(
            app.tabs.settings.config_path.as_deref(),
            Some("eggsec.toml")
        );
    }

    #[test]
    fn test_new_for_testing_uses_cyber_red_and_display_labels() {
        let app = create_test_app();
        assert_eq!(app.current_theme().name, "cyber-red");
        assert!(app.theme_load.rx.is_none());
        assert!(app.theme_load.handle.is_none());
        assert!(app.theme_load.deferred_theme_name.is_none());
        assert!(!app.theme_load.changed_by_user);

        let items = &app.tabs.settings.theme_selector.items;
        assert!(!items.is_empty());
        assert_eq!(items[0].value, "cyber-red");
        assert_eq!(items[0].label, "Cyber Red");
    }

    #[test]
    fn test_deferred_theme_restore_applies_after_load() {
        let mut app = create_test_app();
        app.theme_load.deferred_theme_name = Some("Catppuccin Mocha".to_string());

        let report = make_theme_install_report(vec![make_theme_record("catppuccin-mocha")]);
        app.handle_theme_install_report(report);

        assert_eq!(app.current_theme().name, "catppuccin-mocha");
        assert_eq!(
            app.tabs.settings.theme_selector.selected_value(),
            Some("catppuccin-mocha")
        );
        assert!(app.theme_load.deferred_theme_name.is_none());
        assert!(!app.theme_load.changed_by_user);
    }

    #[test]
    fn test_deferred_theme_restore_does_not_override_user_change() {
        let mut app = create_test_app();
        assert!(app.theme_manager.set_theme("dark"));
        app.theme_load.mark_user_changed();
        app.theme_load.deferred_theme_name = Some("catppuccin-mocha".to_string());

        let report = make_theme_install_report(vec![make_theme_record("catppuccin-mocha")]);
        app.handle_theme_install_report(report);

        assert_eq!(app.current_theme().name, "dark");
        assert_eq!(
            app.tabs.settings.theme_selector.selected_value(),
            Some("dark")
        );
        assert!(app.theme_load.deferred_theme_name.is_none());
    }

    #[test]
    fn test_theme_preview_applies_and_focus_cancel_restores_applied_theme() {
        let mut app = create_test_app();
        assert_eq!(app.current_theme().name, "cyber-red");

        app.current_tab = Tab::Settings;
        app.tabs.settings.current_section = SettingsSection::Theme;

        app.apply_action(UiAction::Enter);
        app.apply_action(UiAction::Enter);
        assert!(app.tabs.settings.theme_selector.is_open());

        app.apply_action(UiAction::MoveDown);

        assert_eq!(app.current_theme().name, "dark");
        assert_eq!(
            app.tabs.settings.applied_theme_id.as_deref(),
            Some("cyber-red"),
            "preview must not change the committed theme id"
        );

        app.apply_action(UiAction::FocusNext);

        assert_eq!(app.current_theme().name, "cyber-red");
        assert!(!app.tabs.settings.theme_selector.is_open());
        assert_eq!(
            app.tabs.settings.theme_selector.selected_value(),
            Some("cyber-red")
        );
    }

    #[test]
    fn test_theme_loader_handle_is_joined_after_report() {
        let mut app = create_test_app();
        let (tx, rx) = std::sync::mpsc::channel();
        let (sent_tx, sent_rx) = std::sync::mpsc::channel();
        let report = make_theme_install_report(vec![]);

        let handle = std::thread::spawn(move || {
            tx.send(report).unwrap();
            sent_tx.send(()).unwrap();
        });

        sent_rx.recv().unwrap();

        app.theme_load.rx = Some(rx);
        app.theme_load.handle = Some(handle);
        app.update();

        assert!(app.theme_load.rx.is_none());
        assert!(app.theme_load.handle.is_none());
    }

    #[test]
    fn test_theme_loader_disconnected_clears_state() {
        let mut app = create_test_app();
        let (tx, rx) = std::sync::mpsc::channel::<crate::theme::install::ThemeInstallReport>();
        drop(tx);
        let handle = std::thread::spawn(|| {});

        app.theme_load.rx = Some(rx);
        app.theme_load.handle = Some(handle);
        app.update();

        assert!(app.theme_load.rx.is_none());
        assert!(app.theme_load.handle.is_none());
    }

    #[test]
    fn test_spawn_theme_loader_is_guarded() {
        let mut app = create_test_app();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(|| {});

        app.theme_load.rx = Some(rx);
        app.theme_load.handle = Some(handle);
        app.spawn_theme_loader();

        let report = make_theme_install_report(vec![]);
        let loaded = report.loaded;
        let installed = report.installed;
        let skipped_existing = report.skipped_existing;
        tx.send(report).unwrap();
        let received = app.theme_load.rx.as_ref().unwrap().try_recv().unwrap();
        assert_eq!(received.loaded, loaded);
        assert_eq!(received.installed, installed);
        assert_eq!(received.skipped_existing, skipped_existing);

        app.theme_load.handle.take().unwrap().join().unwrap();
    }

    #[test]
    fn test_pending_action_message() {
        assert_eq!(PendingAction::ResetTab.message().0, "Confirm Reset");
        assert_eq!(
            PendingAction::SaveSettings.message().0,
            "Confirm Save Settings"
        );
        assert_eq!(
            PendingAction::DeleteHistoryEntry.message().0,
            "Confirm Delete"
        );
        assert_eq!(
            PendingAction::ClearHistory.message().0,
            "Confirm Clear History"
        );
    }

    #[test]
    fn test_pending_action_message_has_details() {
        let (_, details) = PendingAction::ResetTab.message();
        assert!(!details.is_empty());
    }

    #[test]
    fn test_request_confirmation_sets_pending_action() {
        let mut app = create_test_app();
        assert!(app.overlay.pending_action.is_none());

        app.request_confirmation(PendingAction::ResetTab);
        assert!(app.overlay.pending_action.is_some());
        assert_eq!(app.overlay.pending_action, Some(PendingAction::ResetTab));
    }

    #[test]
    fn test_confirm_action_clears_pending_action() {
        let mut app = create_test_app();
        app.request_confirmation(PendingAction::ResetTab);
        assert!(app.overlay.pending_action.is_some());

        app.confirm_action();
        assert!(app.overlay.pending_action.is_none());
    }

    #[test]
    fn test_cancel_action_clears_pending_action() {
        let mut app = create_test_app();
        app.request_confirmation(PendingAction::ResetTab);
        assert!(app.overlay.pending_action.is_some());

        app.cancel_action();
        assert!(app.overlay.pending_action.is_none());
    }

    #[test]
    fn test_is_confirm_popup_visible() {
        let mut app = create_test_app();
        assert!(!app.is_confirm_popup_visible());

        app.request_confirmation(PendingAction::ResetTab);
        assert!(app.is_confirm_popup_visible());

        app.cancel_action();
        assert!(!app.is_confirm_popup_visible());
    }

    #[test]
    fn test_policy_confirm_precedence_and_flow() {
        let mut app = create_test_app();
        use eggsec::config::{OperationDescriptor, OperationMode, OperationRisk};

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
        let decision = eggsec::config::PolicyDecision::denied(
            "fuzz",
            OperationMode::StandardAssessment,
            OperationRisk::Intrusive,
            vec![eggsec::config::IntendedUse::WebAssessment],
            "high risk requires confirmation",
        );

        assert!(!app.is_policy_confirm_visible());
        app.request_policy_confirmation(desc.clone(), decision, None);
        assert!(app.is_policy_confirm_visible());
        assert_eq!(
            app.topmost_overlay(),
            Some(crate::OverlayType::PolicyConfirm)
        );

        // Simulate reason typing + confirm (narrow semantics path)
        if let Some(p) = &mut app.overlay.pending_policy {
            p.reason_input.push_str("authorized test");
        }
        app.confirm_policy_action();
        // After confirm we either spawned (no real task here) or surfaced a notification / cleared state.
        // The important contract: the pending is cleared and topmost is no longer PolicyConfirm.
        assert!(!app.is_policy_confirm_visible());
    }

    #[test]
    fn test_policy_confirm_cancel_does_not_spawn() {
        let mut app = create_test_app();
        use eggsec::config::{OperationDescriptor, OperationMode, OperationRisk};

        let desc = OperationDescriptor::new(
            "stress".to_string(),
            OperationMode::StandardAssessment,
            OperationRisk::StressTest,
            vec![eggsec::config::IntendedUse::WebAssessment],
            Some("https://lab.example".to_string()),
            vec![],
            vec![],
            false,
            false,
            vec![],
        );
        let decision = eggsec::config::PolicyDecision::denied(
            "stress",
            OperationMode::StandardAssessment,
            OperationRisk::StressTest,
            vec![eggsec::config::IntendedUse::WebAssessment],
            "high risk",
        );

        app.request_policy_confirmation(desc, decision, None);
        assert!(app.is_policy_confirm_visible());
        app.cancel_policy_action();
        assert!(!app.is_policy_confirm_visible());
    }

    #[cfg(feature = "wireless-advanced")]
    #[test]
    fn test_wireless_active_descriptor_uses_safeactive_for_dry_run() {
        use eggsec::config::{OperationMode, OperationRisk};

        let mut app = create_test_app();
        app.current_tab = crate::tabs::Tab::Wireless;
        app.tabs.wireless.active_mode = true;
        app.tabs.wireless.inputs.fields[0].value = "wlan0".to_string();
        app.tabs.wireless.dry_run = true;

        let descriptor = app
            .build_current_operation_descriptor()
            .expect("descriptor should be present");
        assert_eq!(descriptor.operation, "wireless-deauth");
        assert_eq!(descriptor.mode, OperationMode::DefenseLab);
        assert_eq!(descriptor.risk, OperationRisk::SafeActive);
    }

    #[cfg(feature = "wireless-advanced")]
    #[test]
    fn test_wireless_active_descriptor_uses_intrusive_for_live_attack() {
        use eggsec::config::{OperationMode, OperationRisk};

        let mut app = create_test_app();
        app.current_tab = crate::tabs::Tab::Wireless;
        app.tabs.wireless.active_mode = true;
        app.tabs.wireless.inputs.fields[0].value = "wlan0".to_string();
        app.tabs.wireless.dry_run = false;

        let descriptor = app
            .build_current_operation_descriptor()
            .expect("descriptor should be present");
        assert_eq!(descriptor.operation, "wireless-deauth");
        assert_eq!(descriptor.mode, OperationMode::DefenseLab);
        assert_eq!(descriptor.risk, OperationRisk::Intrusive);
    }

    #[test]
    fn test_pending_key_set_and_cleared() {
        let mut app = create_test_app();
        assert!(app.pending_key.is_none());

        app.pending_key = Some(KeyCode::Char('a'));
        assert_eq!(app.pending_key, Some(KeyCode::Char('a')));

        app.pending_key = None;
        assert!(app.pending_key.is_none());
    }

    #[test]
    fn test_search_query_set_and_cleared() {
        let mut app = create_test_app();
        assert!(app.search.query.is_empty());

        app.search.query = "test query".to_string();
        assert_eq!(app.search.query, "test query");

        app.search.query.clear();
        assert!(app.search.query.is_empty());
    }

    #[test]
    fn test_show_http_options_toggle() {
        let mut app = create_test_app();
        assert!(!app.overlay.show_http_options);

        app.overlay.show_http_options = true;
        assert!(app.overlay.show_http_options);

        app.overlay.show_http_options = false;
        assert!(!app.overlay.show_http_options);
    }

    #[test]
    fn test_is_running_false_for_all_tabs_initially() {
        let mut app = create_test_app();

        app.current_tab = Tab::Recon;
        assert!(!app.is_running());

        app.current_tab = Tab::Load;
        assert!(!app.is_running());

        app.current_tab = Tab::ScanPorts;
        assert!(!app.is_running());

        app.current_tab = Tab::Settings;
        assert!(!app.is_running());

        app.current_tab = Tab::Dashboard;
        assert!(!app.is_running());
    }

    #[test]
    fn test_export_format_default() {
        let app = create_test_app();
        assert_eq!(app.export_format, OutputFormat::Json);
    }

    #[test]
    fn test_command_palette_visible() {
        let app = create_test_app();
        assert!(!app.is_command_palette_visible());

        // Command palette is created on demand - simulate visibility
        // This would need a command palette to be created first
    }

    #[test]
    fn test_search_visible() {
        let mut app = create_test_app();
        assert!(!app.is_search_visible());

        app.overlay.show_search = true;
        assert!(app.is_search_visible());

        app.overlay.show_search = false;
        assert!(!app.is_search_visible());
    }

    #[test]
    fn test_http_options_visible() {
        let mut app = create_test_app();
        assert!(!app.is_http_options_visible());

        app.overlay.show_http_options = true;
        assert!(app.is_http_options_visible());

        app.overlay.show_http_options = false;
        assert!(!app.is_http_options_visible());
    }

    #[test]
    fn test_help_visible() {
        let mut app = create_test_app();
        assert!(!app.is_help_visible());

        app.overlay.show_help = true;
        assert!(app.is_help_visible());

        app.overlay.show_help = false;
        assert!(!app.is_help_visible());
    }

    #[test]
    fn test_topmost_overlay_none_when_all_hidden() {
        let app = create_test_app();
        assert!(app.topmost_overlay().is_none());
    }

    #[test]
    fn test_topmost_overlay_confirm_popup_precedence() {
        let mut app = create_test_app();
        // Set up multiple overlays
        app.overlay.show_help = true;
        app.overlay.show_search = true;
        app.overlay.show_http_options = true;

        // Confirm popup should take precedence
        app.request_confirmation(PendingAction::ResetTab);
        assert_eq!(app.topmost_overlay(), Some(OverlayType::ConfirmPopup));
    }

    #[test]
    fn test_h_key_closes_http_options_overlay() {
        let mut app = create_test_app();
        // Show HTTP options
        app.overlay.show_http_options = true;
        assert!(app.is_http_options_visible());

        // Simulate 'h' key press behavior (from runner.rs lines 385-387)
        if app.is_http_options_visible() {
            app.overlay.show_http_options = false;
            app.needs_redraw = true;
        }

        // Verify HTTP options is no longer visible
        assert!(!app.is_http_options_visible());
        assert!(app.needs_redraw);
    }

    #[test]
    fn test_handle_right_prefers_tab_local_navigation_before_tab_switch() {
        let mut app = create_test_app();
        app.current_tab = Tab::Settings;
        app.mode = InputMode::Normal;
        let initial_focus = app.tabs.settings.focus_area;
        let initial_tab = app.current_tab;

        app.handle_right();

        assert_eq!(app.current_tab, initial_tab);
        assert_ne!(app.tabs.settings.focus_area, initial_focus);
    }

    #[test]
    fn test_handle_enter_resyncs_mode_when_input_blurs() {
        let mut app = create_test_app();
        app.current_tab = Tab::Recon;
        app.mode = InputMode::Insert;
        app.tabs.recon.core.inputs.focus(0);

        app.handle_enter();

        assert_eq!(app.mode, InputMode::Normal);
        assert!(!app.tabs.recon.core.inputs.is_focused());
    }
}
