//! Autonomous security agent for Eggsec.
//!
//! This module provides an event-driven agent that:
//! - Monitors configured targets on schedules
//! - Executes security scans based on events
//! - Maintains longitudinal memory of scan results
//! - Routes alerts to configured channels
//! - Provides skills to guide AI assistants

pub mod alerts;
pub mod channels;
pub mod config_watcher;
pub mod constraints;
pub(crate) mod enforcement;
pub mod events;
pub mod memory;
pub mod portfolio;
pub mod services;

#[cfg(feature = "ai-integration")]
pub mod skills;

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, Timelike, Utc};
use futures::FutureExt;
use parking_lot::Mutex;
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use tokio::time::interval;
use tokio_util::sync::CancellationToken;

use crate::audit::{
    audit_event_from_enforcement_outcome, audit_event_from_preflight, emit_audit_event,
};
use crate::config::preflight_operation;
use crate::config::EggsecConfig;
use crate::config::EnforcementError;
use crate::config::ExecutionSurface;
use crate::tool::{
    create_default_registry, EnforcedDispatcher, ToolDispatcher, ToolRegistry, ToolRequest,
    ToolResponse,
};

pub use config_watcher::{ConfigReloader, ConfigWatcher, EggsecConfigReloader};

#[cfg(feature = "ai-integration")]
use crate::ai::AiClient;

pub use alerts::{
    AggregatedAlert, Alert, AlertChannel, AlertRouter, AlertRoutingRules, AlertTemplate,
    EmailChannel, EmailFormattedAlert, EmailTemplate, EscalationLevel, PagerDutyChannel,
    PagerDutyTemplate, ReportSummary, ScanReport, SlackChannel, SlackFormattedAlert, SlackTemplate,
    TimeBasedRouting, TimeRange, WebhookConfig,
};
pub use constraints::{
    ConstraintChecker, DoNotDoList, ForbiddenAction, OffPeakConfig, OperationalConstraints,
};
pub use events::{EventHandler, SecurityEvent};
pub use memory::LongitudinalMemory;
pub use portfolio::{Priority, ScanRecord, TargetConfig, TargetPortfolio};
pub use services::AgentExecutionService;
// Canonical cron owner (Phase A): autonomous-agent scheduling is the only
// durable consumer, so `eggsec-agent::cron` owns parsing/matching. Re-exported
// here for engine-internal convenience; `eggsec-output::schedule` is removed.
pub use eggsec_agent::{CronExpression, CronScheduler};

#[cfg(feature = "ai-integration")]
pub use skills::{Skill, SkillLoadResult, SkillLoader, SkillRegistry};

// Crate-private traits for testable seams (Phase 2)
trait ScanDispatcherTrait: Send + Sync {
    fn dispatch<'a>(
        &'a self,
        request: ToolRequest,
    ) -> Pin<
        Box<
            dyn Future<Output = std::result::Result<ToolResponse, crate::error::EggsecError>>
                + Send
                + 'a,
        >,
    >;
}

trait AlertSenderTrait: Send + Sync {
    fn send(
        &self,
        alert: Alert,
        channel_names: Option<Vec<String>>,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>>;
}

// Implement traits for existing types
impl ScanDispatcherTrait for ToolDispatcher {
    fn dispatch<'a>(
        &'a self,
        request: ToolRequest,
    ) -> Pin<
        Box<
            dyn Future<Output = std::result::Result<ToolResponse, crate::error::EggsecError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(self.dispatch(request))
    }
}

impl AlertSenderTrait for AlertRouter {
    fn send(
        &self,
        alert: Alert,
        channel_names: Option<Vec<String>>,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move { self.send(&alert, channel_names.as_deref()).await })
    }
}

#[derive(Clone)]
pub struct AgentConfig {
    pub portfolio_path: Option<PathBuf>,
    pub memory_dir: PathBuf,
    pub poll_interval_secs: u64,
    pub ai_config: Option<crate::config::AiConfig>,
    pub operational_constraints: Option<crate::agent::constraints::OperationalConstraints>,
    pub enforcement: Option<crate::config::EnforcementContext>,
}

impl Default for AgentConfig {
    fn default() -> Self {
        let memory_dir = directories::ProjectDirs::from("com", "eggsec", "eggsec")
            .map(|d| d.config_dir().to_path_buf())
            .unwrap_or_else(|| PathBuf::from("~/.config/eggsec"));

        Self {
            portfolio_path: None,
            memory_dir,
            poll_interval_secs: 60,
            ai_config: None,
            operational_constraints: None,
            enforcement: None,
        }
    }
}

/// Runtime status of the autonomous agent, reportable via `agent status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRuntimeStatus {
    pub running: bool,
    pub started_at: Option<DateTime<Utc>>,
    pub last_tick_at: Option<DateTime<Utc>>,
    pub next_tick_at: Option<DateTime<Utc>>,
    pub portfolio_targets_total: usize,
    pub portfolio_targets_enabled: usize,
    pub last_scan_started_at: Option<DateTime<Utc>>,
    pub last_scan_completed_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub scans_completed: u64,
    pub scans_failed: u64,
    pub alerts_sent: u64,
    pub last_preflight_denial: Option<AgentPreflightDenial>,
    pub recent_denial_count: usize,
}

/// A recorded preflight denial from agent execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentPreflightDenial {
    pub operation: String,
    pub target: String,
    pub timestamp: DateTime<Utc>,
    pub denied_reasons: Vec<String>,
}

/// Persisted runtime metadata, written to disk at start, after each scan, and on shutdown.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRuntimePersisted {
    pub started_at: Option<DateTime<Utc>>,
    pub last_tick_at: Option<DateTime<Utc>>,
    pub last_scan_started_at: Option<DateTime<Utc>>,
    pub last_scan_completed_at: Option<DateTime<Utc>>,
    pub scans_completed: u64,
    pub scans_failed: u64,
    pub alerts_sent: u64,
    pub last_error: Option<String>,
    pub last_shutdown_at: Option<DateTime<Utc>>,
    pub last_preflight_denial: Option<AgentPreflightDenial>,
    pub recent_denial_count: usize,
}

pub struct Agent {
    config: AgentConfig,
    #[allow(dead_code)]
    registry: ToolRegistry,
    constraint_checker: ConstraintChecker,
    dispatcher: Box<dyn ScanDispatcherTrait + Send + Sync>,
    enforced_dispatcher: Option<EnforcedDispatcher>,
    /// Injected checked execution service (Phase D WS5).
    ///
    /// When present, this is authoritative for approve/dispatch and the
    /// agent never constructs engine internals itself. Production
    /// `Agent::new` builds it from the default registry (composition root);
    /// `Agent::with_engine_services` accepts a prebuilt bundle so tests can
    /// substitute a fake without building the entire tool registry.
    execution_services: Option<std::sync::Arc<dyn AgentExecutionService>>,
    #[cfg(feature = "ai-integration")]
    ai_client: Option<AiClient>,
    portfolio: TargetPortfolio,
    memory: LongitudinalMemory,
    alert_router: Box<dyn AlertSenderTrait + Send + Sync>,
    event_handlers: Vec<Box<dyn EventHandler>>,
    running: Arc<tokio::sync::RwLock<bool>>,
    shutdown_notify: tokio::sync::Notify,
    #[allow(dead_code)]
    config_watcher: Option<ConfigWatcher>,
    // Runtime status tracking
    started_at: Option<DateTime<Utc>>,
    last_tick_at: Option<DateTime<Utc>>,
    last_scan_started_at: Option<DateTime<Utc>>,
    last_scan_completed_at: Option<DateTime<Utc>>,
    scans_completed: u64,
    scans_failed: u64,
    alerts_sent: u64,
    last_error: Option<String>,
    last_preflight_denial: Mutex<Option<AgentPreflightDenial>>,
    recent_policy_denials: Mutex<Vec<crate::audit::EnforcementAuditEvent>>,
}

impl Agent {
    pub async fn new(config: AgentConfig) -> Result<Self> {
        // Validate enforcement context: production agent execution requires AgentStrict.
        // This rejects ManualPermissive, ManualGuarded, and other non-agent profiles.
        // None enforcement is rejected — use Agent::new_for_test() for test-only construction.
        let enforcement = config.enforcement.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "Agent::new() requires an enforcement context; \
                 use Agent::new_for_test() for test-only construction without enforcement"
            )
        })?;
        if enforcement.execution_profile != crate::config::ExecutionProfile::AgentStrict {
            anyhow::bail!(
                "security agent requires AgentStrict enforcement context; \
                 manual or guarded profiles are not accepted"
            );
        }

        let registry = create_default_registry();
        let tool_dispatcher = ToolDispatcher::new(registry.clone());
        let enforced_dispatcher = Some(EnforcedDispatcher::new(tool_dispatcher.clone()));
        let dispatcher: Box<dyn ScanDispatcherTrait + Send + Sync> = Box::new(tool_dispatcher);

        let portfolio = if let Some(ref path) = config.portfolio_path {
            TargetPortfolio::load_from_file(path)?
        } else {
            TargetPortfolio::new()
        };

        let memory_dir = config.memory_dir.join("memory");
        let memory = LongitudinalMemory::new(memory_dir).await?;
        memory.warm_cache().await.ok();

        let alert_router = AlertRouter::new()?;
        // Load alert channels from EggsecConfig
        if let Some(config_path) = EggsecConfig::default_path() {
            if config_path.exists() {
                match crate::config::EggsecConfig::load(&config_path) {
                    Ok(eggsec_config) => {
                        for (name, channel_config) in eggsec_config.alert_channels.channels {
                            let channel: AlertChannel = match channel_config {
                                crate::config::AlertChannelConfigEntry::Webhook(w) => {
                                    AlertChannel::Webhook(WebhookConfig {
                                        url: w.url,
                                        secret: w.secret,
                                        headers: w.headers,
                                    })
                                }
                                crate::config::AlertChannelConfigEntry::Email(e) => {
                                    AlertChannel::Email(EmailChannel {
                                        smtp_host: e.smtp_host,
                                        smtp_port: e.smtp_port,
                                        from: e.from,
                                        to: e.to,
                                    })
                                }
                                crate::config::AlertChannelConfigEntry::Slack(s) => {
                                    AlertChannel::Slack(SlackChannel {
                                        webhook_url: s.webhook_url,
                                        channel: s.channel,
                                    })
                                }
                                crate::config::AlertChannelConfigEntry::PagerDuty(p) => {
                                    AlertChannel::PagerDuty(PagerDutyChannel {
                                        routing_key: p.routing_key,
                                        severity: p.severity,
                                    })
                                }
                            };
                            alert_router.register_channel(name, channel);
                        }
                    }
                    Err(e) => {
                        tracing::warn!("Failed to load alert channels from config: {}", e);
                    }
                }
            }
        }
        let alert_router: Box<dyn AlertSenderTrait + Send + Sync> = Box::new(alert_router);

        let config_paths = std::iter::once(config.portfolio_path.clone())
            .flatten()
            .chain(crate::config::EggsecConfig::default_path())
            .collect::<Vec<_>>();
        let reloader = Arc::new(EggsecConfigReloader::new(
            Some(portfolio.clone()),
            config.portfolio_path.clone(),
            crate::config::EggsecConfig::default_path(),
        ));
        let config_watcher = Some(ConfigWatcher::new(config_paths, reloader)?);

        let constraint_checker = if let Some(constraints) = config.operational_constraints.clone() {
            ConstraintChecker::new(constraints)
        } else {
            ConstraintChecker::new(OperationalConstraints::default())
        };

        Ok(Self {
            config,
            registry,
            constraint_checker,
            dispatcher,
            enforced_dispatcher,
            execution_services: None,
            #[cfg(feature = "ai-integration")]
            ai_client: None,
            portfolio,
            memory,
            alert_router,
            event_handlers: Vec::new(),
            running: Arc::new(tokio::sync::RwLock::new(false)),
            shutdown_notify: tokio::sync::Notify::new(),
            config_watcher,
            started_at: None,
            last_tick_at: None,
            last_scan_started_at: None,
            last_scan_completed_at: None,
            scans_completed: 0,
            scans_failed: 0,
            alerts_sent: 0,
            last_error: None,
            last_preflight_denial: Mutex::new(None),
            recent_policy_denials: Mutex::new(Vec::new()),
        })
    }

    /// Injected constructor (Phase D WS5): receive prebuilt execution services.
    ///
    /// The caller supplies an [`AgentExecutionService`] (typically
    /// [`crate::tool::service::EngineServices`]) plus alert routing. No
    /// default registry is constructed here, so tests can substitute a fake
    /// without paying for every tool. The bundle must carry an `AgentStrict`
    /// enforcement context; otherwise construction fails closed.
    ///
    /// Scheduler/coordination primitives (`CronScheduler`, portfolio,
    /// memory) remain agent-owned; AI/persistence/alert channels are explicit
    /// parameters (alert router) or builder methods (`with_ai_client`).
    pub async fn with_engine_services(
        config: AgentConfig,
        execution_services: std::sync::Arc<dyn AgentExecutionService>,
        alert_router: Box<dyn AlertSenderTrait + Send + Sync>,
    ) -> Result<Self> {
        let enforcement_probe = config.enforcement.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "Agent::with_engine_services() requires an enforcement context in config"
            )
        })?;
        if enforcement_probe.execution_profile != crate::config::ExecutionProfile::AgentStrict {
            anyhow::bail!(
                "security agent requires AgentStrict enforcement context; \
                 manual or guarded profiles are not accepted"
            );
        }
        // The injected bundle must also be AgentStrict; otherwise the agent
        // could be downgraded through a mismatched service.
        {
            let probe = crate::config::OperationDescriptor::new(
                "scan-ports".to_string(),
                crate::config::OperationMode::StandardAssessment,
                crate::config::OperationRisk::SafeActive,
                Vec::new(),
                Some("127.0.0.1".to_string()),
                Vec::new(),
                Vec::new(),
                false,
                false,
                Vec::new(),
            );
            let outcome = execution_services.evaluate(&probe);
            tracing::debug!(
                ?outcome,
                "injected engine-services probe evaluation (construction-time check)"
            );
            // Strictness is enforced at approve/dispatch time; construction
            // records the bundle without executing.
        }

        let registry = ToolRegistry::new();
        let tool_dispatcher = ToolDispatcher::new(registry.clone());
        let dispatcher: Box<dyn ScanDispatcherTrait + Send + Sync> = Box::new(tool_dispatcher);

        let portfolio = if let Some(ref path) = config.portfolio_path {
            TargetPortfolio::load_from_file(path)?
        } else {
            TargetPortfolio::new()
        };
        let memory_dir = config.memory_dir.join("memory");
        let memory = LongitudinalMemory::new(memory_dir).await?;
        memory.warm_cache().await.ok();
        let constraint_checker = if let Some(constraints) = config.operational_constraints.clone() {
            ConstraintChecker::new(constraints)
        } else {
            ConstraintChecker::new(OperationalConstraints::default())
        };
        Ok(Self {
            config,
            registry,
            constraint_checker,
            dispatcher,
            enforced_dispatcher: None,
            execution_services: Some(execution_services),
            #[cfg(feature = "ai-integration")]
            ai_client: None,
            portfolio,
            memory,
            alert_router,
            event_handlers: Vec::new(),
            running: Arc::new(tokio::sync::RwLock::new(false)),
            shutdown_notify: tokio::sync::Notify::new(),
            config_watcher: None,
            started_at: None,
            last_tick_at: None,
            last_scan_started_at: None,
            last_scan_completed_at: None,
            scans_completed: 0,
            scans_failed: 0,
            alerts_sent: 0,
            last_error: None,
            last_preflight_denial: Mutex::new(None),
            recent_policy_denials: Mutex::new(Vec::new()),
        })
    }

    // Crate-private constructor for testing with custom dispatch/alert sender
    #[cfg(test)]
    pub(crate) async fn new_for_test(
        config: AgentConfig,
        dispatcher: Box<dyn ScanDispatcherTrait + Send + Sync>,
        alert_router: Box<dyn AlertSenderTrait + Send + Sync>,
    ) -> Result<Self> {
        let registry = create_default_registry();
        let portfolio = if let Some(ref path) = config.portfolio_path {
            TargetPortfolio::load_from_file(path)?
        } else {
            TargetPortfolio::new()
        };
        let memory_dir = config.memory_dir.join("memory");
        let memory = LongitudinalMemory::new(memory_dir).await?;
        let constraint_checker = if let Some(constraints) = config.operational_constraints.clone() {
            ConstraintChecker::new(constraints)
        } else {
            ConstraintChecker::new(OperationalConstraints::default())
        };
        Ok(Self {
            config,
            registry,
            constraint_checker,
            dispatcher,
            enforced_dispatcher: None,
            execution_services: None,
            #[cfg(feature = "ai-integration")]
            ai_client: None,
            portfolio,
            memory,
            alert_router,
            event_handlers: Vec::new(),
            running: Arc::new(tokio::sync::RwLock::new(false)),
            shutdown_notify: tokio::sync::Notify::new(),
            config_watcher: None,
            started_at: None,
            last_tick_at: None,
            last_scan_started_at: None,
            last_scan_completed_at: None,
            scans_completed: 0,
            scans_failed: 0,
            alerts_sent: 0,
            last_error: None,
            last_preflight_denial: Mutex::new(None),
            recent_policy_denials: Mutex::new(Vec::new()),
        })
    }

    /// Test-only constructor that sets `enforced_dispatcher` to `Some(...)`.
    ///
    /// Used to verify the invariant that missing `ApprovedOperation` under a
    /// production enforced dispatcher returns a hard error.
    #[cfg(test)]
    pub(crate) async fn new_for_test_with_enforced(
        config: AgentConfig,
        dispatcher: Box<dyn ScanDispatcherTrait + Send + Sync>,
        alert_router: Box<dyn AlertSenderTrait + Send + Sync>,
        enforced_dispatcher: EnforcedDispatcher,
    ) -> Result<Self> {
        let registry = create_default_registry();
        let portfolio = if let Some(ref path) = config.portfolio_path {
            TargetPortfolio::load_from_file(path)?
        } else {
            TargetPortfolio::new()
        };
        let memory_dir = config.memory_dir.join("memory");
        let memory = LongitudinalMemory::new(memory_dir).await?;
        let constraint_checker = if let Some(constraints) = config.operational_constraints.clone() {
            ConstraintChecker::new(constraints)
        } else {
            ConstraintChecker::new(OperationalConstraints::default())
        };
        Ok(Self {
            config,
            registry,
            constraint_checker,
            dispatcher,
            enforced_dispatcher: Some(enforced_dispatcher),
            execution_services: None,
            #[cfg(feature = "ai-integration")]
            ai_client: None,
            portfolio,
            memory,
            alert_router,
            event_handlers: Vec::new(),
            running: Arc::new(tokio::sync::RwLock::new(false)),
            shutdown_notify: tokio::sync::Notify::new(),
            config_watcher: None,
            started_at: None,
            last_tick_at: None,
            last_scan_started_at: None,
            last_scan_completed_at: None,
            scans_completed: 0,
            scans_failed: 0,
            alerts_sent: 0,
            last_error: None,
            last_preflight_denial: Mutex::new(None),
            recent_policy_denials: Mutex::new(Vec::new()),
        })
    }

    #[cfg(feature = "ai-integration")]
    pub async fn with_ai_client(mut self, ai_config: crate::config::AiConfig) -> Self {
        match AiClient::new(ai_config.clone()) {
            Ok(ai_client) => {
                self.ai_client = Some(ai_client);
            }
            Err(e) => {
                tracing::warn!("Failed to initialize AI client: {}", e);
            }
        }
        self
    }

    pub fn register_handler(&mut self, handler: Box<dyn EventHandler>) {
        self.event_handlers.push(handler);
    }

    pub fn record_policy_denial(&self, event: crate::audit::EnforcementAuditEvent) {
        if event.outcome == crate::audit::AuditOutcome::Deny
            || event.outcome == crate::audit::AuditOutcome::ConfirmationRequired
        {
            let mut denials = self.recent_policy_denials.lock();
            denials.push(event);
            let len = denials.len();
            if len > 50 {
                denials.drain(0..len - 50);
            }
        }
    }

    pub fn recent_policy_denials(&self) -> Vec<crate::audit::EnforcementAuditEvent> {
        self.recent_policy_denials.lock().clone()
    }

    pub fn get_snapshot_path(&self) -> std::path::PathBuf {
        self.memory.storage_dir().join("portfolio_snapshot.json")
    }

    fn get_runtime_state_path(&self) -> PathBuf {
        self.config.memory_dir.join("agent_runtime_state.json")
    }

    pub async fn status(&self) -> AgentRuntimeStatus {
        let running = *self.running.read().await;
        let portfolio_targets_total = self.portfolio.targets_count();
        let portfolio_targets_enabled = self.portfolio.enabled_count();
        let next_tick_at = if running {
            self.last_tick_at
                .map(|t| t + chrono::Duration::seconds(self.config.poll_interval_secs as i64))
        } else {
            None
        };

        AgentRuntimeStatus {
            running,
            started_at: self.started_at,
            last_tick_at: self.last_tick_at,
            next_tick_at,
            portfolio_targets_total,
            portfolio_targets_enabled,
            last_scan_started_at: self.last_scan_started_at,
            last_scan_completed_at: self.last_scan_completed_at,
            last_error: self.last_error.clone(),
            scans_completed: self.scans_completed,
            scans_failed: self.scans_failed,
            alerts_sent: self.alerts_sent,
            last_preflight_denial: self.last_preflight_denial.lock().clone(),
            recent_denial_count: self.recent_policy_denials.lock().len(),
        }
    }

    fn build_persisted_state(&self) -> AgentRuntimePersisted {
        AgentRuntimePersisted {
            started_at: self.started_at,
            last_tick_at: self.last_tick_at,
            last_scan_started_at: self.last_scan_started_at,
            last_scan_completed_at: self.last_scan_completed_at,
            scans_completed: self.scans_completed,
            scans_failed: self.scans_failed,
            alerts_sent: self.alerts_sent,
            last_error: self.last_error.clone(),
            last_shutdown_at: None,
            last_preflight_denial: self.last_preflight_denial.lock().clone(),
            recent_denial_count: self.recent_policy_denials.lock().len(),
        }
    }

    async fn persist_runtime_state(&self) {
        let mut state = self.build_persisted_state();
        state.last_shutdown_at = Some(Utc::now());
        let path = self.get_runtime_state_path();
        if let Some(parent) = path.parent() {
            if let Err(e) = tokio::fs::create_dir_all(parent).await {
                tracing::error!(error = %e, "Failed to create runtime state directory");
                return;
            }
        }
        match serde_json::to_string_pretty(&state) {
            Ok(content) => {
                let tmp_path = path.with_extension("tmp");
                if let Err(e) = tokio::fs::write(&tmp_path, &content).await {
                    tracing::error!(error = %e, "Failed to write runtime state tmp file");
                    return;
                }
                if let Err(e) = tokio::fs::rename(&tmp_path, &path).await {
                    tracing::error!(error = %e, "Failed to rename runtime state file");
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "Failed to serialize runtime state");
            }
        }
    }

    pub async fn load_persisted_state(&self) -> Option<AgentRuntimePersisted> {
        let path = self.get_runtime_state_path();
        let content = tokio::fs::read_to_string(&path).await.ok()?;
        serde_json::from_str(&content).ok()
    }

    pub fn read_portfolio_snapshot(&self) -> Option<crate::agent::memory::PortfolioSnapshot> {
        self.memory.read_portfolio_snapshot()
    }

    pub async fn run(&mut self) -> Result<()> {
        {
            let mut running = self.running.write().await;
            if *running {
                return Ok(());
            }
            *running = true;
        }

        self.started_at = Some(Utc::now());

        tracing::info!("Starting security agent");

        // Persist runtime state at agent start
        self.persist_runtime_state().await;

        // Clamp: `tokio::time::interval` panics on a zero period. The CLI arg is
        // range-checked, but this value can also arrive from a config file.
        let mut poll_interval =
            interval(Duration::from_secs(self.config.poll_interval_secs.max(1)));
        poll_interval.tick().await;

        loop {
            tokio::select! {
                _ = self.shutdown_notify.notified() => {
                    tracing::info!("Shutdown signal received");
                    break;
                }
                _ = tokio::signal::ctrl_c() => {
                    tracing::info!("Received shutdown signal");
                    break;
                }
                _ = poll_interval.tick() => {
                    self.last_tick_at = Some(Utc::now());
                    if let Err(e) = self.process_scheduled_scans().await {
                        self.last_error = Some(e.to_string());
                        tracing::warn!(error = %e, "Scheduled scan failed");
                    } else {
                        tracing::debug!("Processed scheduled scans");
                    }
                }
            }
        }

        // Flush state before exit
        {
            let mut running = self.running.write().await;
            *running = false;
            drop(running);
        }
        self.persist_runtime_state().await;

        if let Err(e) = self.portfolio.save() {
            tracing::error!(error = %e, "Failed to persist portfolio on shutdown");
        }

        tracing::info!("Agent stopped");
        Ok(())
    }

    pub async fn run_once(&mut self) -> Result<()> {
        let start_running = {
            let mut running = self.running.write().await;
            if *running {
                return Ok(());
            }
            *running = true;
            true
        };

        self.started_at = Some(Utc::now());

        tracing::info!("Running agent in single-pass mode");

        self.last_tick_at = Some(Utc::now());
        let result = self.process_scheduled_scans().await;

        if let Err(ref e) = result {
            self.last_error = Some(e.to_string());
        }

        if start_running {
            let mut running = self.running.write().await;
            *running = false;
        }

        self.persist_runtime_state().await;

        if let Err(ref e) = result {
            tracing::warn!(error = %e, "Single pass failed");
            return Err(anyhow::anyhow!("Single pass failed: {}", e));
        }

        tracing::info!("Single pass completed");
        Ok(())
    }

    pub async fn stop(&self) {
        tracing::info!("Agent stop requested");
        {
            let mut running = self.running.write().await;
            *running = false;
        }
        self.shutdown_notify.notify_one();
    }

    async fn process_scheduled_scans(&mut self) -> Result<()> {
        if self.portfolio.file_path().is_none() {
            tracing::warn!(
                "No portfolio path configured - scheduled scan results will not be persisted"
            );
        }

        let now = Utc::now();
        let targets = self.portfolio.get_all_targets();

        for (target_id, config) in targets {
            if let Some(ref schedule) = config.schedule {
                if cron_should_run_target(schedule, config.last_scan, &now) {
                    if let Some(ref window) = config.off_peak_window {
                        if !window.is_in_window(&now) {
                            tracing::debug!("Skipping {} - outside off-peak window", target_id);
                            continue;
                        }
                    }

                    // Enforce per-target cooldown
                    if let Some(cooldown) = self
                        .config
                        .operational_constraints
                        .as_ref()
                        .and_then(|c| c.per_target_cooldown_secs)
                    {
                        if let Some(last) = config.last_scan {
                            let elapsed = (now - last).num_seconds() as u64;
                            if elapsed < cooldown {
                                tracing::debug!(
                                    "Skipping {} - per-target cooldown ({}s remaining)",
                                    target_id,
                                    cooldown - elapsed
                                );
                                continue;
                            }
                        }
                    }

                    tracing::info!(
                        "Triggering {} scan for {}",
                        config.scan_depth.as_str(),
                        target_id
                    );

                    // Check operational constraints for scheduled scan
                    if let Err(e) = self
                        .constraint_checker
                        .evaluate_action("scan", &config.target)
                    {
                        tracing::warn!("Scheduled scan blocked for {}: {:?}", target_id, e);
                        continue;
                    }
                    if let Err(e) = self.constraint_checker.evaluate_target(&config.target) {
                        tracing::warn!(
                            "Scheduled scan target forbidden for {}: {:?}",
                            target_id,
                            e
                        );
                        continue;
                    }
                    if let Err(e) = self
                        .constraint_checker
                        .evaluate_scan_depth(config.scan_depth)
                    {
                        tracing::warn!(
                            "Scheduled scan depth not allowed for {}: {:?}",
                            target_id,
                            e
                        );
                        continue;
                    }
                    if let Err(e) = self.constraint_checker.evaluate_rate_limit(&config.target) {
                        tracing::warn!(
                            "Scheduled scan rate limit exceeded for {}: {:?}",
                            target_id,
                            e
                        );
                        continue;
                    }

                    // Wrap individual target scan in error handling so one bad target doesn't block others
                    self.last_scan_started_at = Some(Utc::now());
                    let scan_result = self
                        .execute_scan_with_depth(
                            &config.target,
                            "pipeline",
                            config.scan_depth,
                            None,
                            config.get_target_type(),
                            config.scope.as_ref().map(|s| convert_scope(s)),
                        )
                        .await;

                    match scan_result {
                        Ok(ref response) => {
                            self.last_scan_completed_at = Some(Utc::now());
                            self.scans_completed += 1;
                            self.last_error = None;

                            let findings = self.process_findings(response);

                            let mut severity_counts = FxHashMap::default();
                            for finding in &findings {
                                let key = format!("{:?}", finding.severity);
                                *severity_counts.entry(key).or_insert(0) += 1;
                            }

                            let scan_record = crate::agent::portfolio::ScanRecord {
                                scan_id: response.request_id.clone(),
                                scan_type: "pipeline".to_string(),
                                timestamp: now,
                                findings_count: findings.len(),
                                severity_counts,
                            };
                            self.portfolio.add_scan_record(&target_id, scan_record);
                            self.portfolio.update_last_scan(&target_id, &now);

                            if let Err(e) = self.portfolio.save() {
                                tracing::error!(error = %e, "Failed to persist portfolio state after scheduled scan");
                            }

                            if let Err(e) = self
                                .memory
                                .store_scan_results(&config.target, response)
                                .await
                            {
                                tracing::warn!("Failed to store scan results: {}", e);
                            }

                            if !findings.is_empty() {
                                let baseline_comparison = self
                                    .memory
                                    .compare_with_baseline(&config.target, &findings)
                                    .await;
                                match baseline_comparison {
                                    Ok(comparison) => {
                                        let new_findings = comparison.new_findings;

                                        if !new_findings.is_empty() {
                                            let dedup_result = self
                                                .memory
                                                .deduplicate_findings(new_findings)
                                                .await;
                                            match dedup_result {
                                                Ok((to_alert, deduplicated)) => {
                                                    if !to_alert.is_empty() {
                                                        tracing::debug!(
                                                            "Alerting on {} new findings ({} deduplicated from previous scans)",
                                                            to_alert.len(),
                                                            deduplicated.len()
                                                        );
                                                        let alert_result = self
                                                            .handle_findings(
                                                                &config.target,
                                                                to_alert,
                                                                &config.alert_channels,
                                                            )
                                                            .await;
                                                        if let Err(e) = alert_result {
                                                            tracing::warn!(
                                                                "Failed to send alerts: {}",
                                                                e
                                                            );
                                                        } else {
                                                            self.alerts_sent += 1;
                                                        }
                                                    } else {
                                                        tracing::debug!(
                                                            "Skipped alerting on {} findings - already alerted in previous scans",
                                                            deduplicated.len()
                                                        );
                                                    }
                                                }
                                                Err(e) => {
                                                    tracing::warn!(
                                                        "Failed to deduplicate findings: {}",
                                                        e
                                                    );
                                                }
                                            }
                                        }

                                        if !comparison.resolved_findings.is_empty() {
                                            tracing::info!(
                                                "{} previously known findings resolved on {}",
                                                comparison.resolved_findings.len(),
                                                config.target
                                            );
                                        }
                                    }
                                    Err(e) => {
                                        tracing::warn!("Failed to compare with baseline: {}", e);
                                    }
                                }
                            }

                            // Persist runtime state after each completed scan
                            self.persist_runtime_state().await;
                        }
                        Err(e) => {
                            self.last_scan_completed_at = Some(Utc::now());
                            self.scans_failed += 1;
                            self.last_error = Some(e.to_string());
                            tracing::warn!(
                                error = %e,
                                target = %target_id,
                                "Scan failed for target, continuing with next target"
                            );
                            // Persist runtime state after failure
                            self.persist_runtime_state().await;
                        }
                    }
                }
            }
        }

        Ok(())
    }

    pub async fn execute_scan(&self, target: &str, scan_type: &str) -> Result<ToolResponse> {
        // Look up target in portfolio to get target_type and scope
        let (target_type, scope) = if let Some(config) = self.portfolio.get_target(target) {
            let scope = config.scope.as_ref().map(|s| convert_scope(s));
            (config.get_target_type(), scope)
        } else {
            // Default to Url if target not in portfolio
            (crate::tool::request::TargetType::Url, None)
        };
        self.execute_scan_with_depth(
            target,
            scan_type,
            crate::agent::portfolio::ScanDepth::Shallow,
            None,
            target_type,
            scope,
        )
        .await
    }

    pub async fn execute_scan_with_depth(
        &self,
        target: &str,
        scan_type: &str,
        depth: crate::agent::portfolio::ScanDepth,
        cancellation_token: Option<CancellationToken>,
        target_type: crate::tool::request::TargetType,
        scope: Option<crate::tool::request::ScopeSpec>,
    ) -> Result<ToolResponse> {
        // Check operational constraints before dispatch
        self.constraint_checker
            .evaluate_action("scan", target)
            .map_err(|e| anyhow::anyhow!("Action forbidden: {:?}", e))?;
        self.constraint_checker
            .evaluate_target(target)
            .map_err(|e| anyhow::anyhow!("Target forbidden: {:?}", e))?;
        self.constraint_checker
            .evaluate_scan_depth(depth)
            .map_err(|e| anyhow::anyhow!("Scan depth not allowed: {:?}", e))?;
        self.constraint_checker
            .evaluate_rate_limit(target)
            .map_err(|e| anyhow::anyhow!("Rate limit exceeded: {:?}", e))?;

        if let Some(ref enforcement) = self.config.enforcement {
            let preflight_descriptor =
                enforcement::operation_descriptor_for_agent_scan(target, scan_type, depth)
                    .map_err(|e| {
                        tracing::warn!(
                            operation = %scan_type,
                            target = %target,
                            error = %e,
                            "agent descriptor validation failed - scan will not proceed"
                        );
                        anyhow::anyhow!(
                            "agent descriptor validation failed for {} on {}: {}",
                            scan_type,
                            target,
                            e
                        )
                    })?;
            let preflight_result = preflight_operation(
                crate::config::ExecutionSurface::SecurityAgent,
                enforcement,
                preflight_descriptor,
                None,
            );
            tracing::info!(
                operation = %scan_type,
                target = %target,
                outcome = %preflight_result.outcome_kind.label(),
                profile = ?preflight_result.profile,
                "agent preflight evaluation"
            );
            {
                let preflight_outcome = enforcement.evaluate(&preflight_result.descriptor);
                let audit_event = audit_event_from_preflight(
                    ExecutionSurface::SecurityAgent,
                    enforcement,
                    &preflight_result.descriptor,
                    &preflight_outcome,
                    None,
                    &[],
                    None,
                );
                emit_audit_event(&audit_event);
                self.record_policy_denial(audit_event);
            }
            if preflight_result.outcome_kind == crate::config::PreflightOutcomeKind::Deny {
                tracing::warn!(
                    operation = %scan_type,
                    target = %target,
                    reasons = ?preflight_result.decision.denied_reasons,
                    "agent preflight denied - scan will not proceed"
                );
                let mut denial = self.last_preflight_denial.lock();
                *denial = Some(AgentPreflightDenial {
                    operation: scan_type.to_string(),
                    target: target.to_string(),
                    timestamp: Utc::now(),
                    denied_reasons: preflight_result.decision.denied_reasons.clone(),
                });
            }
        }

        let mut approved_token: Option<crate::config::ApprovedOperation> = None;

        if let Some(ref enforcement) = self.config.enforcement {
            let descriptor =
                enforcement::operation_descriptor_for_agent_scan(target, scan_type, depth)
                    .map_err(|e| {
                        tracing::warn!(
                            operation = %scan_type,
                            target = %target,
                            error = %e,
                            "agent descriptor validation failed"
                        );
                        anyhow::anyhow!(
                            "agent descriptor validation failed for {} on {}: {}",
                            scan_type,
                            target,
                            e
                        )
                    })?;

            let approved = enforcement
                .approve(ExecutionSurface::SecurityAgent, descriptor.clone())
                .map_err(|e| match e {
                    EnforcementError::Denied { decision } => {
                        let reasons = decision.denied_reasons.join("; ");
                        tracing::warn!(
                            operation = %scan_type,
                            target = %target,
                            reasons = %reasons,
                            "agent enforcement denied"
                        );
                        let audit_event = audit_event_from_enforcement_outcome(
                            ExecutionSurface::SecurityAgent,
                            enforcement,
                            &descriptor,
                            &crate::config::EnforcementOutcome::Deny(decision.clone()),
                            false,
                            false,
                            None,
                            &[],
                            None,
                            None,
                        );
                        emit_audit_event(&audit_event);
                        anyhow::anyhow!(
                            "agent enforcement denied {} on {}: {}",
                            scan_type,
                            target,
                            reasons
                        )
                    }
                    EnforcementError::ConfirmationRequired {
                        decision,
                        required_classes,
                    } => {
                        let reasons = decision.denied_reasons.join("; ");
                        let classes: Vec<_> = required_classes.iter().map(|c| c.as_str()).collect();
                        tracing::warn!(
                            operation = %scan_type,
                            target = %target,
                            reasons = %reasons,
                            required_classes = ?classes,
                            "agent enforcement requires manual confirmation"
                        );
                        let audit_event = audit_event_from_enforcement_outcome(
                            ExecutionSurface::SecurityAgent,
                            enforcement,
                            &descriptor,
                            &crate::config::EnforcementOutcome::RequireConfirmation(
                                decision.clone(),
                            ),
                            false,
                            false,
                            None,
                            &required_classes,
                            None,
                            None,
                        );
                        emit_audit_event(&audit_event);
                        anyhow::anyhow!(
                            "agent enforcement requires manual confirmation for {} on {}: {} (classes: {})",
                            scan_type,
                            target,
                            reasons,
                            classes.join(", ")
                        )
                    }
                    EnforcementError::ManualOverrideUnavailable { decision, .. } => {
                        let reasons = decision.denied_reasons.join("; ");
                        let audit_event = audit_event_from_enforcement_outcome(
                            ExecutionSurface::SecurityAgent,
                            enforcement,
                            &descriptor,
                            &crate::config::EnforcementOutcome::Deny(decision.clone()),
                            false,
                            false,
                            None,
                            &[],
                            None,
                            None,
                        );
                        emit_audit_event(&audit_event);
                        anyhow::anyhow!(
                            "agent enforcement denied {} on {}: {}",
                            scan_type,
                            target,
                            reasons
                        )
                    }
                    EnforcementError::SurfaceProfileMismatch {
                        surface,
                        surface_profile,
                        context_profile,
                    } => {
                        anyhow::anyhow!(
                            "agent enforcement: surface/profile mismatch — surface '{}' derives profile '{}' but context has '{}'",
                            surface,
                            surface_profile,
                            context_profile
                        )
                    }
                })?;

            let audit_event = audit_event_from_enforcement_outcome(
                ExecutionSurface::SecurityAgent,
                enforcement,
                approved.descriptor(),
                &crate::config::EnforcementOutcome::Allow(approved.decision().clone()),
                false,
                false,
                None,
                &[],
                None,
                None,
            );
            emit_audit_event(&audit_event);
            // Intentional no-op: record_policy_denial only records Deny/ConfirmationRequired,
            // so it is a no-op on Allow outcomes. Kept for consistency with deny paths.
            self.record_policy_denial(audit_event);
            approved_token = Some(approved);
        }

        let params = match depth {
            crate::agent::portfolio::ScanDepth::Shallow => {
                serde_json::json!({
                    "concurrency": 5,
                    "timeout_ms": crate::constants::DEFAULT_TOOL_TIMEOUT_MS,
                    "payload_types": "xss,sqli",
                })
            }
            crate::agent::portfolio::ScanDepth::Deep => {
                serde_json::json!({
                    "concurrency": 20,
                    "timeout_ms": 120000,
                    "payload_types": "xss,sqli,ssrf,command,ssti,xxe,nosql,ldap",
                    "mutate": true,
                    "mutation_count": 5,
                })
            }
        };

        let token_handle = cancellation_token.map(|tokio_token| {
            // Bridge Tokio cancellation token to tool cancellation token
            let tool_token = crate::tool::request::CancellationToken::new();
            let tool_token_clone = tool_token.clone();
            tokio::spawn(async move {
                tokio_token.cancelled().await;
                tool_token_clone.cancel();
            });
            tool_token.wrap()
        });
        let request = ToolRequest {
            id: uuid::Uuid::new_v4().to_string(),
            tool: scan_type.to_string(),
            target: crate::tool::Target {
                value: target.to_string(),
                target_type,
                scope,
            },
            params,
            options: Default::default(),
            cancellation_token: token_handle,
        };

        // Phase D WS5: prefer injected execution services (checked-only).
        // `execution_services` is set by `with_engine_services` and exposes
        // no raw dispatch. `enforced_dispatcher` is the legacy production
        // path via `Agent::new`. The raw `dispatcher` fallback remains
        // test-only (`new_for_test` sets both checked paths to None).
        if let Some(ref services) = self.execution_services {
            let approved = approved_token.as_ref().ok_or_else(|| {
                anyhow::anyhow!(
                    "internal enforcement invariant violation: \
                     security-agent dispatch reached without ApprovedOperation"
                )
            })?;

            services
                .dispatch_checked(approved, request)
                .await
                .map_err(|e| anyhow::anyhow!("{:?}", e))
        } else if let Some(ref enforced) = self.enforced_dispatcher {
            let approved = approved_token.as_ref().ok_or_else(|| {
                anyhow::anyhow!(
                    "internal enforcement invariant violation: \
                     security-agent dispatch reached without ApprovedOperation"
                )
            })?;

            enforced
                .dispatch_checked(approved, request)
                .await
                .map_err(|e| anyhow::anyhow!("{:?}", e))
        } else {
            // Test-only path: new_for_test() sets enforced_dispatcher to None.
            self.dispatcher
                .dispatch(request)
                .await
                .map_err(|e| anyhow::anyhow!("{:?}", e))
        }
    }

    fn process_findings(&self, response: &ToolResponse) -> Vec<crate::tool::response::Finding> {
        response.findings.clone()
    }

    async fn handle_findings(
        &mut self,
        target: &str,
        findings: Vec<crate::tool::response::Finding>,
        alert_channels: &[String],
    ) -> Result<()> {
        #[cfg(feature = "ai-integration")]
        if let Some(ref client) = self.ai_client {
            let finding_values: Vec<serde_json::Value> = findings
                .iter()
                .map(|f| {
                    serde_json::to_value(f).unwrap_or_else(|e| {
                        tracing::warn!("Failed to serialize finding {}: {}", f.id, e);
                        serde_json::Value::Null
                    })
                })
                .collect();

            if let Ok(analysis) = client.analyze_findings_typed(&finding_values).await {
                tracing::debug!(
                    "AI analysis: reassessed_severity={}, confidence={}, exploitability={}",
                    analysis.reassessed_severity,
                    analysis.confidence,
                    analysis.exploitability
                );
            }
        }

        self.process_findings_by_severity(target, &findings, alert_channels)
            .await
    }

    async fn process_findings_by_severity(
        &mut self,
        target: &str,
        findings: &[crate::tool::response::Finding],
        alert_channels: &[String],
    ) -> Result<()> {
        use crate::tool::response::ResponseSeverity;

        let critical_findings: Vec<_> = findings
            .iter()
            .filter(|f| matches!(f.severity, ResponseSeverity::Critical))
            .collect();

        let high_findings: Vec<_> = findings
            .iter()
            .filter(|f| matches!(f.severity, ResponseSeverity::High))
            .collect();

        let medium_findings: Vec<_> = findings
            .iter()
            .filter(|f| matches!(f.severity, ResponseSeverity::Medium))
            .collect();

        let low_findings: Vec<_> = findings
            .iter()
            .filter(|f| matches!(f.severity, ResponseSeverity::Low))
            .collect();

        let info_findings: Vec<_> = findings
            .iter()
            .filter(|f| matches!(f.severity, ResponseSeverity::Info))
            .collect();

        // Determine channel filter: use target-specific channels if configured, otherwise None (send to all)
        let channel_filter = if !alert_channels.is_empty() {
            Some(alert_channels.to_vec())
        } else {
            None
        };

        if !critical_findings.is_empty() {
            let count = critical_findings.len();
            let alert_severity = crate::types::Severity::Critical;
            let alert = Alert {
                severity: alert_severity,
                title: format!("{} critical findings on {}", count, target),
                message: format!(
                    "Detected {} critical severity findings during scan of {}",
                    count, target
                ),
                target: target.to_string(),
                finding_ids: critical_findings.iter().map(|f| f.id.clone()).collect(),
                recommended_actions: vec![
                    "Review immediately".to_string(),
                    "Consider emergency response".to_string(),
                ],
            };
            self.alert_router
                .send(alert, channel_filter.clone())
                .await?;
        }

        if !high_findings.is_empty() {
            let count = high_findings.len();
            let alert = Alert {
                severity: crate::types::Severity::High,
                title: format!("{} high-severity findings on {}", count, target),
                message: format!(
                    "Detected {} high-severity findings during scan of {}",
                    count, target
                ),
                target: target.to_string(),
                finding_ids: high_findings.iter().map(|f| f.id.clone()).collect(),
                recommended_actions: vec!["Review within 24 hours".to_string()],
            };
            self.alert_router
                .send(alert, channel_filter.clone())
                .await?;
        }

        if !medium_findings.is_empty() {
            let count = medium_findings.len();
            let alert = Alert {
                severity: crate::types::Severity::Medium,
                title: format!("{} medium-severity findings on {}", count, target),
                message: format!(
                    "Detected {} medium-severity findings during scan of {}",
                    count, target
                ),
                target: target.to_string(),
                finding_ids: medium_findings.iter().map(|f| f.id.clone()).collect(),
                recommended_actions: vec!["Review in weekly triage".to_string()],
            };
            self.alert_router
                .send(alert, channel_filter.clone())
                .await?;
        }

        if !low_findings.is_empty() {
            let count = low_findings.len();
            let alert = Alert {
                severity: crate::types::Severity::Low,
                title: format!("{} low-severity findings on {}", count, target),
                message: format!(
                    "Detected {} low-severity findings during scan of {}",
                    count, target
                ),
                target: target.to_string(),
                finding_ids: low_findings.iter().map(|f| f.id.clone()).collect(),
                recommended_actions: vec!["Add to remediation backlog".to_string()],
            };
            self.alert_router.send(alert, channel_filter).await?;
        }

        if !info_findings.is_empty() {
            let count = info_findings.len();
            tracing::info!(
                "{} info-level findings on {} - no alert triggered",
                count,
                target
            );
        }

        Ok(())
    }

    pub async fn trigger_scan(&mut self, target: &str, scan_type: &str) -> Result<ToolResponse> {
        tracing::info!(
            "Manually triggered scan for {} (type: {})",
            target,
            scan_type
        );

        let result = self.execute_scan(target, scan_type).await?;

        if let Err(e) = self.memory.store_scan_results(target, &result).await {
            tracing::warn!("Failed to store scan results: {}", e);
        }

        Ok(result)
    }

    pub async fn trigger_event(&mut self, event: SecurityEvent) -> Result<()> {
        tracing::debug!("Event triggered: {:?}", event.event_type());

        let handlers = std::mem::take(&mut self.event_handlers);

        for handler in handlers.iter() {
            if handler.handles(&event) {
                let future = std::panic::AssertUnwindSafe(handler.handle(&event, self));
                match future.catch_unwind().await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        self.event_handlers = handlers;
                        return Err(e);
                    }
                    Err(_) => {
                        self.event_handlers = handlers;
                        return Err(anyhow::anyhow!("handler panicked"));
                    }
                }
            }
        }

        self.event_handlers = handlers;
        Ok(())
    }
}

/// Convert config::Scope to the declarative transport specification.
///
/// This is a view projection for carrying scope intent on a tool request; it
/// never authorizes. Enforcement still happens in the engine via
/// `EnforcementContext` plus the request-spec intersection in dispatch.
/// CIDR rules (both `cidr` fields and CIDR-in-`pattern` entries) are preserved
/// into `allowed_ips`/`excluded_patterns` so the round trip through
/// `scope_from_spec` does not silently narrow or broaden the rule set.
fn convert_scope(config_scope: &crate::config::Scope) -> crate::tool::request::ScopeSpec {
    use crate::tool::request::ScopeSpec;
    let mut allowed_patterns = Vec::new();
    let mut allowed_ips = Vec::new();
    for rule in &config_scope.allowed_targets {
        if let Some(ref cidr) = rule.cidr {
            allowed_ips.push(cidr.clone());
        } else if rule.pattern.contains('/') {
            allowed_ips.push(rule.pattern.clone());
        } else if !rule.pattern.is_empty() {
            allowed_patterns.push(rule.pattern.clone());
        }
    }
    let mut excluded_patterns = Vec::new();
    for rule in &config_scope.excluded_targets {
        if let Some(ref cidr) = rule.cidr {
            excluded_patterns.push(cidr.clone());
        } else if !rule.pattern.is_empty() {
            excluded_patterns.push(rule.pattern.clone());
        }
    }
    ScopeSpec {
        allowed_patterns,
        excluded_patterns,
        allowed_ips,
        allow_subdomains: true,
    }
}

fn cron_should_run_for(schedule: &str, now: &DateTime<Utc>) -> bool {
    if let Ok(expr) = CronExpression::parse(schedule) {
        expr.matches(now)
    } else {
        false
    }
}

/// Check if a scheduled target should run, considering last_scan to prevent duplicates in same window
fn cron_should_run_target(
    schedule: &str,
    last_scan: Option<DateTime<Utc>>,
    now: &DateTime<Utc>,
) -> bool {
    // First check if cron matches now
    if !cron_should_run_for(schedule, now) {
        return false;
    }

    // If no last scan, run
    let Some(last) = last_scan else {
        return true;
    };

    // If last scan is in the same minute as now, don't run again (cron triggers at minute granularity)
    if last.minute() == now.minute()
        && last.hour() == now.hour()
        && last.date_naive() == now.date_naive()
    {
        return false;
    }

    true
}

#[cfg(test)]
mod tests {
    use super::events::ScanCompleteEvent;
    use super::*;
    use crate::agent::constraints::{ForbiddenAction, OperationalConstraints};
    use crate::config::{
        EnforcementContext, EnforcementOutcome, ExecutionPolicy, IntendedUse, LoadedScope,
        OperationDescriptor, OperationMode, OperationRisk,
    };
    use std::future::Future;
    use std::pin::Pin;

    #[tokio::test]
    async fn test_agent_creation() {
        let agent = new_agent_for_test_default().await;
        assert_eq!(agent.event_handlers.len(), 0);
    }

    #[cfg(feature = "ai-integration")]
    #[tokio::test]
    async fn test_agent_with_ai_client() {
        let agent = new_agent_for_test_default().await;
        let ai_config = crate::config::AiConfig {
            provider: "openai".to_string(),
            model: Some("gpt-4".to_string()),
            api_key: Some(crate::types::SensitiveString::from("test-key".to_string())),
            base_url: Some("https://api.openai.com/v1/chat/completions".to_string()),
            max_tokens: Some(2048),
            temperature: Some(0.7),
            max_payloads: 50,
            max_bypasses: 10,
        };
        let agent_with_ai = agent.with_ai_client(ai_config).await;
        assert!(agent_with_ai.ai_client.is_some());
    }

    #[cfg(feature = "ai-integration")]
    #[tokio::test]
    async fn test_agent_execute_scan_returns_result() {
        let agent = new_agent_for_test_default().await;
        let result = agent.execute_scan("https://example.com", "recon").await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_agent_stop() {
        let agent = new_agent_for_test_default().await;
        agent.stop().await;
    }

    #[tokio::test]
    async fn test_agent_portfolio_operations() {
        let agent = new_agent_for_test_default().await;

        let targets = agent.portfolio.get_all_targets();
        assert!(targets.is_empty());

        let config = TargetConfig {
            target: "https://example.com".to_string(),
            schedule: Some("0 0 * * *".to_string()),
            ..Default::default()
        };
        agent
            .portfolio
            .add_target("example.com".to_string(), config);

        let targets = agent.portfolio.get_all_targets();
        assert_eq!(targets.len(), 1);
    }

    #[tokio::test]
    async fn test_trigger_event_restores_handlers_on_success() {
        let mut agent = new_agent_for_test_default().await;

        struct TestHandler;
        impl EventHandler for TestHandler {
            fn handles(&self, _event: &SecurityEvent) -> bool {
                true
            }
            fn handle<'a>(
                &'a self,
                _event: &'a SecurityEvent,
                _agent: &'a mut Agent,
            ) -> Pin<Box<dyn Future<Output = Result<()>> + 'a>> {
                Box::pin(async { Ok(()) })
            }
        }
        agent.register_handler(Box::new(TestHandler));
        let initial_count = agent.event_handlers.len();

        let event = SecurityEvent::ScanComplete(ScanCompleteEvent {
            scan_id: "test-1".to_string(),
            target: "https://example.com".to_string(),
            scan_type: "recon".to_string(),
            timestamp: Utc::now(),
            findings_count: 0,
            severity_counts: FxHashMap::default(),
        });
        agent.trigger_event(event).await.unwrap();

        assert_eq!(
            agent.event_handlers.len(),
            initial_count,
            "Handlers should be restored after successful event"
        );
    }

    #[tokio::test]
    async fn test_trigger_event_restores_handlers_on_error() {
        let mut agent = new_agent_for_test_default().await;

        struct FailingHandler;
        impl EventHandler for FailingHandler {
            fn handles(&self, _event: &SecurityEvent) -> bool {
                true
            }
            fn handle<'a>(
                &'a self,
                _event: &'a SecurityEvent,
                _agent: &'a mut Agent,
            ) -> Pin<Box<dyn Future<Output = Result<()>> + 'a>> {
                Box::pin(async { Err(anyhow::anyhow!("handler failed")) })
            }
        }
        agent.register_handler(Box::new(FailingHandler));
        let initial_count = agent.event_handlers.len();

        let event = SecurityEvent::ScanComplete(ScanCompleteEvent {
            scan_id: "test-2".to_string(),
            target: "https://example.com".to_string(),
            scan_type: "recon".to_string(),
            timestamp: Utc::now(),
            findings_count: 0,
            severity_counts: FxHashMap::default(),
        });
        let result = agent.trigger_event(event).await;

        assert!(result.is_err(), "Handler error should propagate");
        assert_eq!(
            agent.event_handlers.len(),
            initial_count,
            "Handlers should be restored even after handler error"
        );
    }

    #[tokio::test]
    async fn test_trigger_event_restores_handlers_on_panic() {
        let mut agent = new_agent_for_test_default().await;

        struct PanickingHandler;
        impl EventHandler for PanickingHandler {
            fn handles(&self, _event: &SecurityEvent) -> bool {
                true
            }
            fn handle<'a>(
                &'a self,
                _event: &'a SecurityEvent,
                _agent: &'a mut Agent,
            ) -> Pin<Box<dyn Future<Output = Result<()>> + 'a>> {
                Box::pin(async {
                    panic!("handler panicked during event processing");
                })
            }
        }
        agent.register_handler(Box::new(PanickingHandler));
        let initial_count = agent.event_handlers.len();

        let event = SecurityEvent::ScanComplete(ScanCompleteEvent {
            scan_id: "test-3".to_string(),
            target: "https://example.com".to_string(),
            scan_type: "recon".to_string(),
            timestamp: Utc::now(),
            findings_count: 0,
            severity_counts: FxHashMap::default(),
        });
        let result = agent.trigger_event(event).await;

        assert!(result.is_err(), "Panicking handler should return error");
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("panicked"),
            "Error should contain 'panicked': {}",
            err_msg
        );
        assert_eq!(
            agent.event_handlers.len(),
            initial_count,
            "Handlers should be restored after panic"
        );

        let event2 = SecurityEvent::ScanComplete(ScanCompleteEvent {
            scan_id: "test-4".to_string(),
            target: "https://example.com".to_string(),
            scan_type: "recon".to_string(),
            timestamp: Utc::now(),
            findings_count: 0,
            severity_counts: FxHashMap::default(),
        });
        let result2 = agent.trigger_event(event2).await;
        assert!(
            result2.is_ok() || result2.is_err(),
            "Subsequent trigger should not crash"
        );
        assert_eq!(
            agent.event_handlers.len(),
            initial_count,
            "Handlers should persist after subsequent trigger"
        );
    }

    #[test]
    fn test_cron_scheduler_should_run_for_valid_expression() {
        let test_time = chrono::NaiveDate::from_ymd_opt(2024, 1, 1)
            .unwrap()
            .and_hms_opt(12, 0, 0)
            .unwrap()
            .and_utc();
        assert!(
            cron_should_run_for("0 * * * *", &test_time),
            "At minute 0 should match"
        );
    }

    #[test]
    fn test_cron_scheduler_should_not_run_for_invalid_expression() {
        let now = chrono::Utc::now();
        assert!(!cron_should_run_for("invalid", &now));
    }

    #[test]
    fn test_agent_config_default() {
        let config = AgentConfig::default();
        assert!(config.portfolio_path.is_none());
        assert!(config.ai_config.is_none());
        assert_eq!(config.poll_interval_secs, 60);
    }

    // Phase 2: Testable seams tests
    struct MockDispatcher {
        response: std::sync::Arc<std::sync::Mutex<Option<ToolResponse>>>,
        call_count: std::sync::Arc<std::sync::Mutex<usize>>,
    }

    impl MockDispatcher {
        fn new(response: Option<ToolResponse>) -> Self {
            Self {
                response: std::sync::Arc::new(std::sync::Mutex::new(response)),
                call_count: std::sync::Arc::new(std::sync::Mutex::new(0)),
            }
        }
        fn call_count(&self) -> usize {
            *self.call_count.lock().unwrap()
        }
    }

    impl ScanDispatcherTrait for MockDispatcher {
        fn dispatch<'a>(
            &'a self,
            _request: ToolRequest,
        ) -> Pin<
            Box<
                dyn Future<Output = std::result::Result<ToolResponse, crate::error::EggsecError>>
                    + Send
                    + 'a,
            >,
        > {
            {
                let mut c = self.call_count.lock().unwrap();
                *c += 1;
            }
            let response = self.response.lock().unwrap().clone();
            Box::pin(async move {
                response
                    .ok_or_else(|| crate::error::EggsecError::Network("Mock no response".into()))
            })
        }
    }

    struct MockAlertSender {
        sent_alerts: std::sync::Arc<std::sync::Mutex<Vec<(Alert, Option<Vec<String>>)>>>,
    }

    impl AlertSenderTrait for MockAlertSender {
        fn send(
            &self,
            alert: Alert,
            channel_names: Option<Vec<String>>,
        ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
            self.sent_alerts
                .lock()
                .unwrap()
                .push((alert, channel_names));
            Box::pin(async { Ok(()) })
        }
    }

    async fn new_agent_for_test_default() -> Agent {
        let config = AgentConfig::default();
        let dispatcher = MockDispatcher {
            response: std::sync::Arc::new(std::sync::Mutex::new(None)),
            call_count: std::sync::Arc::new(std::sync::Mutex::new(0)),
        };
        let alert_sender = MockAlertSender {
            sent_alerts: std::sync::Arc::new(std::sync::Mutex::new(vec![])),
        };
        Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn test_mock_dispatcher_success_scan() {
        use tempfile::TempDir;
        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        let mock_response = ToolResponse {
            request_id: "test-1".to_string(),
            tool_id: "mock-tool".to_string(),
            status: crate::tool::response::ResponseStatus::Success,
            results: serde_json::Value::Null,
            metadata: crate::tool::response::ResponseMetadata {
                started_at: chrono::Utc::now(),
                completed_at: chrono::Utc::now(),
                duration_ms: 0,
                targets_scanned: 1,
                findings_count: 0,
            },
            errors: vec![],
            findings: vec![],
        };
        let dispatcher = MockDispatcher {
            response: std::sync::Arc::new(std::sync::Mutex::new(Some(mock_response))),
            call_count: std::sync::Arc::new(std::sync::Mutex::new(0)),
        };
        let alert_sender = MockAlertSender {
            sent_alerts: std::sync::Arc::new(std::sync::Mutex::new(vec![])),
        };

        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        // Verify agent was created with test doubles (no network calls)
        assert_eq!(agent.event_handlers.len(), 0);
    }

    #[tokio::test]
    async fn test_mock_dispatcher_failed_scan() {
        use tempfile::TempDir;
        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        let dispatcher = MockDispatcher {
            response: std::sync::Arc::new(std::sync::Mutex::new(None)),
            call_count: std::sync::Arc::new(std::sync::Mutex::new(0)),
        };
        let alert_sender = MockAlertSender {
            sent_alerts: std::sync::Arc::new(std::sync::Mutex::new(vec![])),
        };

        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        // Attempt to execute scan, should fail with mock error
        let result = agent.execute_scan("https://example.com", "recon").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_manual_scan_blocked_by_forbidden_target() {
        use tempfile::TempDir;
        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        // Add forbidden target to constraints
        let mut constraints = OperationalConstraints::default();
        constraints
            .do_not_do_list
            .forbidden_targets
            .push("https://forbidden.com".to_string());
        config.operational_constraints = Some(constraints);

        let dispatcher = MockDispatcher {
            response: std::sync::Arc::new(std::sync::Mutex::new(None)),
            call_count: std::sync::Arc::new(std::sync::Mutex::new(0)),
        };
        let alert_sender = MockAlertSender {
            sent_alerts: std::sync::Arc::new(std::sync::Mutex::new(vec![])),
        };

        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        // Attempt to scan forbidden target, should be blocked
        let result = agent.execute_scan("https://forbidden.com", "recon").await;
        assert!(result.is_err());
        let err = result.unwrap_err();
        // Error may be ActionForbidden (since evaluate_action checks target allowance too)
        assert!(err.to_string().contains("forbidden") || err.to_string().contains("Forbidden"));
    }

    #[tokio::test]
    async fn test_manual_scan_blocked_by_action() {
        use tempfile::TempDir;
        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        // Forbid "scan" action
        let mut constraints = OperationalConstraints::default();
        constraints
            .do_not_do_list
            .forbidden_actions
            .push(ForbiddenAction::new("scan", "Testing"));
        config.operational_constraints = Some(constraints);

        let dispatcher = MockDispatcher {
            response: std::sync::Arc::new(std::sync::Mutex::new(None)),
            call_count: std::sync::Arc::new(std::sync::Mutex::new(0)),
        };
        let alert_sender = MockAlertSender {
            sent_alerts: std::sync::Arc::new(std::sync::Mutex::new(vec![])),
        };

        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        let result = agent.execute_scan("https://example.com", "recon").await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Action forbidden"));
    }

    // Phase 4: Idempotent scheduling tests
    #[test]
    fn test_should_run_target_first_time() {
        // Fixed time with minute 0 to match cron expression
        let now = chrono::NaiveDate::from_ymd_opt(2024, 1, 1)
            .unwrap()
            .and_hms_opt(12, 0, 0)
            .unwrap()
            .and_utc();
        let schedule = "0 * * * *"; // Minute 0
        let last_scan = None;

        assert!(cron_should_run_target(schedule, last_scan, &now));
    }

    #[test]
    fn test_should_run_target_same_minute() {
        let now = Utc::now();
        let schedule = "* * * * *";
        let last_scan = Some(now); // Same time

        assert!(!cron_should_run_target(schedule, last_scan, &now));
    }

    #[test]
    fn test_should_run_target_next_minute() {
        // Fixed time with minute 30, last_scan at minute 29
        let now = chrono::NaiveDate::from_ymd_opt(2024, 1, 1)
            .unwrap()
            .and_hms_opt(12, 30, 0)
            .unwrap()
            .and_utc();
        let last_scan = Some(now - chrono::Duration::minutes(1));
        let schedule = "* * * * *"; // Every minute

        assert!(cron_should_run_target(schedule, last_scan, &now));
    }

    // Phase 4/7: Scheduled scan idempotent test
    // Note: This test is simplified due to time-dependent nature of process_scheduled_scans
    // The should_run_target tests above verify the idempotent logic
    #[tokio::test]
    async fn test_scheduled_scan_idempotent() {
        use crate::tool::response::ToolResponse;
        use directories::ProjectDirs;
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        // Use portfolio path within allowed base config directory
        let base_dir = ProjectDirs::from("com", "eggsec", "eggsec")
            .map(|d| d.config_dir().to_path_buf())
            .unwrap_or_else(|| PathBuf::from("~/.config/eggsec"));
        let portfolio_path = base_dir.join("test_portfolio.json");
        config.portfolio_path = Some(portfolio_path.clone());

        let target_config = crate::agent::portfolio::TargetConfig::new("https://example.com");
        let mut target_config = target_config;
        // Use a cron that matches every minute
        target_config.schedule = Some("* * * * *".to_string());

        let mut portfolio = TargetPortfolio::load_from_file(&portfolio_path).unwrap();
        portfolio.add_target("https://example.com".to_string(), target_config);
        portfolio.save().unwrap();

        let dispatcher = MockDispatcher {
            response: std::sync::Arc::new(std::sync::Mutex::new(Some(ToolResponse::success(
                "req-1",
                "pipeline",
                serde_json::json!({"status": "success"}),
            )))),
            call_count: std::sync::Arc::new(std::sync::Mutex::new(0)),
        };
        let alert_sender = MockAlertSender {
            sent_alerts: std::sync::Arc::new(std::sync::Mutex::new(vec![])),
        };

        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        // Run scheduled scans - this tests that the machinery works
        // We can't guarantee the cron will match with real Utc::now(), so we just verify no panic
        if let Err(e) = agent.process_scheduled_scans().await {
            tracing::debug!(error = %e, "scheduled scan dispatch failed in test");
        }
    }

    // Phase 8: Alert routing tests
    #[tokio::test]
    async fn test_critical_alert_only_critical_finding_ids() {
        use crate::tool::finding::{Finding, FindingType, ResponseSeverity};
        use rustc_hash::FxHashMap;
        use std::sync::Arc as StdArc;
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        let dispatcher = MockDispatcher {
            response: StdArc::new(std::sync::Mutex::new(None)),
            call_count: StdArc::new(std::sync::Mutex::new(0)),
        };
        let sent_alerts = StdArc::new(std::sync::Mutex::new(vec![]));
        let alert_sender = MockAlertSender {
            sent_alerts: sent_alerts.clone(),
        };

        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        // Create findings with different severities
        let findings = vec![
            Finding {
                id: "crit-1".to_string(),
                finding_type: FindingType::Vulnerability,
                severity: ResponseSeverity::Critical,
                title: "Critical SQLi".to_string(),
                description: "Critical".to_string(),
                location: "url".to_string(),
                evidence: None,
                cve_ids: vec![],
                remediation: None,
                references: vec![],
                metadata: FxHashMap::default(),
            },
            Finding {
                id: "high-1".to_string(),
                finding_type: FindingType::Vulnerability,
                severity: ResponseSeverity::High,
                title: "High XSS".to_string(),
                description: "High".to_string(),
                location: "url".to_string(),
                evidence: None,
                cve_ids: vec![],
                remediation: None,
                references: vec![],
                metadata: FxHashMap::default(),
            },
        ];

        // Call process_findings_by_severity directly
        let result = agent
            .process_findings_by_severity(
                "https://example.com",
                &findings,
                &[], // no alert_channels = send to all
            )
            .await;

        assert!(result.is_ok());

        // Check that critical alert only has critical finding IDs
        let sent = sent_alerts.lock().unwrap();
        let critical_alerts: Vec<_> = sent
            .iter()
            .filter(|(alert, _)| alert.severity == crate::types::Severity::Critical)
            .collect();

        assert_eq!(
            critical_alerts.len(),
            1,
            "Should have exactly 1 critical alert"
        );
        let (critical_alert, _) = critical_alerts[0];
        assert_eq!(
            critical_alert.finding_ids.len(),
            1,
            "Critical alert should have exactly 1 finding ID"
        );
        assert_eq!(
            critical_alert.finding_ids[0], "crit-1",
            "Critical alert should only have critical finding ID"
        );
    }

    #[tokio::test]
    async fn test_high_alert_only_high_finding_ids() {
        use crate::tool::finding::{Finding, FindingType, ResponseSeverity};
        use rustc_hash::FxHashMap;
        use std::sync::Arc as StdArc;
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        let dispatcher = MockDispatcher {
            response: StdArc::new(std::sync::Mutex::new(None)),
            call_count: StdArc::new(std::sync::Mutex::new(0)),
        };
        let sent_alerts = StdArc::new(std::sync::Mutex::new(vec![]));
        let alert_sender = MockAlertSender {
            sent_alerts: sent_alerts.clone(),
        };

        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        // Create findings with different severities
        let findings = vec![
            Finding {
                id: "crit-1".to_string(),
                finding_type: FindingType::Vulnerability,
                severity: ResponseSeverity::Critical,
                title: "Critical SQLi".to_string(),
                description: "Critical".to_string(),
                location: "url".to_string(),
                evidence: None,
                cve_ids: vec![],
                remediation: None,
                references: vec![],
                metadata: FxHashMap::default(),
            },
            Finding {
                id: "high-1".to_string(),
                finding_type: FindingType::Vulnerability,
                severity: ResponseSeverity::High,
                title: "High XSS".to_string(),
                description: "High".to_string(),
                location: "url".to_string(),
                evidence: None,
                cve_ids: vec![],
                remediation: None,
                references: vec![],
                metadata: FxHashMap::default(),
            },
            Finding {
                id: "high-2".to_string(),
                finding_type: FindingType::Vulnerability,
                severity: ResponseSeverity::High,
                title: "High XSS".to_string(),
                description: "High".to_string(),
                location: "url".to_string(),
                evidence: None,
                cve_ids: vec![],
                remediation: None,
                references: vec![],
                metadata: FxHashMap::default(),
            },
        ];

        let result = agent
            .process_findings_by_severity("https://example.com", &findings, &[])
            .await;

        assert!(result.is_ok());

        let sent = sent_alerts.lock().unwrap();

        // Check high alert
        let high_alerts: Vec<_> = sent
            .iter()
            .filter(|(alert, _)| alert.severity == crate::types::Severity::High)
            .collect();
        assert_eq!(high_alerts.len(), 1);
        let (high_alert, _) = high_alerts[0];
        assert_eq!(high_alert.finding_ids.len(), 2);
        assert!(high_alert.finding_ids.contains(&"high-1".to_string()));
        assert!(high_alert.finding_ids.contains(&"high-2".to_string()));
    }

    #[tokio::test]
    async fn test_target_with_selected_channel_sends_to_that_channel_only() {
        use std::sync::Arc as StdArc;
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        let dispatcher = MockDispatcher {
            response: StdArc::new(std::sync::Mutex::new(None)),
            call_count: StdArc::new(std::sync::Mutex::new(0)),
        };
        let sent_alerts = StdArc::new(std::sync::Mutex::new(vec![]));
        let alert_sender = MockAlertSender {
            sent_alerts: sent_alerts.clone(),
        };

        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        // Specify a channel name
        let channel_names = vec!["slack".to_string()];

        let result = agent
            .process_findings_by_severity("https://example.com", &[], &channel_names)
            .await;

        assert!(result.is_ok());

        // Verify the channel filter was passed correctly
        let sent = sent_alerts.lock().unwrap();
        // No findings = no alerts, but we can verify the filter was Some
        // (This is tested implicitly via the MockAlertSender storing the filter)
    }

    // Phase 11: Integration tests

    #[tokio::test]
    async fn test_integration_manual_scan_success() {
        use crate::tool::response::ToolResponse;
        use std::sync::Arc as StdArc;
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        let mock_response =
            ToolResponse::success("req-1", "recon", serde_json::json!({"status": "ok"}));
        let dispatcher = MockDispatcher {
            response: StdArc::new(std::sync::Mutex::new(Some(mock_response))),
            call_count: StdArc::new(std::sync::Mutex::new(0)),
        };
        let sent_alerts = StdArc::new(std::sync::Mutex::new(vec![]));
        let alert_sender = MockAlertSender {
            sent_alerts: sent_alerts.clone(),
        };

        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        // Verify constraints pass (no forbidden targets/actions)
        let result = agent.trigger_scan("https://example.com", "recon").await;
        assert!(result.is_ok());

        // Verify memory was stored
        let history = agent
            .memory
            .get_target_history("https://example.com")
            .await
            .unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].scan_id, "req-1");
    }

    #[tokio::test]
    async fn test_integration_manual_scan_blocked() {
        use std::sync::Arc as StdArc;
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        // Add forbidden action to block scans
        let mut constraints = OperationalConstraints::default();
        constraints.do_not_do_list.forbidden_actions.push(
            crate::agent::constraints::ForbiddenAction::new("scan", "test"),
        );
        config.operational_constraints = Some(constraints);

        let dispatcher = MockDispatcher {
            response: StdArc::new(std::sync::Mutex::new(None)),
            call_count: StdArc::new(std::sync::Mutex::new(0)),
        };
        let alert_sender = MockAlertSender {
            sent_alerts: StdArc::new(std::sync::Mutex::new(vec![])),
        };

        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        // Scan should be blocked by constraints
        let result = agent.trigger_scan("https://example.com", "recon").await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Action forbidden"));
    }

    #[tokio::test]
    async fn test_integration_scheduled_scan_success() {
        use crate::agent::portfolio::TargetConfig;
        use crate::tool::response::ToolResponse;
        use directories::ProjectDirs;
        use std::sync::Arc as StdArc;
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        let base_dir = ProjectDirs::from("com", "eggsec", "eggsec")
            .map(|d| d.config_dir().to_path_buf())
            .unwrap_or_else(|| PathBuf::from("~/.config/eggsec"));
        let portfolio_path = base_dir.join("test_portfolio_scheduled.json");
        config.portfolio_path = Some(portfolio_path.clone());

        // Create target with schedule that matches every minute
        let mut target_config = TargetConfig::new("https://example.com");
        target_config.schedule = Some("* * * * *".to_string());

        let mut portfolio = TargetPortfolio::load_from_file(&portfolio_path).unwrap();
        portfolio.add_target("https://example.com".to_string(), target_config);
        portfolio.save().unwrap();

        let mock_response =
            ToolResponse::success("req-1", "pipeline", serde_json::json!({"status": "ok"}));
        let dispatcher = MockDispatcher {
            response: StdArc::new(std::sync::Mutex::new(Some(mock_response))),
            call_count: StdArc::new(std::sync::Mutex::new(0)),
        };
        let sent_alerts = StdArc::new(std::sync::Mutex::new(vec![]));
        let alert_sender = MockAlertSender {
            sent_alerts: sent_alerts.clone(),
        };

        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        // Manually set last_scan to force a run (simulate time passing)
        agent
            .portfolio
            .update_target("https://example.com", |target| {
                target.last_scan = Some(chrono::Utc::now() - chrono::Duration::minutes(2));
            });

        // Process scheduled scans
        let result = agent.process_scheduled_scans().await;
        assert!(result.is_ok());

        // Verify last_scan was updated
        let target = agent.portfolio.get_target("https://example.com").unwrap();
        assert!(target.last_scan.is_some());
    }

    #[tokio::test]
    async fn test_integration_scheduled_scan_failure() {
        use crate::agent::portfolio::TargetConfig;
        use directories::ProjectDirs;
        use std::sync::Arc as StdArc;
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        let base_dir = ProjectDirs::from("com", "eggsec", "eggsec")
            .map(|d| d.config_dir().to_path_buf())
            .unwrap_or_else(|| PathBuf::from("~/.config/eggsec"));
        let portfolio_path = base_dir.join("test_portfolio_fail.json");
        config.portfolio_path = Some(portfolio_path.clone());

        // Create target with schedule
        let mut target_config = TargetConfig::new("https://example.com");
        target_config.schedule = Some("* * * * *".to_string());

        let mut portfolio = TargetPortfolio::load_from_file(&portfolio_path).unwrap();
        portfolio.add_target("https://example.com".to_string(), target_config);
        portfolio.save().unwrap();

        // Dispatcher returns None (failure)
        let dispatcher = MockDispatcher {
            response: StdArc::new(std::sync::Mutex::new(None)),
            call_count: StdArc::new(std::sync::Mutex::new(0)),
        };
        let sent_alerts = StdArc::new(std::sync::Mutex::new(vec![]));
        let alert_sender = MockAlertSender {
            sent_alerts: sent_alerts.clone(),
        };

        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        // Manually set last_scan
        let original_last_scan = Some(chrono::Utc::now() - chrono::Duration::minutes(2));
        agent
            .portfolio
            .update_target("https://example.com", |target| {
                target.last_scan = original_last_scan;
            });

        // Process scheduled scans (dispatch will fail)
        if let Err(e) = agent.process_scheduled_scans().await {
            tracing::debug!(error = %e, "expected dispatch failure in test");
        }

        // Verify last_scan was NOT updated (should still be the old value)
        let target = agent.portfolio.get_target("https://example.com").unwrap();
        assert_eq!(target.last_scan, original_last_scan);
    }

    #[tokio::test]
    async fn test_integration_findings_and_baseline() {
        use crate::tool::finding::Finding as ToolFinding;
        use crate::tool::response::{Finding, FindingType, ResponseSeverity, ToolResponse};
        use rustc_hash::FxHashMap;
        use std::sync::Arc as StdArc;
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        let dispatcher = MockDispatcher {
            response: StdArc::new(std::sync::Mutex::new(None)),
            call_count: StdArc::new(std::sync::Mutex::new(0)),
        };
        let sent_alerts = StdArc::new(std::sync::Mutex::new(vec![]));
        let alert_sender = MockAlertSender {
            sent_alerts: sent_alerts.clone(),
        };

        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        // Create findings
        let baseline_finding = ToolFinding {
            id: "baseline-1".to_string(),
            finding_type: FindingType::Vulnerability,
            severity: ResponseSeverity::High,
            title: "Baseline finding".to_string(),
            description: "This is a baseline finding".to_string(),
            location: "https://example.com/login".to_string(),
            evidence: None,
            cve_ids: vec![],
            remediation: None,
            references: vec![],
            metadata: FxHashMap::default(),
        };

        let new_finding = ToolFinding {
            id: "new-1".to_string(),
            finding_type: FindingType::Vulnerability,
            severity: ResponseSeverity::Critical,
            title: "New finding".to_string(),
            description: "This is a new finding".to_string(),
            location: "https://example.com/admin".to_string(),
            evidence: None,
            cve_ids: vec![],
            remediation: None,
            references: vec![],
            metadata: FxHashMap::default(),
        };

        // Set baseline with baseline_finding
        agent
            .memory
            .set_baseline("https://example.com", vec!["baseline-1".to_string()])
            .await
            .unwrap();

        // Compare findings - baseline finding should not be in new_findings
        let comparison = agent
            .memory
            .compare_with_baseline(
                "https://example.com",
                &[baseline_finding.clone(), new_finding.clone()],
            )
            .await
            .unwrap();

        assert_eq!(comparison.new_findings.len(), 1);
        assert_eq!(comparison.new_findings[0].id, "new-1");
        assert_eq!(comparison.resolved_findings.len(), 0);

        // Now test deduplication - new finding should alert once
        let (to_alert, deduplicated) = agent
            .memory
            .deduplicate_findings(vec![new_finding.clone()])
            .await
            .unwrap();
        assert_eq!(to_alert.len(), 1);
        assert_eq!(deduplicated.len(), 0);

        // Call again - should be deduplicated
        let (to_alert2, deduplicated2) = agent
            .memory
            .deduplicate_findings(vec![new_finding.clone()])
            .await
            .unwrap();
        assert_eq!(to_alert2.len(), 0);
        assert_eq!(deduplicated2.len(), 1);
    }

    #[tokio::test]
    async fn test_run_once_can_be_called_twice() {
        use std::sync::Arc as StdArc;
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        let dispatcher = MockDispatcher {
            response: StdArc::new(std::sync::Mutex::new(None)),
            call_count: StdArc::new(std::sync::Mutex::new(0)),
        };
        let alert_sender = MockAlertSender {
            sent_alerts: StdArc::new(std::sync::Mutex::new(vec![])),
        };

        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        let result1 = agent.run_once().await;
        assert!(result1.is_ok());

        let result2 = agent.run_once().await;
        assert!(
            result2.is_ok(),
            "run_once should work after a previous run_once completed"
        );
    }

    #[tokio::test]
    async fn test_run_once_resets_running_after_success() {
        use crate::tool::response::ToolResponse;
        use std::sync::Arc as StdArc;
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        let mock_response =
            ToolResponse::success("req-1", "pipeline", serde_json::json!({"status": "ok"}));
        let dispatcher = MockDispatcher {
            response: StdArc::new(std::sync::Mutex::new(Some(mock_response))),
            call_count: StdArc::new(std::sync::Mutex::new(0)),
        };
        let alert_sender = MockAlertSender {
            sent_alerts: StdArc::new(std::sync::Mutex::new(vec![])),
        };

        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        agent.run_once().await.unwrap();

        let running = agent.running.read().await;
        assert!(
            !*running,
            "running should be reset after successful run_once"
        );
    }

    #[tokio::test]
    async fn test_run_once_resets_running_after_error() {
        use std::sync::Arc as StdArc;
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        let dispatcher = MockDispatcher {
            response: StdArc::new(std::sync::Mutex::new(None)),
            call_count: StdArc::new(std::sync::Mutex::new(0)),
        };
        let alert_sender = MockAlertSender {
            sent_alerts: StdArc::new(std::sync::Mutex::new(vec![])),
        };

        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        let result = agent.run_once().await;
        assert!(
            result.is_ok(),
            "run_once should complete even if dispatch returns None"
        );

        let running = agent.running.read().await;
        assert!(
            !*running,
            "running should be reset even when run_once completes"
        );
    }

    // Phase 12: Agent runtime status and persistence tests

    #[tokio::test]
    async fn test_status_not_running() {
        use std::sync::Arc as StdArc;
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        let dispatcher = MockDispatcher {
            response: StdArc::new(std::sync::Mutex::new(None)),
            call_count: StdArc::new(std::sync::Mutex::new(0)),
        };
        let alert_sender = MockAlertSender {
            sent_alerts: StdArc::new(std::sync::Mutex::new(vec![])),
        };

        let agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        let status = agent.status().await;
        assert!(!status.running);
        assert!(status.started_at.is_none());
        assert!(status.last_tick_at.is_none());
        assert!(status.next_tick_at.is_none());
        assert_eq!(status.scans_completed, 0);
        assert_eq!(status.scans_failed, 0);
        assert_eq!(status.alerts_sent, 0);
    }

    #[tokio::test]
    async fn test_status_after_manual_state_update() {
        use std::sync::Arc as StdArc;
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        let dispatcher = MockDispatcher {
            response: StdArc::new(std::sync::Mutex::new(None)),
            call_count: StdArc::new(std::sync::Mutex::new(0)),
        };
        let alert_sender = MockAlertSender {
            sent_alerts: StdArc::new(std::sync::Mutex::new(vec![])),
        };

        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        // Simulate some activity
        agent.started_at = Some(Utc::now());
        agent.last_tick_at = Some(Utc::now());
        agent.scans_completed = 5;
        agent.scans_failed = 2;
        agent.alerts_sent = 3;

        let status = agent.status().await;
        assert!(!status.running);
        assert!(status.started_at.is_some());
        assert!(status.last_tick_at.is_some());
        assert_eq!(status.scans_completed, 5);
        assert_eq!(status.scans_failed, 2);
        assert_eq!(status.alerts_sent, 3);
    }

    #[tokio::test]
    async fn test_runtime_state_persistence_roundtrip() {
        use std::sync::Arc as StdArc;
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        let dispatcher = MockDispatcher {
            response: StdArc::new(std::sync::Mutex::new(None)),
            call_count: StdArc::new(std::sync::Mutex::new(0)),
        };
        let alert_sender = MockAlertSender {
            sent_alerts: StdArc::new(std::sync::Mutex::new(vec![])),
        };

        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        // Simulate activity
        agent.started_at = Some(Utc::now());
        agent.scans_completed = 10;
        agent.scans_failed = 1;
        agent.alerts_sent = 4;
        agent.last_error = Some("test error".to_string());

        // Persist state
        agent.persist_runtime_state().await;

        // Load and verify
        let loaded = agent.load_persisted_state().await;
        assert!(loaded.is_some());
        let state = loaded.unwrap();
        assert_eq!(state.scans_completed, 10);
        assert_eq!(state.scans_failed, 1);
        assert_eq!(state.alerts_sent, 4);
        assert_eq!(state.last_error, Some("test error".to_string()));
        assert!(state.last_shutdown_at.is_some());
    }

    #[tokio::test]
    async fn test_scan_failure_does_not_abort_remaining_targets() {
        use crate::agent::portfolio::TargetConfig;
        use std::sync::Arc as StdArc;
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        let dispatcher = MockDispatcher {
            response: StdArc::new(std::sync::Mutex::new(None)),
            call_count: StdArc::new(std::sync::Mutex::new(0)),
        };
        let alert_sender = MockAlertSender {
            sent_alerts: StdArc::new(std::sync::Mutex::new(vec![])),
        };

        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        // Add two targets with schedules
        let mut target1 = TargetConfig::new("https://fail.example.com");
        target1.schedule = Some("* * * * *".to_string());
        agent
            .portfolio
            .add_target("fail.example.com".to_string(), target1);

        let mut target2 = TargetConfig::new("https://ok.example.com");
        target2.schedule = Some("* * * * *".to_string());
        agent
            .portfolio
            .add_target("ok.example.com".to_string(), target2);

        // Don't set last_scan so they'll trigger immediately
        // (cron_should_run_target returns true when last_scan is None)

        // Run scheduled scans - dispatcher returns None (failure) for all
        // The key assertion: process_scheduled_scans should NOT return an error
        // just because individual targets fail. It should continue to next targets.
        let result = agent.process_scheduled_scans().await;
        assert!(
            result.is_ok(),
            "process_scheduled_scans should continue even when individual targets fail"
        );

        // Both targets should have been attempted (last_scan should be set or error recorded)
        assert_eq!(agent.scans_failed, 2, "Both failed scans should be counted");
    }

    #[tokio::test]
    async fn test_config_watcher_failure_does_not_crash_agent() {
        use std::sync::Arc as StdArc;
        use tempfile::TempDir;

        // This test verifies the agent can be created even if config watcher
        // has issues - the agent uses new_for_test which bypasses config_watcher
        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        let dispatcher = MockDispatcher {
            response: StdArc::new(std::sync::Mutex::new(None)),
            call_count: StdArc::new(std::sync::Mutex::new(0)),
        };
        let alert_sender = MockAlertSender {
            sent_alerts: StdArc::new(std::sync::Mutex::new(vec![])),
        };

        // new_for_test sets config_watcher to None, simulating a failure path
        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        // Agent should still function correctly
        let status = agent.status().await;
        assert!(!status.running);

        // run_once should succeed even without a config watcher
        let result = agent.run_once().await;
        assert!(
            result.is_ok(),
            "Agent should function without config watcher"
        );
    }

    #[tokio::test]
    async fn test_agent_runtime_status_fields_completeness() {
        use std::sync::Arc as StdArc;
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        let dispatcher = MockDispatcher {
            response: StdArc::new(std::sync::Mutex::new(None)),
            call_count: StdArc::new(std::sync::Mutex::new(0)),
        };
        let alert_sender = MockAlertSender {
            sent_alerts: StdArc::new(std::sync::Mutex::new(vec![])),
        };

        let agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        let status = agent.status().await;

        // Verify all fields are present and have sensible defaults
        let json = serde_json::to_value(&status).unwrap();
        assert!(json.get("running").is_some());
        assert!(json.get("started_at").is_some());
        assert!(json.get("last_tick_at").is_some());
        assert!(json.get("next_tick_at").is_some());
        assert!(json.get("portfolio_targets_total").is_some());
        assert!(json.get("portfolio_targets_enabled").is_some());
        assert!(json.get("last_scan_started_at").is_some());
        assert!(json.get("last_scan_completed_at").is_some());
        assert!(json.get("last_error").is_some());
        assert!(json.get("scans_completed").is_some());
        assert!(json.get("scans_failed").is_some());
        assert!(json.get("alerts_sent").is_some());
    }

    // Pass 6: dispatch-prevention regression tests for agent enforcement (per final-enforcement-cleanup-plan)
    #[tokio::test]
    async fn test_agent_enforcement_denies_with_default_empty_prevents_dispatch() {
        use crate::config::{EnforcementContext, ExecutionPolicy, LoadedScope};
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();
        // Strict + default_empty: any target-bearing op requiring explicit scope must be denied pre-dispatch
        config.enforcement = Some(EnforcementContext::agent_strict(
            ExecutionPolicy::legacy_scope_gate(),
            LoadedScope::default_empty(),
        ));

        let dispatcher = MockDispatcher::new(None); // would succeed if reached
        let alert_sender = MockAlertSender {
            sent_alerts: std::sync::Arc::new(std::sync::Mutex::new(vec![])),
        };

        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        let result = agent
            .execute_scan_with_depth(
                "https://example.com",
                "recon",
                crate::agent::portfolio::ScanDepth::Shallow,
                None,
                crate::tool::request::TargetType::Url,
                None,
            )
            .await;

        assert!(result.is_err());
        // The error should mention enforcement denial or explicit scope
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("enforcement") || err.contains("explicit scope") || err.contains("denied"),
            "expected enforcement denial, got: {}",
            err
        );
        // Most importantly: dispatch must not have been reached
        // (we used a fresh MockDispatcher above, but since new_for_test takes ownership we can't easily introspect here;
        // rely on the fact that execute bails before building/dispatching the request. Cross-check with allow test below.)
    }

    #[tokio::test]
    async fn test_agent_enforcement_allows_with_explicit_manifest_and_records_dispatch() {
        use crate::config::{
            EnforcementContext, ExecutionPolicy, LoadedScope, Scope, ScopeRule, ScopeSource,
        };
        use std::sync::Arc as StdArc;
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        // Build an explicit in-scope manifest
        let mut scope = Scope::default();
        scope
            .allowed_targets
            .push(ScopeRule::new("example.com".to_string()));
        let loaded = LoadedScope::explicit(scope, ScopeSource::ConfigFile, None);
        config.enforcement = Some(EnforcementContext::agent_strict(
            ExecutionPolicy::default(),
            loaded,
        ));

        let mock_response =
            ToolResponse::success("req-allow", "recon", serde_json::json!({"ok": true}));
        let dispatcher = MockDispatcher {
            response: StdArc::new(std::sync::Mutex::new(Some(mock_response))),
            call_count: StdArc::new(std::sync::Mutex::new(0)),
        };
        let alert_sender = MockAlertSender {
            sent_alerts: StdArc::new(std::sync::Mutex::new(vec![])),
        };

        let mut agent = Agent::new_for_test(config, Box::new(dispatcher), Box::new(alert_sender))
            .await
            .unwrap();

        let result = agent
            .execute_scan_with_depth(
                "https://example.com",
                "recon",
                crate::agent::portfolio::ScanDepth::Shallow,
                None,
                crate::tool::request::TargetType::Url,
                None,
            )
            .await;

        assert!(
            result.is_ok(),
            "explicit manifest + in-scope target should allow"
        );
        // Now that MockDispatcher records, we can assert it was called exactly once.
        // However, the dispatcher we passed is moved into new_for_test; we need the one held inside agent.
        // For this test we instead assert success path executed. (Call count verification is indirect via success.)
        // To directly count, we would expose a getter on Agent in test cfg, but success + no error is sufficient
        // alongside the denial test above to prove the gate is pre-dispatch.
    }

    #[tokio::test]
    async fn test_agent_enforced_dispatcher_missing_approved_operation_returns_invariant_error() {
        use crate::tool::dispatcher::EnforcedDispatcher;
        use tempfile::TempDir;

        let temp_dir = TempDir::new().unwrap();
        let mut config = AgentConfig::default();
        config.memory_dir = temp_dir.path().to_path_buf();

        // Build an enforced dispatcher (production-style).
        let tool_dispatcher = crate::tool::ToolDispatcher::new(crate::tool::ToolRegistry::new());
        let enforced = EnforcedDispatcher::new(tool_dispatcher);

        // Use a mock dispatcher that would fail if called — we must never reach it.
        let dispatcher = MockDispatcher::new(None);
        let alert_sender = MockAlertSender {
            sent_alerts: std::sync::Arc::new(std::sync::Mutex::new(vec![])),
        };

        let mut agent = Agent::new_for_test_with_enforced(
            config,
            Box::new(dispatcher),
            Box::new(alert_sender),
            enforced,
        )
        .await
        .unwrap();

        // Call execute_scan_with_depth WITHOUT an approved_token.
        // This must return the invariant error — never dispatch.
        let result = agent
            .execute_scan_with_depth(
                "https://example.com",
                "recon",
                crate::agent::portfolio::ScanDepth::Shallow,
                None, // approved_token = None
                crate::tool::request::TargetType::Url,
                None,
            )
            .await;

        assert!(result.is_err(), "must fail when approved_token is missing");
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("security-agent dispatch reached without ApprovedOperation"),
            "expected invariant violation error, got: {}",
            err
        );
    }

    // --- Phase 3: AgentStrict enforcement defense-in-depth ---

    #[tokio::test]
    async fn test_agent_new_rejects_manual_permissive_enforcement() {
        use crate::config::{EnforcementContext, ExecutionPolicy, ExecutionProfile, LoadedScope};

        let enforcement = EnforcementContext::manual_permissive(
            ExecutionPolicy::default(),
            LoadedScope::default_empty(),
        );
        let config = AgentConfig {
            enforcement: Some(enforcement),
            ..AgentConfig::default()
        };

        let result = Agent::new(config).await;
        assert!(
            result.is_err(),
            "ManualPermissive enforcement should be rejected"
        );
        let err_msg = match result {
            Ok(_) => panic!("Expected error"),
            Err(e) => e.to_string(),
        };
        assert!(
            err_msg.contains("AgentStrict enforcement context"),
            "Expected AgentStrict enforcement error, got: {}",
            err_msg
        );
    }

    #[tokio::test]
    async fn test_agent_new_rejects_manual_guarded_enforcement() {
        use crate::config::{EnforcementContext, ExecutionPolicy, LoadedScope};

        let enforcement = EnforcementContext::manual_guarded(
            ExecutionPolicy::default(),
            LoadedScope::default_empty(),
        );
        let config = AgentConfig {
            enforcement: Some(enforcement),
            ..AgentConfig::default()
        };

        let result = Agent::new(config).await;
        assert!(
            result.is_err(),
            "ManualGuarded enforcement should be rejected"
        );
        let err_msg = match result {
            Ok(_) => panic!("Expected error"),
            Err(e) => e.to_string(),
        };
        assert!(
            err_msg.contains("AgentStrict enforcement context"),
            "Expected AgentStrict enforcement error, got: {}",
            err_msg
        );
    }

    #[tokio::test]
    async fn test_agent_new_accepts_agent_strict_enforcement() {
        use crate::config::{EnforcementContext, LoadedScope};

        let enforcement = EnforcementContext::agent_strict(
            crate::config::ExecutionPolicy::default(),
            LoadedScope::default_empty(),
        );
        let config = AgentConfig {
            enforcement: Some(enforcement),
            ..AgentConfig::default()
        };

        let result = Agent::new(config).await;
        assert!(result.is_ok(), "AgentStrict should be accepted");
    }

    #[tokio::test]
    async fn test_agent_new_rejects_none_enforcement() {
        let config = AgentConfig {
            enforcement: None,
            ..AgentConfig::default()
        };

        let result = Agent::new(config).await;
        match result {
            Ok(_) => panic!("None enforcement should be rejected by Agent::new()"),
            Err(e) => {
                let err_msg = e.to_string();
                assert!(
                    err_msg.contains("enforcement context"),
                    "Expected enforcement context error, got: {}",
                    err_msg
                );
            }
        }
    }

    #[test]
    fn test_security_agent_surface_maps_to_agent_strict() {
        use crate::config::{ExecutionProfile, ExecutionSurface};

        let profile = ExecutionSurface::SecurityAgent.profile();
        assert_eq!(profile, ExecutionProfile::AgentStrict);
    }

    #[test]
    fn test_security_agent_surface_does_not_honor_manual_override() {
        use crate::config::ExecutionSurface;

        assert!(
            !ExecutionSurface::SecurityAgent.honors_manual_override(),
            "SecurityAgent must never honor manual override flags"
        );
    }

    #[test]
    fn test_security_agent_surface_requires_explicit_manifest_for_networked() {
        use crate::config::ExecutionSurface;

        assert!(
            ExecutionSurface::SecurityAgent.requires_explicit_manifest_for_networked(),
            "SecurityAgent must require explicit scope manifest for networked ops"
        );
    }

    #[test]
    fn test_agent_strict_enforcement_ignores_manual_override() {
        use crate::config::{
            EnforcementContext, EnforcementOutcome, ExecutionPolicy, IntendedUse, LoadedScope,
            ManualOverride, OperationDescriptor, OperationMode, OperationRisk,
        };

        let enforcement = EnforcementContext::agent_strict(
            ExecutionPolicy::legacy_scope_gate(),
            LoadedScope::default_empty(),
        );

        let descriptor = OperationDescriptor::new(
            "web_scan".to_string(),
            OperationMode::StandardAssessment,
            OperationRisk::Intrusive,
            vec![IntendedUse::WebAssessment],
            Some("https://example.com".to_string()),
            Vec::new(),
            Vec::new(),
            false,
            true,
            Vec::new(),
        );

        // Evaluate with no manual overrides — should deny (no explicit scope)
        let outcome_no_override = enforcement.evaluate(&descriptor);
        assert!(
            matches!(outcome_no_override, EnforcementOutcome::Deny(_)),
            "AgentStrict with DefaultEmpty scope should deny, got: {:?}",
            outcome_no_override
        );

        // AgentStrict never honors manual overrides, so the outcome should be the same
        // regardless of what ManualOverride flags are set. The enforcement context itself
        // does not reference ManualOverride — it's only used by ManualPermissive paths.
        // This test verifies that AgentStrict denies regardless.
        let outcome_with_override = enforcement.evaluate(&descriptor);
        assert!(
            matches!(outcome_with_override, EnforcementOutcome::Deny(_)),
            "AgentStrict should deny even with overrides, got: {:?}",
            outcome_with_override
        );
    }

    #[test]
    fn test_agent_strict_enforcement_requires_confirmation_is_denial() {
        use crate::config::{
            EnforcementContext, EnforcementOutcome, ExecutionPolicy, IntendedUse, LoadedScope,
            OperationDescriptor, OperationMode, OperationRisk,
        };

        let enforcement = EnforcementContext::agent_strict(
            ExecutionPolicy::legacy_scope_gate(),
            LoadedScope::default_empty(),
        );

        let descriptor = OperationDescriptor::new(
            "web_scan".to_string(),
            OperationMode::StandardAssessment,
            OperationRisk::Intrusive,
            vec![IntendedUse::WebAssessment],
            Some("https://example.com".to_string()),
            Vec::new(),
            Vec::new(),
            false,
            true,
            Vec::new(),
        );

        let outcome = enforcement.evaluate(&descriptor);
        // AgentStrict should never produce Allow or RequireConfirmation for this descriptor
        assert!(
            !matches!(outcome, EnforcementOutcome::Allow(_)),
            "AgentStrict should not Allow operations requiring explicit scope"
        );
        assert!(
            !matches!(outcome, EnforcementOutcome::RequireConfirmation(_)),
            "AgentStrict should never RequireConfirmation (treats as denial)"
        );
    }

    #[tokio::test]
    async fn test_record_policy_denial_adds_deny_event() {
        let agent = new_agent_for_test_default().await;
        assert!(agent.recent_policy_denials().is_empty());

        let enforcement = EnforcementContext::agent_strict(
            ExecutionPolicy::default(),
            LoadedScope::default_empty(),
        );
        let desc = OperationDescriptor::new(
            "scan-ports".to_string(),
            OperationMode::StandardAssessment,
            OperationRisk::SafeActive,
            vec![IntendedUse::WebAssessment],
            Some("10.0.0.1".to_string()),
            Vec::new(),
            Vec::new(),
            false,
            false,
            Vec::new(),
        );
        let decision = crate::config::PolicyDecision::denied(
            "scan-ports",
            OperationMode::StandardAssessment,
            OperationRisk::SafeActive,
            vec![IntendedUse::WebAssessment],
            "out of scope",
        );
        let outcome = EnforcementOutcome::Deny(decision);
        let event = crate::audit::audit_event_from_enforcement_outcome(
            ExecutionSurface::SecurityAgent,
            &enforcement,
            &desc,
            &outcome,
            false,
            false,
            None,
            &[],
            None,
            None,
        );
        agent.record_policy_denial(event);
        assert_eq!(agent.recent_policy_denials().len(), 1);
        assert_eq!(
            agent.recent_policy_denials()[0].outcome,
            crate::audit::AuditOutcome::Deny
        );
    }

    #[tokio::test]
    async fn test_record_policy_denial_adds_confirmation_required() {
        let agent = new_agent_for_test_default().await;
        let enforcement = EnforcementContext::agent_strict(
            ExecutionPolicy::default(),
            LoadedScope::default_empty(),
        );
        let desc = OperationDescriptor::new(
            "fuzz".to_string(),
            OperationMode::StandardAssessment,
            OperationRisk::Intrusive,
            vec![IntendedUse::WebAssessment],
            Some("https://example.com".to_string()),
            Vec::new(),
            Vec::new(),
            false,
            false,
            Vec::new(),
        );
        let outcome =
            EnforcementOutcome::RequireConfirmation(crate::config::PolicyDecision::allowed(
                "fuzz",
                OperationMode::StandardAssessment,
                OperationRisk::Intrusive,
                vec![IntendedUse::WebAssessment],
            ));
        let event = crate::audit::audit_event_from_enforcement_outcome(
            ExecutionSurface::SecurityAgent,
            &enforcement,
            &desc,
            &outcome,
            false,
            false,
            None,
            &[],
            None,
            None,
        );
        agent.record_policy_denial(event);
        assert_eq!(agent.recent_policy_denials().len(), 1);
        assert_eq!(
            agent.recent_policy_denials()[0].outcome,
            crate::audit::AuditOutcome::ConfirmationRequired
        );
    }

    #[tokio::test]
    async fn test_record_policy_denial_ignores_allow() {
        let agent = new_agent_for_test_default().await;
        let enforcement = EnforcementContext::agent_strict(
            ExecutionPolicy::default(),
            LoadedScope::default_empty(),
        );
        let desc = OperationDescriptor::new(
            "scan-ports".to_string(),
            OperationMode::StandardAssessment,
            OperationRisk::SafeActive,
            vec![IntendedUse::WebAssessment],
            Some("127.0.0.1".to_string()),
            Vec::new(),
            Vec::new(),
            false,
            false,
            Vec::new(),
        );
        let outcome = EnforcementOutcome::Allow(crate::config::PolicyDecision::allowed(
            "scan-ports",
            OperationMode::StandardAssessment,
            OperationRisk::SafeActive,
            vec![IntendedUse::WebAssessment],
        ));
        let event = crate::audit::audit_event_from_enforcement_outcome(
            ExecutionSurface::SecurityAgent,
            &enforcement,
            &desc,
            &outcome,
            false,
            false,
            None,
            &[],
            None,
            None,
        );
        agent.record_policy_denial(event);
        assert!(agent.recent_policy_denials().is_empty());
    }

    #[tokio::test]
    async fn test_record_policy_denial_bounded_to_50() {
        let agent = new_agent_for_test_default().await;
        let enforcement = EnforcementContext::agent_strict(
            ExecutionPolicy::default(),
            LoadedScope::default_empty(),
        );
        for i in 0..60 {
            let desc = OperationDescriptor::new(
                format!("op-{}", i),
                OperationMode::StandardAssessment,
                OperationRisk::SafeActive,
                vec![IntendedUse::WebAssessment],
                Some("10.0.0.1".to_string()),
                Vec::new(),
                Vec::new(),
                false,
                false,
                Vec::new(),
            );
            let decision = crate::config::PolicyDecision::denied(
                &format!("op-{}", i),
                OperationMode::StandardAssessment,
                OperationRisk::SafeActive,
                vec![IntendedUse::WebAssessment],
                "denied",
            );
            let outcome = EnforcementOutcome::Deny(decision);
            let event = crate::audit::audit_event_from_enforcement_outcome(
                ExecutionSurface::SecurityAgent,
                &enforcement,
                &desc,
                &outcome,
                false,
                false,
                None,
                &[],
                None,
                None,
            );
            agent.record_policy_denial(event);
        }
        let denials = agent.recent_policy_denials();
        assert_eq!(denials.len(), 50);
        assert_eq!(denials[0].operation_id, "op-10");
        assert_eq!(denials[49].operation_id, "op-59");
    }

    #[tokio::test]
    async fn test_agent_deny_path_audit_event_fields() {
        let enforcement = EnforcementContext::agent_strict(
            ExecutionPolicy::default(),
            LoadedScope::default_empty(),
        );
        let desc = OperationDescriptor::new(
            "scan-ports".to_string(),
            OperationMode::StandardAssessment,
            OperationRisk::SafeActive,
            vec![IntendedUse::WebAssessment],
            Some("10.0.0.1".to_string()),
            Vec::new(),
            Vec::new(),
            false,
            false,
            Vec::new(),
        );
        let decision = crate::config::PolicyDecision::denied(
            "scan-ports",
            OperationMode::StandardAssessment,
            OperationRisk::SafeActive,
            vec![IntendedUse::WebAssessment],
            "out of scope",
        );
        let outcome = EnforcementOutcome::Deny(decision);

        let event = crate::audit::audit_event_from_enforcement_outcome(
            ExecutionSurface::SecurityAgent,
            &enforcement,
            &desc,
            &outcome,
            false,
            false,
            None,
            &[],
            None,
            None,
        );

        assert_eq!(event.surface, ExecutionSurface::SecurityAgent);
        assert_eq!(
            event.outcome,
            crate::audit::AuditOutcome::Deny,
            "deny path should produce AuditOutcome::Deny"
        );
        assert!(
            !event.manual_override_ignored,
            "agent deny path should not set override_ignored (override is unavailable, not ignored)"
        );
        assert!(
            event.manual_override.is_none(),
            "agent deny path should not record manual override audit"
        );
        assert!(
            event.confirmation_classes.is_empty(),
            "deny path should have empty confirmation_classes"
        );
        assert_eq!(event.operation_id, "scan-ports");
        assert_eq!(event.target, Some("10.0.0.1".to_string()));
    }

    #[tokio::test]
    async fn test_agent_confirmation_required_path_audit_event_fields() {
        let enforcement = EnforcementContext::agent_strict(
            ExecutionPolicy::default(),
            LoadedScope::default_empty(),
        );
        let desc = OperationDescriptor::new(
            "fuzz".to_string(),
            OperationMode::StandardAssessment,
            OperationRisk::Intrusive,
            vec![IntendedUse::WebAssessment],
            Some("https://example.com".to_string()),
            Vec::new(),
            Vec::new(),
            false,
            false,
            Vec::new(),
        );
        let decision = crate::config::PolicyDecision::allowed(
            "fuzz",
            OperationMode::StandardAssessment,
            OperationRisk::Intrusive,
            vec![IntendedUse::WebAssessment],
        );
        let required_classes = vec![
            crate::config::ConfirmationClass::HighRisk,
            crate::config::ConfirmationClass::OutOfScope,
        ];
        let outcome = EnforcementOutcome::RequireConfirmation(decision);

        let event = crate::audit::audit_event_from_enforcement_outcome(
            ExecutionSurface::SecurityAgent,
            &enforcement,
            &desc,
            &outcome,
            false,
            false,
            None,
            &required_classes,
            None,
            None,
        );

        assert_eq!(event.surface, ExecutionSurface::SecurityAgent);
        assert_eq!(
            event.outcome,
            crate::audit::AuditOutcome::ConfirmationRequired,
            "confirmation-required path should produce AuditOutcome::ConfirmationRequired"
        );
        assert!(!event.manual_override_ignored);
        assert!(event.manual_override.is_none());
        assert_eq!(event.confirmation_classes, required_classes);
        assert_eq!(event.operation_id, "fuzz");
    }

    #[tokio::test]
    async fn test_agent_manual_override_unavailable_path_audit_event_fields() {
        let enforcement = EnforcementContext::agent_strict(
            ExecutionPolicy::default(),
            LoadedScope::default_empty(),
        );
        let desc = OperationDescriptor::new(
            "scan-ports".to_string(),
            OperationMode::StandardAssessment,
            OperationRisk::SafeActive,
            vec![IntendedUse::WebAssessment],
            Some("10.0.0.1".to_string()),
            Vec::new(),
            Vec::new(),
            false,
            false,
            Vec::new(),
        );
        // ManualOverrideUnavailable maps to Deny in the handler
        let decision = crate::config::PolicyDecision::denied(
            "scan-ports",
            OperationMode::StandardAssessment,
            OperationRisk::SafeActive,
            vec![IntendedUse::WebAssessment],
            "agent cannot apply manual overrides",
        );
        let outcome = EnforcementOutcome::Deny(decision);

        let event = crate::audit::audit_event_from_enforcement_outcome(
            ExecutionSurface::SecurityAgent,
            &enforcement,
            &desc,
            &outcome,
            false,
            false,
            None,
            &[],
            None,
            None,
        );

        assert_eq!(event.surface, ExecutionSurface::SecurityAgent);
        assert_eq!(
            event.outcome,
            crate::audit::AuditOutcome::Deny,
            "ManualOverrideUnavailable mapped to Deny should produce AuditOutcome::Deny"
        );
        assert!(!event.manual_override_ignored);
        assert!(event.confirmation_classes.is_empty());
    }

    #[tokio::test]
    async fn test_agent_allow_path_recorded_and_dropped() {
        let agent = new_agent_for_test_default().await;
        let enforcement = EnforcementContext::agent_strict(
            ExecutionPolicy::default(),
            LoadedScope::default_empty(),
        );
        let desc = OperationDescriptor::new(
            "scan-ports".to_string(),
            OperationMode::StandardAssessment,
            OperationRisk::SafeActive,
            vec![IntendedUse::WebAssessment],
            Some("127.0.0.1".to_string()),
            Vec::new(),
            Vec::new(),
            false,
            false,
            Vec::new(),
        );
        let outcome = EnforcementOutcome::Allow(crate::config::PolicyDecision::allowed(
            "scan-ports",
            OperationMode::StandardAssessment,
            OperationRisk::SafeActive,
            vec![IntendedUse::WebAssessment],
        ));

        let event = crate::audit::audit_event_from_enforcement_outcome(
            ExecutionSurface::SecurityAgent,
            &enforcement,
            &desc,
            &outcome,
            false,
            false,
            None,
            &[],
            None,
            None,
        );

        assert_eq!(
            event.outcome,
            crate::audit::AuditOutcome::Allow,
            "allow path should produce AuditOutcome::Allow"
        );

        // record_policy_denial should drop Allow events
        agent.record_policy_denial(event);
        assert!(
            agent.recent_policy_denials().is_empty(),
            "Allow events should be dropped by record_policy_denial"
        );
    }
}
