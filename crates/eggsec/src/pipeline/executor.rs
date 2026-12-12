use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::error::Result;
use indicatif::{ProgressBar, ProgressStyle};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use super::context::PipelineContext;
use super::report::PipelineReport;
use super::session::{save, PipelineSession};
#[cfg(feature = "cli")]
use super::stage::parse_stages;
use super::stage::{Stage, EXTENDED_SCAN_PORTS};
#[cfg(feature = "cli")]
use crate::cli::ScanArgs;
use crate::config::EggsecConfig;
use crate::probe::ProbeRisk;
use crate::scanner::endpoints::EndpointScanConfig;
use crate::scanner::spoof::SpoofConfig;
use crate::types::{CommonHttpArgs, ScanProfile};

#[cfg(feature = "web-proxy")]
static PROXY_DISCOVERY_CLIENT: std::sync::LazyLock<reqwest::Client> =
    std::sync::LazyLock::new(|| {
        // Builder only fails on invalid TLS config; with default features this is impossible.
        reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_default()
    });

#[cfg(feature = "web-proxy")]
static PROXY_BASELINE_CLIENT: std::sync::LazyLock<reqwest::Client> =
    std::sync::LazyLock::new(|| {
        // Builder only fails on invalid TLS config; with default features this is impossible.
        reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_default()
    });

/// A simple finding type for pipeline proxy stage results.
#[cfg(feature = "web-proxy")]
#[derive(Debug, Clone)]
pub struct PipelineProxyFinding {
    pub title: String,
    pub description: String,
    pub severity: String,
    pub category: String,
    pub location: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageResult {
    pub stage: Stage,
    #[serde(skip)]
    pub duration_ms: u64,
    pub success: bool,
    pub error: Option<String>,
}

pub struct Pipeline {
    target: String,
    stages: Vec<Stage>,
    profile: ScanProfile,
    risk_budget: ProbeRisk,
    concurrency: usize,
    concurrent_stages: bool,
    common: CommonHttpArgs,
    spoof_config: SpoofConfig,
    context: Arc<Mutex<PipelineContext>>,
    session_path: Option<String>,
    tui_mode: bool,
    config: Option<EggsecConfig>,
    /// Explicit execution scope for scope-sensitive stages (load-test).
    /// `None` fails closed for those stages; attach the enforcement-scope
    /// snapshot via [`with_scope`](Self::with_scope).
    scope: Option<crate::config::Scope>,
}

impl Pipeline {
    pub fn new(target: &str) -> Self {
        let profile = ScanProfile::Quick;
        Self {
            target: target.to_string(),
            stages: Vec::new(),
            risk_budget: profile.max_risk_budget(),
            profile,
            concurrency: 10,
            concurrent_stages: false,
            common: CommonHttpArgs::default(),
            spoof_config: SpoofConfig::default(),
            context: Arc::new(Mutex::new(PipelineContext::new(target))),
            session_path: None,
            tui_mode: false,
            config: None,
            scope: None,
        }
    }

    /// Construct a pipeline from a predefined profile with canonical stage
    /// selection, risk budget, and profile state.
    ///
    /// This is the parser-independent constructor for callers that already hold
    /// a [`ScanProfile`] value (dispatch, tool-API, library). It uses
    /// [`Stage::from_profile`] as the single source of truth for stage
    /// selection and derives the risk budget from the profile.
    ///
    /// Use [`Pipeline::new`] when you intend to manually build an empty
    /// pipeline and call [`add_stage`](Self::add_stage) yourself.
    pub fn from_profile(target: &str, profile: ScanProfile) -> Self {
        let stages = Stage::from_profile(profile);
        Self {
            target: target.to_string(),
            risk_budget: profile.max_risk_budget(),
            stages,
            profile,
            concurrency: 10,
            concurrent_stages: false,
            common: CommonHttpArgs::default(),
            spoof_config: SpoofConfig::default(),
            context: Arc::new(Mutex::new(PipelineContext::new(target))),
            session_path: None,
            tui_mode: false,
            config: None,
            scope: None,
        }
    }

    #[cfg(feature = "cli")]
    pub fn from_args(args: ScanArgs) -> Self {
        Self::from_args_with_tui_mode(args, None, false)
    }

    #[cfg(feature = "cli")]
    pub fn from_args_with_config(args: ScanArgs, config: &EggsecConfig) -> Self {
        Self::from_args_with_tui_mode(args, Some(config), false)
    }

    #[cfg(feature = "cli")]
    pub fn from_args_with_tui_mode(
        args: ScanArgs,
        config: Option<&EggsecConfig>,
        tui_mode: bool,
    ) -> Self {
        let stages = if let Some(stages_str) = &args.stages {
            parse_stages(stages_str)
        } else {
            Stage::from_profile(args.profile)
        };

        let default_concurrency = config.map(|c| c.scan.default_concurrency).unwrap_or(10);
        let concurrency = args.concurrency.unwrap_or(default_concurrency);

        let spoof_config = SpoofConfig::from_args(
            args.source_ip.clone(),
            args.spoof_range.clone(),
            false,
            args.decoy.clone(),
            args.decoy_range.clone(),
            args.decoy_count,
            args.decoy_mode.clone(),
            args.include_me,
            args.source_port,
            args.random_source_port,
            args.fragment,
            args.scan_type.clone(),
            args.packet_trace.clone(),
            args.max_rate,
            args.ttl,
        )
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "Failed to parse spoof config, using defaults");
            SpoofConfig::default()
        });

        // Checkpoint destination, in precedence order:
        //
        // 1. An `--output` ending in `.session.json`/`.session`. Long-standing
        //    behaviour, kept exactly: those files are often hand-authored and
        //    may live anywhere on disk.
        // 2. `--save-session`, which writes into the session store so the TUI
        //    resume picker can find it. This is the only way a plain CLI scan
        //    becomes resumable, because an ordinary scan writes no checkpoint:
        //    checkpointing stays opt-in rather than accumulating a file per run.
        let derived_from_output = args
            .output
            .clone()
            .filter(|p| p.ends_with(".session.json") || p.ends_with(".session"));
        let session_path = match derived_from_output {
            Some(path) => Some(path),
            None if args.save_session => {
                let epoch_secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                match super::session::ensure_store_dir() {
                    Ok(_) => Some(
                        super::session::store_path_for(&args.target, epoch_secs)
                            .to_string_lossy()
                            .to_string(),
                    ),
                    Err(e) => {
                        // A scan the operator asked to be resumable must not
                        // quietly run without a checkpoint.
                        tracing::error!(
                            error = %e,
                            "--save-session was requested but the session store could not be created; \\
                             the scan will run but will not be resumable"
                        );
                        None
                    }
                }
            }
            None => None,
        };

        Self {
            target: args.target.clone(),
            stages,
            profile: args.profile,
            risk_budget: args.profile.max_risk_budget(),
            concurrency,
            concurrent_stages: args.concurrent_stages,
            common: args.common.into(),
            spoof_config,
            context: Arc::new(Mutex::new(PipelineContext::new(&args.target))),
            session_path,
            tui_mode,
            config: config.cloned(),
            scope: None,
        }
    }

    pub fn from_session(session: PipelineSession) -> Self {
        let mut pipeline = Self::new(&session.target);
        pipeline.profile = session.profile;
        pipeline.risk_budget = session.profile.max_risk_budget();
        pipeline.stages = session.remaining_stages;
        pipeline.context = Arc::new(Mutex::new(session.context));
        pipeline.spoof_config = session.spoof_config;
        if let Some(concurrency) = session.concurrency {
            pipeline.concurrency = concurrency;
        }
        if let Some(concurrent_stages) = session.concurrent_stages {
            pipeline.concurrent_stages = concurrent_stages;
        }
        if let Some(config) = session.config {
            pipeline.config = Some(config);
        }
        pipeline
    }

    pub fn with_spoof_config(mut self, spoof_config: SpoofConfig) -> Self {
        self.spoof_config = spoof_config;
        self
    }

    pub fn with_config(mut self, config: EggsecConfig) -> Self {
        self.config = Some(config);
        self
    }

    /// Attach the enforcement-scope snapshot for scope-sensitive stages.
    #[must_use]
    pub fn with_scope(mut self, scope: crate::config::Scope) -> Self {
        self.scope = Some(scope);
        self
    }

    /// Attach the enforcement-scope snapshot for scope-sensitive stages.
    pub fn set_scope(&mut self, scope: crate::config::Scope) {
        self.scope = Some(scope);
    }

    pub fn add_stage(mut self, stage: Stage) -> Self {
        self.stages.push(stage);
        self
    }

    pub fn with_concurrency(mut self, concurrency: usize) -> Self {
        self.concurrency = concurrency;
        self
    }

    /// Write a resumable checkpoint to `path` after each completed stage.
    ///
    /// Without this, `session_path` stays `None` and the run writes no
    /// checkpoint at all — checkpointing is opt-in so an ordinary scan does not
    /// accumulate files on disk. `from_args` keeps deriving a path from a
    /// `.session.json` output, so CLI behaviour is unchanged.
    pub fn with_session_path(mut self, path: Option<String>) -> Self {
        self.session_path = path;
        self
    }

    pub fn with_concurrent_stages(mut self, enabled: bool) -> Self {
        self.concurrent_stages = enabled;
        self
    }

    pub fn has_stages(&self) -> bool {
        !self.stages.is_empty()
    }

    pub fn get_stages(&self) -> &[Stage] {
        &self.stages
    }

    /// Partition stages into dependency waves for concurrent execution.
    ///
    /// Stages within a wave can run in parallel; waves execute sequentially
    /// so that each wave's data dependencies are satisfied by the previous wave.
    ///
    /// Wave assignment:
    /// - Wave 1: PortScan, Recon (independent)
    /// - Wave 2: Fingerprint (needs open_ports from PortScan)
    /// - Wave 3: EndpointScan (needs http_ports from Fingerprint)
    /// - Wave 4: Fuzz, Waf, LoadTest, Vuln (need base_url from EndpointScan)
    fn dependency_waves(&self) -> Vec<Vec<Stage>> {
        use rustc_hash::FxHashMap;

        let wave_assignment: FxHashMap<Stage, usize> = [
            (Stage::PortScan, 0),
            (Stage::Recon, 0),
            (Stage::Fingerprint, 1),
            (Stage::EndpointScan, 2),
            (Stage::Fuzz, 3),
            (Stage::Waf, 3),
            (Stage::LoadTest, 3),
            (Stage::Vuln, 3),
            #[cfg(feature = "db-pentest")]
            (Stage::DbPentest, 3),
            #[cfg(feature = "web-proxy")]
            (Stage::WebProxy, 3),
        ]
        .into_iter()
        .collect();

        let max_wave = self
            .stages
            .iter()
            .map(|s| wave_assignment.get(s).copied().unwrap_or(0))
            .max()
            .unwrap_or(0);

        let mut waves: Vec<Vec<Stage>> = vec![Vec::new(); max_wave + 1];
        for stage in &self.stages {
            let wave_idx = wave_assignment.get(stage).copied().unwrap_or(0);
            waves[wave_idx].push(*stage);
        }

        waves.retain(|w| !w.is_empty());
        waves
    }

    /// Validate that defense-lab profiles target private/loopback addresses only.
    fn validate_defense_lab_scope(&self) -> Result<()> {
        if !self.profile.requires_private_scope() {
            return Ok(());
        }

        let target = &self.target;
        let host = target
            .strip_prefix("http://")
            .or_else(|| target.strip_prefix("https://"))
            .unwrap_or(target);
        let host = host.split('/').next().unwrap_or(host);
        let host = host.split(':').next().unwrap_or(host);
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);

        let is_private = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            match ip {
                std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
                std::net::IpAddr::V6(v6) => {
                    v6.is_loopback()
                        || (v6.segments()[0] & 0xfe00) == 0xfc00
                        || (v6.segments()[0] & 0xffc0) == 0xfe80
                }
            }
        } else {
            let lower = host.to_lowercase();
            lower == "localhost" || lower == "local" || lower.ends_with(".local")
        };

        if !is_private {
            return Err(crate::error::EggsecError::ScopeViolation(format!(
                "Defense-lab profile '{}' requires a local or private-lab target. \
                 Target '{}' appears to be a public address. Use a localhost or \
                 private CIDR target (e.g., 127.0.0.1, 10.0.0.0/8, 192.168.0.0/16).",
                self.profile, self.target
            )));
        }

        Ok(())
    }

    /// Validate that required compile-time features are enabled for the selected profile.
    fn validate_feature_gates(&self) -> Result<()> {
        if self.profile.requires_packet_inspection() && !cfg!(feature = "packet-inspection") {
            return Err(crate::error::EggsecError::Config(format!(
                "Profile '{}' requires the 'packet-inspection' feature. \
                 Rebuild with: cargo build --features packet-inspection",
                self.profile
            )));
        }

        if self.profile.requires_nse() && !cfg!(feature = "nse") {
            return Err(crate::error::EggsecError::Config(format!(
                "Profile '{}' requires the 'nse' feature. \
                 Rebuild with: cargo build --features nse",
                self.profile
            )));
        }

        Ok(())
    }

    /// Check whether a stage's risk level fits within the profile's risk budget.
    ///
    /// Returns `Ok(true)` if the stage should run, `Ok(false)` if it should
    /// be skipped (risk exceeds budget), or `Err` on hard blocks.
    fn validate_stage_risk(&self, stage: Stage) -> Result<bool> {
        let stage_risk = stage.to_probe_risk();
        if stage_risk.risk_level() > self.risk_budget.risk_level() {
            tracing::info!(
                stage = %stage,
                stage_risk = ?stage_risk,
                budget = ?self.risk_budget,
                "Skipping stage: risk level exceeds profile budget"
            );
            return Ok(false);
        }
        Ok(true)
    }

    pub async fn run(&self) -> Result<PipelineReport> {
        self.validate_defense_lab_scope()?;
        self.validate_feature_gates()?;
        let start = Instant::now();

        if self.concurrent_stages {
            return self.run_concurrent().await;
        }

        let mut stage_results = Vec::new();
        let mut checkpoint_error = None;

        let progress = if self.tui_mode || self.stages.is_empty() {
            None
        } else {
            let pb = Arc::new(ProgressBar::new(self.stages.len() as u64));
            pb.set_style(
                ProgressStyle::default_bar()
                    .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} stages: {msg}")
                    .unwrap_or_else(|_| ProgressStyle::default_bar())
                    .progress_chars("#>-"),
            );
            Some(pb)
        };

        for stage in &self.stages {
            if let Some(ref pb) = progress {
                pb.set_message(stage.to_string());
            }
            let stage_start = Instant::now();

            let allowed = self.validate_stage_risk(*stage)?;
            let result = if allowed {
                match tokio::time::timeout(
                    std::time::Duration::from_secs(300),
                    self.execute_stage(stage),
                )
                .await
                {
                    Ok(r) => r,
                    Err(_) => {
                        tracing::warn!(stage = %stage, "Stage timed out after 300s");
                        Err(crate::error::EggsecError::Timeout {
                            timeout_ms: 300_000,
                            operation: format!("Pipeline stage '{}' timed out", stage),
                        })
                    }
                }
            } else {
                tracing::info!(stage = %stage, "Stage skipped due to risk budget");
                Ok(())
            };

            let stage_result = StageResult {
                stage: *stage,
                duration_ms: stage_start.elapsed().as_millis() as u64,
                success: result.is_ok(),
                error: result.as_ref().err().map(|e| e.to_string()),
            };

            stage_results.push(stage_result);
            if let Some(ref pb) = progress {
                pb.inc(1);
            }

            if let Some(ref path) = self.session_path {
                let session = PipelineSession {
                    target: self.target.clone(),
                    profile: self.profile,
                    completed_stages: stage_results.iter().map(|r| r.stage).collect(),
                    remaining_stages: self.stages[stage_results.len()..].to_vec(),
                    context: self.context.lock().await.clone(),
                    spoof_config: self.spoof_config.clone(),
                    concurrency: Some(self.concurrency),
                    concurrent_stages: Some(self.concurrent_stages),
                    config: self.config.clone(),
                    // A mid-run checkpoint: the outcome is not known yet, so the
                    // run stays resumable rather than being declared finished.
                    finalized: false,
                    failed_stages: Vec::new(),
                };
                if let Err(e) = save(path, &session).await {
                    tracing::warn!(
                        path = %path,
                        error = %e,
                        "Failed to save session checkpoint - progress may be lost on interrupt"
                    );
                    checkpoint_error = Some(e.to_string());
                }
            }
        }

        if let Some(ref pb) = progress {
            pb.finish_and_clear();
        }

        let context = self.context.lock().await.clone();

        let mut report = PipelineReport {
            target: self.target.clone(),
            total_duration_ms: start.elapsed().as_millis() as u64,
            stage_results,
            open_ports: context.port_results,
            services: context.services.into_values().collect(),
            endpoints: context.endpoints,
            checkpoint_error,
            manifest: None,
            vuln_assessment: context.vuln_assessment,
            load_test_results: context.load_test_results,
            #[cfg(feature = "web-proxy")]
            web_proxy_report: context.web_proxy_report,
        };

        let mut manifest =
            crate::output::RunManifest::from_report(&report, "pipeline", self.risk_budget);
        manifest.populate_findings_from_report(&report);
        report.manifest = Some(manifest);

        Ok(report)
    }

    async fn run_concurrent(&self) -> Result<PipelineReport> {
        let start = Instant::now();

        let progress = if self.tui_mode || self.stages.is_empty() {
            None
        } else {
            let pb = Arc::new(ProgressBar::new(self.stages.len() as u64));
            pb.set_style(
                ProgressStyle::default_bar()
                    .template("{spinner:.green} [{elapsed_precise}] {bar:40.cyan/blue} {pos}/{len} stages: {msg}")
                    .unwrap_or_else(|_| ProgressStyle::default_bar())
                    .progress_chars("#>-"),
            );
            Some(pb)
        };

        let waves = self.dependency_waves();
        let mut stage_results = Vec::new();

        for (wave_idx, wave) in waves.iter().enumerate() {
            if let Some(ref pb) = progress {
                pb.set_message(format!(
                    "wave {}/{}: {}",
                    wave_idx + 1,
                    waves.len(),
                    wave.iter()
                        .map(|s| s.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }

            let risk_budget = self.risk_budget;
            let stage_futures: Vec<_> = wave
                .iter()
                .map(|stage| async move {
                    let stage_start = Instant::now();
                    let stage_risk = stage.to_probe_risk();
                    let allowed = stage_risk.risk_level() <= risk_budget.risk_level();
                    let result = if allowed {
                        match tokio::time::timeout(
                            Duration::from_secs(300),
                            self.execute_stage(stage),
                        )
                        .await
                        {
                            Ok(result) => result,
                            Err(_) => Err(crate::error::EggsecError::Timeout {
                                timeout_ms: 300_000,
                                operation: format!("pipeline stage {}", stage),
                            }),
                        }
                    } else {
                        tracing::info!(stage = %stage, "Stage skipped due to risk budget");
                        Ok(())
                    };
                    StageResult {
                        stage: *stage,
                        duration_ms: stage_start.elapsed().as_millis() as u64,
                        success: result.is_ok(),
                        error: result.as_ref().err().map(|e| e.to_string()),
                    }
                })
                .collect();

            // Wave-level timeout prevents a single stalled stage from holding the whole wave.
            let wave_results = match tokio::time::timeout(
                Duration::from_secs(310),
                futures::future::join_all(stage_futures),
            )
            .await
            {
                Ok(results) => results,
                Err(_) => {
                    tracing::warn!(
                        wave = wave_idx + 1,
                        "Wave {} timed out after 310s; marking remaining stages as failed",
                        wave_idx + 1
                    );
                    wave.iter()
                        .map(|stage| StageResult {
                            stage: *stage,
                            duration_ms: 310_000,
                            success: false,
                            error: Some("wave timeout after 310s".to_string()),
                        })
                        .collect()
                }
            };
            stage_results.extend(wave_results);

            if let Some(ref pb) = progress {
                pb.inc(wave.len() as u64);
            }

            // Checkpoint per wave — sequential run checkpoints after every stage; concurrent should
            // not lose an entire run if interrupted mid-execution.
            if let Some(ref path) = self.session_path {
                let remaining_stages: Vec<Stage> =
                    waves.iter().skip(wave_idx + 1).flatten().copied().collect();
                let session = PipelineSession {
                    target: self.target.clone(),
                    profile: self.profile,
                    completed_stages: stage_results.iter().map(|r| r.stage).collect(),
                    remaining_stages,
                    context: self.context.lock().await.clone(),
                    spoof_config: self.spoof_config.clone(),
                    concurrency: Some(self.concurrency),
                    concurrent_stages: Some(self.concurrent_stages),
                    config: self.config.clone(),
                    // A mid-run checkpoint: the outcome is not known yet, so the
                    // run stays resumable rather than being declared finished.
                    finalized: false,
                    failed_stages: Vec::new(),
                };
                if let Err(e) = save(path, &session).await {
                    tracing::warn!(
                        path = %path,
                        error = %e,
                        wave = wave_idx + 1,
                        "Failed to save session checkpoint after wave"
                    );
                }
            }
        }

        if let Some(ref pb) = progress {
            pb.finish_and_clear();
        }

        let context = self.context.lock().await.clone();

        let mut checkpoint_error = None;
        if let Some(ref path) = self.session_path {
            let session = PipelineSession {
                target: self.target.clone(),
                profile: self.profile,
                completed_stages: stage_results.iter().map(|r| r.stage).collect(),
                remaining_stages: Vec::new(),
                context: context.clone(),
                spoof_config: self.spoof_config.clone(),
                concurrency: Some(self.concurrency),
                concurrent_stages: Some(self.concurrent_stages),
                config: self.config.clone(),
                // Record how the run actually ended. Without this a failure on
                // the last stage is indistinguishable from a clean finish, and
                // the picker would call a broken scan "complete".
                finalized: true,
                failed_stages: stage_results
                    .iter()
                    .filter(|r| !r.success)
                    .map(|r| r.stage)
                    .collect(),
            };
            if let Err(e) = save(path, &session).await {
                tracing::warn!(
                    path = %path,
                    error = %e,
                    "Failed to save session checkpoint after concurrent execution"
                );
                checkpoint_error = Some(e.to_string());
            }
        }

        let mut report = PipelineReport {
            target: self.target.clone(),
            total_duration_ms: start.elapsed().as_millis() as u64,
            stage_results,
            open_ports: context.port_results,
            services: context.services.into_values().collect(),
            endpoints: context.endpoints,
            checkpoint_error,
            manifest: None,
            vuln_assessment: context.vuln_assessment,
            load_test_results: context.load_test_results,
            #[cfg(feature = "web-proxy")]
            web_proxy_report: context.web_proxy_report,
        };

        let mut manifest =
            crate::output::RunManifest::from_report(&report, "pipeline", self.risk_budget);
        manifest.populate_findings_from_report(&report);
        report.manifest = Some(manifest);

        Ok(report)
    }

    async fn execute_stage(&self, stage: &Stage) -> Result<()> {
        match stage {
            Stage::PortScan => self.run_port_scan().await,
            Stage::Fingerprint => self.run_fingerprint().await,
            Stage::EndpointScan => self.run_endpoint_scan().await,
            Stage::Fuzz => self.run_fuzz().await,
            Stage::LoadTest => self.run_load_test().await,
            Stage::Waf => self.run_waf().await,
            Stage::Recon => self.run_recon().await,
            Stage::Vuln => self.run_vuln().await,
            #[cfg(feature = "db-pentest")]
            Stage::DbPentest => self.run_db_pentest_stage().await,
            #[cfg(feature = "web-proxy")]
            Stage::WebProxy => self.run_web_proxy_stage().await,
        }
    }

    #[cfg(feature = "db-pentest")]
    async fn run_db_pentest_stage(&self) -> Result<()> {
        use crate::db_pentest::{run_db_pentest_cli, DbPentestRunArgs};

        let args = DbPentestRunArgs {
            target: Some(self.target.clone()),
            db_type: None,
            checks: "all".to_string(),
            max_queries: 200,
            max_duration: 120,
            lab_manifest: None,
            dry_run: true,
            json: false,
            output: None,
            allow_db_pentest: true,
            allow_db_pentest_advanced: false,
            manual_override_reason: None,
            quiet: self.tui_mode,
            evidence_bundle: None,
            baseline: None,
            baseline_label: None,
            capture_baseline: false,
            baseline_output: None,
            host: None,
            port: None,
            user: None,
            password: None,
            database: None,
        };

        let config = self.config.clone().unwrap_or_default();
        match run_db_pentest_cli(args, &config).await {
            Ok(report) => {
                let context = self.context.lock().await;
                tracing::info!(
                    findings = report.findings.len(),
                    queries = report.queries_executed,
                    "DB Pentest stage completed"
                );
                drop(context);
                Ok(())
            }
            Err(e) => {
                tracing::warn!(error = %e, "DB Pentest stage failed");
                Err(e.into())
            }
        }
    }

    #[cfg(feature = "web-proxy")]
    async fn run_web_proxy_stage(&self) -> Result<()> {
        use crate::proxy::intercept::types::WebProxySessionReport;

        let dry_run = true;
        let mut report = WebProxySessionReport::new("pipeline-intercept", dry_run);
        report.ca_fingerprint = "pipeline-dry-run-fingerprint".to_string();
        report.manifest_matched = true;
        report
            .actions_performed
            .push("pipeline-dry-run-execution".to_string());
        report.budget = crate::proxy::intercept::types::BudgetUsage {
            max_flows: Some(1000),
            flows_captured: 0,
            max_bytes_per_flow: Some(1024 * 1024),
            max_duration_secs: Some(60),
            elapsed_secs: 0,
            max_concurrent: Some(100),
            peak_concurrent: 0,
            max_ws_messages: None,
            ws_messages_captured: 0,
            max_http2_streams: None,
            http2_streams_captured: 0,
            max_grpc_calls: None,
            grpc_calls_captured: 0,
        };

        // Phase 1: Target Discovery - probe the target to determine protocol and endpoints
        let target_url =
            if self.target.starts_with("http://") || self.target.starts_with("https://") {
                self.target.clone()
            } else {
                format!("http://{}", self.target)
            };

        let discovered_endpoints = self.discover_target_endpoints(&target_url).await;
        report.actions_performed.push(format!(
            "target_discovery: {} endpoints found",
            discovered_endpoints.len()
        ));

        // Phase 2: Baseline Traffic Capture - make initial requests to establish baseline
        let baseline_flows = self
            .capture_baseline_traffic(&target_url, &discovered_endpoints)
            .await;
        for flow in baseline_flows {
            report.add_flow(flow);
        }
        report.actions_performed.push(format!(
            "baseline_capture: {} flows captured",
            report.flows.len()
        ));

        // Phase 3: Rule Application - apply standard security analysis rules
        let findings = self.extract_findings_from_flows(&report.flows);
        report.actions_performed.push(format!(
            "finding_extraction: {} findings extracted",
            findings.len()
        ));

        report.budget.flows_captured = report.flows.len() as u64;
        report.budget.elapsed_secs = report.flows.iter().map(|f| f.duration_ms).sum::<u64>() / 1000;
        report.finalize();

        let mut context = self.context.lock().await;
        tracing::info!(
            flows = report.flows.len(),
            findings = findings.len(),
            "Web Proxy Intercept stage completed (dry-run)"
        );
        context.update_web_proxy_report(report);
        Ok(())
    }

    /// Discover target endpoints by probing common paths.
    #[cfg(feature = "web-proxy")]
    async fn discover_target_endpoints(&self, base_url: &str) -> Vec<String> {
        let common_paths = vec![
            "/",
            "/api",
            "/api/v1",
            "/health",
            "/status",
            "/login",
            "/admin",
            "/robots.txt",
            "/sitemap.xml",
        ];

        let mut endpoints = Vec::new();
        let client = &*PROXY_DISCOVERY_CLIENT;

        for path in common_paths {
            let url = format!("{}{}", base_url.trim_end_matches('/'), path);
            if let Ok(resp) = client.head(&url).send().await {
                let status = resp.status().as_u16();
                if status > 0 && status < 500 {
                    endpoints.push(path.to_string());
                }
            }
        }

        endpoints
    }

    /// Capture baseline traffic by making requests to discovered endpoints.
    #[cfg(feature = "web-proxy")]
    async fn capture_baseline_traffic(
        &self,
        base_url: &str,
        endpoints: &[String],
    ) -> Vec<crate::proxy::intercept::types::ProxyFlow> {
        let mut flows = Vec::new();
        let client = &*PROXY_BASELINE_CLIENT;

        for (i, endpoint) in endpoints.iter().enumerate().take(10) {
            let url = format!("{}{}", base_url.trim_end_matches('/'), endpoint);
            let started_at = chrono::Utc::now();

            if let Ok(resp) = client.get(&url).send().await {
                let status = resp.status().as_u16();
                let headers: rustc_hash::FxHashMap<String, String> = resp
                    .headers()
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
                    .collect();

                let body = resp.text().await.unwrap_or_default();
                let completed_at = chrono::Utc::now();
                let duration_ms = (completed_at - started_at).num_milliseconds().max(0) as u64;

                let parsed_url = url::Url::parse(&url).ok();
                let host = parsed_url
                    .as_ref()
                    .and_then(|u| u.host_str())
                    .unwrap_or(&self.target)
                    .to_string();
                let path = parsed_url
                    .as_ref()
                    .map(|u| u.path().to_string())
                    .unwrap_or_default();

                flows.push(crate::proxy::intercept::types::ProxyFlow {
                    index: i as u64,
                    method: "GET".to_string(),
                    url: url.clone(),
                    host,
                    path,
                    request_headers: {
                        let mut h = rustc_hash::FxHashMap::default();
                        h.insert("User-Agent".to_string(), "eggsec-pipeline/1.0".to_string());
                        h
                    },
                    request_body: None,
                    response_status: status,
                    response_headers: headers,
                    response_body: Some(body.clone()),
                    is_https: url.starts_with("https://"),
                    duration_ms,
                    request_body_size: 0,
                    response_body_size: body.len() as u64,
                    started_at: started_at.to_rfc3339(),
                    completed_at: completed_at.to_rfc3339(),
                    redaction_applied: None,
                    protocol: "http1".to_string(),
                });
            }
        }

        flows
    }

    /// Extract security findings from intercepted flows.
    #[cfg(feature = "web-proxy")]
    fn extract_findings_from_flows(
        &self,
        flows: &[crate::proxy::intercept::types::ProxyFlow],
    ) -> Vec<PipelineProxyFinding> {
        let mut findings = Vec::new();

        for flow in flows {
            // Check for security headers
            let has_strict_transport = flow
                .response_headers
                .contains_key("strict-transport-security");
            let has_content_security = flow
                .response_headers
                .contains_key("content-security-policy");
            let has_x_frame = flow.response_headers.contains_key("x-frame-options");
            let has_x_content = flow.response_headers.contains_key("x-content-type-options");

            if flow.is_https && !has_strict_transport {
                findings.push(PipelineProxyFinding {
                    title: "Missing HSTS Header".to_string(),
                    description: format!(
                        "HTTPS endpoint {} does not set Strict-Transport-Security header",
                        flow.url
                    ),
                    severity: "medium".to_string(),
                    category: "security-headers".to_string(),
                    location: flow.url.clone(),
                });
            }

            if !has_content_security {
                findings.push(PipelineProxyFinding {
                    title: "Missing CSP Header".to_string(),
                    description: format!(
                        "Endpoint {} does not set Content-Security-Policy header",
                        flow.url
                    ),
                    severity: "low".to_string(),
                    category: "security-headers".to_string(),
                    location: flow.url.clone(),
                });
            }

            if !has_x_frame {
                findings.push(PipelineProxyFinding {
                    title: "Missing X-Frame-Options Header".to_string(),
                    description: format!(
                        "Endpoint {} does not set X-Frame-Options header",
                        flow.url
                    ),
                    severity: "low".to_string(),
                    category: "security-headers".to_string(),
                    location: flow.url.clone(),
                });
            }

            if !has_x_content {
                findings.push(PipelineProxyFinding {
                    title: "Missing X-Content-Type-Options Header".to_string(),
                    description: format!(
                        "Endpoint {} does not set X-Content-Type-Options header",
                        flow.url
                    ),
                    severity: "low".to_string(),
                    category: "security-headers".to_string(),
                    location: flow.url.clone(),
                });
            }

            // Check for information disclosure in response body
            if let Some(ref body) = flow.response_body {
                let body_lower = body.to_lowercase();
                if body_lower.contains("stack trace") || body_lower.contains("exception") {
                    findings.push(PipelineProxyFinding {
                        title: "Potential Information Disclosure".to_string(),
                        description: format!(
                            "Response from {} may contain stack traces or exception details",
                            flow.url
                        ),
                        severity: "medium".to_string(),
                        category: "information-disclosure".to_string(),
                        location: flow.url.clone(),
                    });
                }

                if body_lower.contains("password") || body_lower.contains("secret") {
                    findings.push(PipelineProxyFinding {
                        title: "Potential Sensitive Data Exposure".to_string(),
                        description: format!(
                            "Response from {} may contain sensitive data references",
                            flow.url
                        ),
                        severity: "high".to_string(),
                        category: "sensitive-data".to_string(),
                        location: flow.url.clone(),
                    });
                }
            }
        }

        findings
    }

    async fn run_port_scan(&self) -> Result<()> {
        let ports = crate::utils::parsing::parse_ports(EXTENDED_SCAN_PORTS)?;

        if self.spoof_config.enabled {
            eprintln!(
                "{}",
                crate::scanner::spoof::format_spoof_warning(&self.spoof_config)
            );
        }

        let results = crate::scanner::ports::scan_ports(
            &self.target,
            crate::scanner::ports::PortScanConfig {
                ports,
                concurrency: self.concurrency,
                timeout_duration: std::time::Duration::from_secs(2),
                tui_mode: self.tui_mode,
                spoof_config: self.spoof_config.clone(),
                progress_tx: None,
                max_results: None,
            },
        )
        .await?;

        let mut context = self.context.lock().await;
        context.update_ports(results.open_ports);

        Ok(())
    }

    async fn run_fingerprint(&self) -> Result<()> {
        let context = self.context.lock().await;
        let ports: Vec<u16> = if context.open_ports.is_empty() {
            crate::utils::parsing::parse_ports(EXTENDED_SCAN_PORTS)?
        } else {
            context.open_ports.clone()
        };
        drop(context);

        let results = crate::scanner::fingerprint::fingerprint_services(
            &self.target,
            ports,
            std::time::Duration::from_secs(5),
            self.tui_mode,
            20,
            None,
            None,
        )
        .await?;

        let mut context = self.context.lock().await;
        context.update_services(results.results);

        Ok(())
    }

    async fn run_endpoint_scan(&self) -> Result<()> {
        let context = self.context.lock().await;
        let base_url = context.get_base_url().unwrap_or_else(|| {
            if self.target.starts_with("http") {
                self.target.clone()
            } else {
                format!("http://{}", self.target)
            }
        });
        drop(context);

        if self.spoof_config.enabled {
            eprintln!(
                "{}",
                crate::scanner::spoof::format_spoof_warning(&self.spoof_config)
            );
        }

        let verify_tls = self
            .config
            .as_ref()
            .map(|c| c.http.verify_tls)
            .unwrap_or(true);

        let results = crate::scanner::endpoints::scan_endpoints(EndpointScanConfig {
            base_url: base_url.clone(),
            endpoints: get_default_endpoints(),
            concurrency: self.concurrency,
            timeout_duration: std::time::Duration::from_secs(10),
            include_404: false,
            tui_mode: self.tui_mode,
            spoof_config: std::sync::Arc::new(self.spoof_config.clone()),
            verify_tls,
            progress_tx: None,
            max_results: None,
        })
        .await?;

        let mut context = self.context.lock().await;
        context.update_endpoints(results.results);

        Ok(())
    }

    async fn run_fuzz(&self) -> Result<()> {
        let context = self.context.lock().await;
        let base_url = context.get_base_url().unwrap_or_else(|| {
            if self.target.starts_with("http") {
                self.target.clone()
            } else {
                format!("http://{}", self.target)
            }
        });
        drop(context);

        let (payload_type, mutate, mutation_count) = match self.profile {
            ScanProfile::Api => ("graphql,jwt,oauth".to_string(), false, 0),
            ScanProfile::Stealth => ("all".to_string(), false, 0),
            ScanProfile::Deep => ("all".to_string(), true, 5),
            ScanProfile::Vuln => ("all".to_string(), false, 0),
            ScanProfile::Auth => ("jwt,oauth,idor".to_string(), false, 0),
            _ => ("all".to_string(), false, 0),
        };

        let stealth = self.profile == ScanProfile::Stealth || self.common.stealth;
        let mut common = self.common.clone();
        common.stealth = stealth;

        let config = crate::fuzzer::config::FuzzConfig {
            url: base_url,
            payload_type,
            mode: crate::fuzzer::config::FuzzMode::Sequential,
            mutate,
            mutation_count,
            concurrency: self.concurrency,
            timeout: 10,
            method: "GET".to_string(),
            graphql_introspection: true,
            graphql_depth_bypass: true,
            graphql_alias_overload: true,
            oauth_redirect: true,
            oauth_scope: true,
            oauth_state: true,
            oauth_grant: true,
            common,
            ..Default::default()
        };

        let mut engine =
            crate::fuzzer::engine::FuzzEngine::new_with_tui_mode(config, self.tui_mode)?;
        engine.run().await?;

        Ok(())
    }

    async fn run_load_test(&self) -> Result<()> {
        let context = self.context.lock().await;
        let base_url = context.get_base_url().unwrap_or_else(|| {
            if self.target.starts_with("http") {
                self.target.clone()
            } else {
                format!("http://{}", self.target)
            }
        });
        drop(context);

        let default_config = EggsecConfig::default();
        let config = self.config.as_ref().unwrap_or(&default_config);
        let run_cfg = crate::loadtest::LoadTestRunConfig {
            url: base_url,
            requests: 100,
            concurrency: self.concurrency,
            timeout: std::time::Duration::from_secs(10),
            method: "GET".to_string(),
            body: None,
            headers: Vec::new(),
            common: self.common.clone(),
            tui_mode: self.tui_mode,
        };

        let mut runner = crate::loadtest::LoadTestRunner::from_config_with_engine(run_cfg, config)?;
        let scope = self.scope.clone().ok_or_else(|| {
            anyhow::anyhow!(
                "pipeline load-test execution scope is missing: attach the EnforcementContext \
                 scope snapshot via Pipeline::with_scope()/set_scope() (no wildcard default)"
            )
        })?;
        runner.set_scope(scope);
        let results = runner.run().await?;

        let mut context = self.context.lock().await;
        context.update_load_test_results(results);

        Ok(())
    }

    async fn run_waf(&self) -> Result<()> {
        let context = self.context.lock().await;
        let base_url = context.get_base_url().unwrap_or_else(|| {
            if self.target.starts_with("http") {
                self.target.clone()
            } else {
                format!("http://{}", self.target)
            }
        });
        drop(context);

        if self.profile == ScanProfile::WafRegression {
            use crate::waf::{run_waf_regression, WafRegressionRunConfig};
            let report = run_waf_regression(WafRegressionRunConfig {
                target: base_url,
                profile_label: "waf-regression".to_string(),
                scope_file: None,
                baseline: None,
                baseline_id: None,
                characterize_bypass: false,
            })
            .await?;
            let mut context = self.context.lock().await;
            context.update_waf_regression_report(report);
            return Ok(());
        }

        let config = crate::fuzzer::config::WafConfig {
            url: base_url,
            detect_only: false,
            bypass: true,
            header_bypass: true,
            smuggling: true,
            evasion: true,
            profile: "auto".to_string(),
            test_type: None,
            concurrency: self.concurrency,
            timeout: 15,
            common: self.common.clone(),
            ..Default::default()
        };

        let mut engine = crate::waf::WafEngine::new(config)?;
        engine.run().await?;

        Ok(())
    }

    async fn run_recon(&self) -> Result<()> {
        let default_config = EggsecConfig::default();
        let config = self.config.as_ref().unwrap_or(&default_config);
        let request =
            crate::recon::ReconRequest::new(self.target.clone()).with_concurrency(self.concurrency);

        let stage = Arc::new(parking_lot::Mutex::new(String::new()));
        crate::recon::runner::run_full_recon_from_request(&request, config, stage, false).await?;

        Ok(())
    }

    async fn run_vuln(&self) -> Result<()> {
        use crate::types::Severity;
        use crate::vuln::asset::assess_asset;
        use crate::vuln::prioritizer::prioritize_findings;
        use crate::vuln::VulnAssessment;

        let mut findings: Vec<(String, String, Severity, Option<f32>)> = Vec::new();
        let target_str = self.target.clone();

        {
            let context = self.context.lock().await;

            for endpoint in &context.endpoints {
                if endpoint.interesting {
                    let severity = match endpoint.status_code {
                        200 => Severity::Medium,
                        301 | 302 => Severity::Low,
                        401 | crate::constants::STATUS_FORBIDDEN => Severity::Medium,
                        500..=599 => Severity::High,
                        _ => Severity::Info,
                    };
                    findings.push((
                        format!("endpoint-{}", endpoint.path),
                        format!("Interesting endpoint: {}", endpoint.path),
                        severity,
                        None,
                    ));
                }
            }

            for (port, service) in &context.services {
                if service.service == "HTTP" || service.service == "HTTPS" {
                    findings.push((
                        format!("service-{}", port),
                        format!("{} service on port {}", service.service, port),
                        Severity::Info,
                        None,
                    ));
                }
            }
        }

        let mut assessment = VulnAssessment::new("pipeline");

        if findings.is_empty() {
            assessment.summary.push("No findings to assess".to_string());
        } else {
            let prioritized = prioritize_findings(&findings);
            assessment
                .summary
                .push(format!("Assessed {} finding(s):", prioritized.len()));
            for f in &prioritized {
                assessment.summary.push(format!(
                    "  #{} [{}] {} - Risk: {:.1} ({:?})",
                    f.priority_rank,
                    f.severity,
                    f.title,
                    f.risk_score.combined_score,
                    f.risk_score.priority_level
                ));
            }
            assessment.prioritized_findings = prioritized;
        }

        let asset = assess_asset(&target_str, "web_server");
        assessment
            .summary
            .push(format!("Asset criticality: {:.1}", asset.overall_score));
        assessment.asset_criticality = Some(asset);

        let mut context = self.context.lock().await;
        context.update_vuln_assessment(assessment);

        Ok(())
    }
}

fn get_default_endpoints() -> Vec<String> {
    vec![
        "/admin".to_string(),
        "/admin/login".to_string(),
        "/api".to_string(),
        "/api/v1".to_string(),
        "/.env".to_string(),
        "/.git/config".to_string(),
        "/config".to_string(),
        "/debug".to_string(),
        "/health".to_string(),
        "/login".to_string(),
        "/robots.txt".to_string(),
        "/status".to_string(),
        "/swagger".to_string(),
        "/swagger-ui".to_string(),
        "/actuator".to_string(),
        "/actuator/health".to_string(),
        "/actuator/env".to_string(),
        "/metrics".to_string(),
        "/phpinfo.php".to_string(),
        "/server-status".to_string(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::stage::Stage;
    use crate::types::ScanProfile;

    /// Helper: build a pipeline the same way dispatch does and return (profile,
    /// risk_budget, stages) for assertion.
    fn dispatch_pipeline_state(
        target: &str,
        profile: ScanProfile,
    ) -> (ScanProfile, ProbeRisk, Vec<Stage>) {
        let pipeline = Pipeline::from_profile(target, profile);
        (
            pipeline.profile,
            pipeline.risk_budget,
            pipeline.stages.clone(),
        )
    }

    // ── E1: Canonical profile constructor tests ──────────────────────────

    #[test]
    fn from_profile_quick_state() {
        let (profile, budget, stages) = dispatch_pipeline_state("127.0.0.1", ScanProfile::Quick);
        assert_eq!(profile, ScanProfile::Quick);
        assert_eq!(budget, ScanProfile::Quick.max_risk_budget());
        assert_eq!(stages, Stage::from_profile(ScanProfile::Quick));
    }

    #[test]
    fn from_profile_full_state() {
        let (profile, budget, stages) = dispatch_pipeline_state("127.0.0.1", ScanProfile::Full);
        assert_eq!(profile, ScanProfile::Full);
        assert_eq!(budget, ScanProfile::Full.max_risk_budget());
        assert_eq!(stages, Stage::from_profile(ScanProfile::Full));
    }

    #[test]
    fn from_profile_recon_state() {
        let (profile, budget, stages) = dispatch_pipeline_state("127.0.0.1", ScanProfile::Recon);
        assert_eq!(profile, ScanProfile::Recon);
        assert_eq!(budget, ScanProfile::Recon.max_risk_budget());
        assert_eq!(stages, Stage::from_profile(ScanProfile::Recon));
    }

    #[test]
    fn from_profile_defense_lab_state() {
        let (profile, budget, stages) =
            dispatch_pipeline_state("127.0.0.1", ScanProfile::DefenseLab);
        assert_eq!(profile, ScanProfile::DefenseLab);
        assert_eq!(budget, ScanProfile::DefenseLab.max_risk_budget());
        assert_eq!(stages, Stage::from_profile(ScanProfile::DefenseLab));
    }

    #[test]
    fn from_profile_endpoint_state() {
        let (profile, budget, stages) = dispatch_pipeline_state("127.0.0.1", ScanProfile::Endpoint);
        assert_eq!(profile, ScanProfile::Endpoint);
        assert_eq!(budget, ScanProfile::Endpoint.max_risk_budget());
        assert_eq!(stages, Stage::from_profile(ScanProfile::Endpoint));
    }

    #[test]
    fn from_profile_api_state() {
        let (profile, budget, stages) = dispatch_pipeline_state("127.0.0.1", ScanProfile::Api);
        assert_eq!(profile, ScanProfile::Api);
        assert_eq!(budget, ScanProfile::Api.max_risk_budget());
        assert_eq!(stages, Stage::from_profile(ScanProfile::Api));
    }

    #[test]
    fn from_profile_stealth_state() {
        let (profile, budget, stages) = dispatch_pipeline_state("127.0.0.1", ScanProfile::Stealth);
        assert_eq!(profile, ScanProfile::Stealth);
        assert_eq!(budget, ScanProfile::Stealth.max_risk_budget());
        assert_eq!(stages, Stage::from_profile(ScanProfile::Stealth));
    }

    #[test]
    fn from_profile_protocol_edge_state() {
        let (profile, budget, stages) =
            dispatch_pipeline_state("127.0.0.1", ScanProfile::ProtocolEdge);
        assert_eq!(profile, ScanProfile::ProtocolEdge);
        assert_eq!(budget, ScanProfile::ProtocolEdge.max_risk_budget());
        assert_eq!(stages, Stage::from_profile(ScanProfile::ProtocolEdge));
    }

    // ── E2: Quick regression — not empty ─────────────────────────────────

    #[test]
    fn quick_not_empty() {
        let stages = Stage::from_profile(ScanProfile::Quick);
        assert_eq!(stages, vec![Stage::PortScan, Stage::Fingerprint]);
        assert!(
            !stages.is_empty(),
            "Quick must not produce an empty pipeline"
        );
    }

    // ── E3: Dispatch construction — canonical stages ─────────────────────

    #[test]
    fn dispatch_quick_uses_canonical_stages() {
        let (_, _, stages) = dispatch_pipeline_state("127.0.0.1", ScanProfile::Quick);
        assert_eq!(stages, vec![Stage::PortScan, Stage::Fingerprint]);
    }

    #[test]
    fn dispatch_full_uses_canonical_stages() {
        let (_, _, stages) = dispatch_pipeline_state("127.0.0.1", ScanProfile::Full);
        assert_eq!(stages, Stage::from_profile(ScanProfile::Full));
    }

    #[test]
    fn dispatch_recon_uses_canonical_stages() {
        let (_, _, stages) = dispatch_pipeline_state("127.0.0.1", ScanProfile::Recon);
        assert_eq!(stages, Stage::from_profile(ScanProfile::Recon));
    }

    #[test]
    fn dispatch_defense_lab_uses_canonical_stages() {
        let (_, _, stages) = dispatch_pipeline_state("127.0.0.1", ScanProfile::DefenseLab);
        assert_eq!(stages, Stage::from_profile(ScanProfile::DefenseLab));
    }

    // ── E4: Risk-budget regression ───────────────────────────────────────

    #[test]
    fn full_has_stress_budget() {
        let (_, budget, _) = dispatch_pipeline_state("127.0.0.1", ScanProfile::Full);
        assert_eq!(budget, ProbeRisk::Stress);
    }

    #[test]
    fn quick_has_safe_active_budget() {
        let (_, budget, _) = dispatch_pipeline_state("127.0.0.1", ScanProfile::Quick);
        assert_eq!(budget, ProbeRisk::SafeActive);
    }

    #[test]
    fn stealth_has_passive_budget() {
        let (_, budget, _) = dispatch_pipeline_state("127.0.0.1", ScanProfile::Stealth);
        assert_eq!(budget, ProbeRisk::Passive);
    }

    #[test]
    fn defense_lab_has_intrusive_budget() {
        let (_, budget, _) = dispatch_pipeline_state("127.0.0.1", ScanProfile::DefenseLab);
        assert_eq!(budget, ProbeRisk::Intrusive);
    }

    #[test]
    fn full_stages_fit_budget() {
        let (_, budget, stages) = dispatch_pipeline_state("127.0.0.1", ScanProfile::Full);
        for stage in &stages {
            assert!(
                stage.to_probe_risk().risk_level() <= budget.risk_level(),
                "Stage {:?} risk {:?} exceeds Full budget {:?}",
                stage,
                stage.to_probe_risk(),
                budget
            );
        }
    }

    // ── E5: Defense-lab scope validation ─────────────────────────────────

    #[test]
    fn defense_lab_rejects_public_target() {
        let pipeline = Pipeline::from_profile("https://example.com", ScanProfile::DefenseLab);
        let result = pipeline.validate_defense_lab_scope();
        assert!(result.is_err(), "Defense-lab must reject public targets");
    }

    #[test]
    fn defense_lab_accepts_localhost() {
        let pipeline = Pipeline::from_profile("127.0.0.1", ScanProfile::DefenseLab);
        let result = pipeline.validate_defense_lab_scope();
        assert!(result.is_ok(), "Defense-lab must accept localhost");
    }

    #[test]
    fn defense_lab_accepts_private_cidr() {
        let pipeline = Pipeline::from_profile("10.0.0.1", ScanProfile::DefenseLab);
        let result = pipeline.validate_defense_lab_scope();
        assert!(result.is_ok(), "Defense-lab must accept private CIDR");
    }

    // ── new() remains empty/manual builder ───────────────────────────────

    #[test]
    fn new_remains_empty_manual_builder() {
        let pipeline = Pipeline::new("127.0.0.1");
        assert!(
            pipeline.stages.is_empty(),
            "new() must produce empty stages"
        );
        assert_eq!(pipeline.profile, ScanProfile::Quick);
    }

    // ── Profile-specific feature validation observes profile ─────────────

    #[test]
    fn protocol_edge_feature_validation_observest_profile() {
        let pipeline = Pipeline::from_profile("127.0.0.1", ScanProfile::ProtocolEdge);
        // ProtocolEdge requires packet-inspection; if not compiled in, validation
        // should see ProtocolEdge (not Quick).
        let result = pipeline.validate_feature_gates();
        if cfg!(feature = "packet-inspection") {
            assert!(result.is_ok());
        } else {
            assert!(result.is_err());
            let err = result.unwrap_err().to_string();
            assert!(
                err.contains("protocol-edge"),
                "Error should reference protocol-edge profile, got: {}",
                err
            );
        }
    }

    #[test]
    fn nse_safe_feature_validation_observest_profile() {
        let pipeline = Pipeline::from_profile("127.0.0.1", ScanProfile::NseSafe);
        let result = pipeline.validate_feature_gates();
        if cfg!(feature = "nse") {
            assert!(result.is_ok());
        } else {
            assert!(result.is_err());
            let err = result.unwrap_err().to_string();
            assert!(
                err.contains("nse-safe"),
                "Error should reference nse-safe profile, got: {}",
                err
            );
        }
    }
}
