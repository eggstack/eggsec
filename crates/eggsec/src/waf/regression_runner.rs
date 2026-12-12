//! End-to-end WAF regression: detect → validate cases → optional baseline compare.

use std::time::Instant;

use chrono::Utc;

use crate::constants::waf as waf_constants;
use crate::error::Result;
use crate::waf::payloads::encoding::{get_waf_test_payloads, BypassType};
use crate::waf::regression_baseline::{
    apply_baseline_to_cases, WafRegressionBaselineV1, BASELINE_SCHEMA_V1,
};
use crate::waf::regression_report::{
    WafBehavior, WafBehaviorSummary, WafRegressionCase, WafRegressionReport,
};
use crate::waf::WafDetector;

#[derive(Debug, Clone)]
pub struct WafRegressionRunConfig {
    pub target: String,
    pub profile_label: String,
    pub scope_file: Option<String>,
    pub baseline: Option<WafRegressionBaselineV1>,
    pub baseline_id: Option<String>,
    /// Lab-only: run bypass characterization after validation matrix.
    pub characterize_bypass: bool,
}

pub fn bypass_type_family(ty: BypassType) -> &'static str {
    match ty {
        BypassType::SqlInjection => "sqli",
        BypassType::Xss => "xss",
        BypassType::CommandInjection => "cmd",
        BypassType::PathTraversal => "traversal",
        BypassType::Ssrf => "ssrf",
    }
}

pub fn classify_waf_behavior(status: u16, blocked: bool) -> WafBehavior {
    if blocked || waf_constants::BLOCKED_STATUS_CODES.contains(&status) {
        return WafBehavior::Blocked;
    }
    if (200..300).contains(&status) {
        return WafBehavior::Allowed;
    }
    if status == 429 {
        return WafBehavior::Tarpitted;
    }
    if status == 503 {
        return WafBehavior::Challenged;
    }
    if status >= 500 {
        return WafBehavior::Errored;
    }
    WafBehavior::Allowed
}

pub async fn run_waf_regression(config: WafRegressionRunConfig) -> Result<WafRegressionReport> {
    let started = Utc::now();
    let start = Instant::now();

    let detector = WafDetector::new()?;
    let detection = detector.detect(&config.target).await?;
    let product = detection
        .waf_name
        .clone()
        .unwrap_or_else(|| "unknown".to_string());

    let mut cases: Vec<WafRegressionCase> = Vec::new();
    let mut families = rustc_hash::FxHashSet::default();

    for payload in get_waf_test_payloads() {
        let family = payload
            .bypass_types
            .first()
            .map(|t| bypass_type_family(*t).to_string())
            .unwrap_or_else(|| "mixed".to_string());
        families.insert(family.clone());

        let t0 = Instant::now();
        let blocked = detector
            .check_waf_block(&config.target, &payload.payload)
            .await?;
        let status = if blocked { 403 } else { 200 };
        let behavior = classify_waf_behavior(status, blocked);
        let elapsed = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);

        cases.push(WafRegressionCase {
            payload_family: family,
            payload_type: payload.name.clone(),
            request_summary: format!("GET ?test=<{}>", payload.name),
            status_code: status,
            behavior,
            response_time_ms: elapsed,
            baseline_behavior: None,
            regression: false,
            confidence: detection.confidence as f64 / 100.0,
        });
    }

    if config.characterize_bypass {
        tracing::debug!(
            target = %config.target,
            "WAF regression bypass characterization skipped in matrix path (use waf-bypass operation for full characterization)"
        );
    }

    if let Some(ref baseline) = config.baseline {
        baseline
            .validate_schema()
            .map_err(|e| crate::error::EggsecError::Config(format!("invalid WAF baseline: {e}")))?;
        apply_baseline_to_cases(&mut cases, baseline);
    }

    let summary = WafBehaviorSummary::from_cases(&cases);
    let payload_families_tested: Vec<String> = families.into_iter().collect();

    let profile_label = if config.profile_label.is_empty() {
        product
    } else {
        config.profile_label
    };

    Ok(WafRegressionReport {
        target: config.target,
        profile: profile_label,
        scope_file: config.scope_file,
        started_at: started,
        ended_at: Utc::now(),
        payload_families_tested,
        cases,
        summary,
        baseline_id: config.baseline_id,
        budget_consumed: Some(start.elapsed().as_secs_f64()),
        termination_reason: None,
    })
}

pub fn load_baseline_v1(path: &std::path::Path) -> Result<WafRegressionBaselineV1> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        crate::error::EggsecError::Internal(format!("read WAF baseline {}: {e}", path.display()))
    })?;
    let baseline: WafRegressionBaselineV1 = serde_json::from_str(&text)
        .map_err(|e| crate::error::EggsecError::Config(format!("parse WAF baseline JSON: {e}")))?;
    baseline
        .validate_schema()
        .map_err(|e| crate::error::EggsecError::Config(e))?;
    Ok(baseline)
}

pub fn export_baseline_v1(
    report: &WafRegressionReport,
    baseline_id: impl Into<String>,
) -> WafRegressionBaselineV1 {
    WafRegressionBaselineV1::from_report(report, baseline_id)
}

pub fn baseline_schema_id() -> &'static str {
    BASELINE_SCHEMA_V1
}
