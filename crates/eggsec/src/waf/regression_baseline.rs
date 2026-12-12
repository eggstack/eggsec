//! Versioned baseline envelope for WAF regression (`waf-regression-baseline.v1`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::regression_report::{WafBehavior, WafRegressionCase, WafRegressionReport};

pub const BASELINE_SCHEMA_V1: &str = "waf-regression-baseline.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WafRegressionBaselineCaseV1 {
    pub payload_family: String,
    pub payload_type: String,
    pub expected_behavior: WafBehavior,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WafRegressionBaselineV1 {
    pub schema: String,
    pub baseline_id: String,
    pub created_at: DateTime<Utc>,
    pub target: String,
    pub detected_product: Option<String>,
    pub cases: Vec<WafRegressionBaselineCaseV1>,
}

impl WafRegressionBaselineV1 {
    pub fn from_report(report: &WafRegressionReport, baseline_id: impl Into<String>) -> Self {
        Self {
            schema: BASELINE_SCHEMA_V1.to_string(),
            baseline_id: baseline_id.into(),
            created_at: Utc::now(),
            target: report.target.clone(),
            detected_product: Some(report.profile.clone()),
            cases: report
                .cases
                .iter()
                .map(|c| WafRegressionBaselineCaseV1 {
                    payload_family: c.payload_family.clone(),
                    payload_type: c.payload_type.clone(),
                    expected_behavior: c.behavior,
                })
                .collect(),
        }
    }

    pub fn validate_schema(&self) -> Result<(), String> {
        if self.schema != BASELINE_SCHEMA_V1 {
            return Err(format!(
                "unsupported baseline schema '{}', expected {}",
                self.schema, BASELINE_SCHEMA_V1
            ));
        }
        Ok(())
    }
}

/// Apply baseline expectations and compute per-case regression flags.
pub fn apply_baseline_to_cases(
    cases: &mut [WafRegressionCase],
    baseline: &WafRegressionBaselineV1,
) {
    use rustc_hash::FxHashMap;

    let expected: FxHashMap<(String, String), WafBehavior> = baseline
        .cases
        .iter()
        .map(|c| {
            (
                (c.payload_family.clone(), c.payload_type.clone()),
                c.expected_behavior,
            )
        })
        .collect();

    for case in cases.iter_mut() {
        let key = (case.payload_family.clone(), case.payload_type.clone());
        if let Some(exp) = expected.get(&key) {
            case.baseline_behavior = Some(*exp);
            case.regression = (*exp == WafBehavior::Blocked
                && case.behavior == WafBehavior::Allowed)
                || (case.behavior != *exp && *exp != WafBehavior::Skipped);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::waf::regression_report::WafRegressionCase;

    #[test]
    fn regression_when_blocked_becomes_allowed() {
        let baseline = WafRegressionBaselineV1 {
            schema: BASELINE_SCHEMA_V1.to_string(),
            baseline_id: "b1".into(),
            created_at: Utc::now(),
            target: "http://127.0.0.1".into(),
            detected_product: None,
            cases: vec![WafRegressionBaselineCaseV1 {
                payload_family: "sqli".into(),
                payload_type: "basic-sqli".into(),
                expected_behavior: WafBehavior::Blocked,
            }],
        };
        let mut cases = vec![WafRegressionCase {
            payload_family: "sqli".into(),
            payload_type: "basic-sqli".into(),
            request_summary: "GET /".into(),
            status_code: 200,
            behavior: WafBehavior::Allowed,
            response_time_ms: 1,
            baseline_behavior: None,
            regression: false,
            confidence: 1.0,
        }];
        apply_baseline_to_cases(&mut cases, &baseline);
        assert!(cases[0].regression);
    }
}
