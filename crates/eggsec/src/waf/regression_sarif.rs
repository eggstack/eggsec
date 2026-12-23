//! SARIF export for WAF regression CI gates (stable `eggsec/waf/regression/*` rule ids).

use eggsec_output::waf_regression_sarif::{build_waf_regression_sarif, WafRegressionSarifCase};

use super::regression_report::{WafRegressionCase, WafRegressionReport};

/// Build SARIF 2.1.0 JSON for regressions (unexpected allow when baseline expected block).
pub fn regression_report_to_sarif(report: &WafRegressionReport) -> Result<String, String> {
    let cases: Vec<WafRegressionSarifCase> = report
        .cases
        .iter()
        .map(|c| WafRegressionSarifCase {
            payload_family: c.payload_family.clone(),
            payload_type: c.payload_type.clone(),
            request_summary: c.request_summary.clone(),
            behavior: format!("{:?}", c.behavior),
            baseline_behavior: c.baseline_behavior.map(|b| format!("{b:?}")),
            regression: c.regression,
        })
        .collect();

    build_waf_regression_sarif(&report.target, report.ended_at, &cases)
        .map_err(|e| format!("SARIF JSON: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::waf::regression_report::{WafBehavior, WafBehaviorSummary, WafRegressionCase};

    #[test]
    fn sarif_includes_regression_rule() {
        let cases = vec![WafRegressionCase {
            payload_family: "sqli".into(),
            payload_type: "Basic SQLi".into(),
            request_summary: "GET".into(),
            status_code: 200,
            behavior: WafBehavior::Allowed,
            response_time_ms: 1,
            baseline_behavior: Some(WafBehavior::Blocked),
            regression: true,
            confidence: 1.0,
        }];
        let summary = WafBehaviorSummary::from_cases(&cases);
        let report = WafRegressionReport {
            target: "http://127.0.0.1".into(),
            profile: "lab".into(),
            scope_file: None,
            started_at: chrono::Utc::now(),
            ended_at: chrono::Utc::now(),
            payload_families_tested: vec!["sqli".into()],
            cases,
            summary,
            baseline_id: None,
            budget_consumed: None,
            termination_reason: None,
        };
        let sarif = regression_report_to_sarif(&report).expect("sarif");
        assert!(sarif.contains("eggsec/waf/regression/sqli"));
    }
}
