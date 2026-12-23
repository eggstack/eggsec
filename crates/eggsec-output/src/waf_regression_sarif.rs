//! WAF regression SARIF helper (`eggsec/waf/regression/*` rule namespace).

use chrono::{DateTime, Utc};
use rustc_hash::FxHashSet;

use crate::sarif::SarifBuilder;

/// One WAF regression case suitable for SARIF export (engine maps from domain types).
#[derive(Debug, Clone)]
pub struct WafRegressionSarifCase {
    pub payload_family: String,
    pub payload_type: String,
    pub request_summary: String,
    pub behavior: String,
    pub baseline_behavior: Option<String>,
    pub regression: bool,
}

/// Build SARIF 2.1.0 JSON for regressions (unexpected allow when baseline expected block).
pub fn build_waf_regression_sarif(
    target: &str,
    ended_at: DateTime<Utc>,
    cases: &[WafRegressionSarifCase],
) -> Result<String, serde_json::Error> {
    let regression_cases: Vec<&WafRegressionSarifCase> =
        cases.iter().filter(|c| c.regression).collect();

    let mut builder = SarifBuilder::new().with_tool("eggsec".to_string(), String::new());
    let mut seen_rules = FxHashSet::default();

    for case in &regression_cases {
        let id = rule_id(case);
        if seen_rules.insert(id.clone()) {
            builder = builder.add_rule(
                &id,
                &format!("WAF regression: {}", case.payload_type),
                "error",
                &format!("Unexpected behavior for {}", case.payload_family),
            );
        }
        let message = format!(
            "{}: baseline {:?} -> observed {}",
            case.request_summary, case.baseline_behavior, case.behavior
        );
        builder = builder.add_result(&id, "error", &message, target);
    }

    let mut report = builder.build();
    if let Some(run) = report.runs.first_mut() {
        run.invocations = Some(vec![crate::sarif::SarifInvocation {
            start_time_utc: None,
            end_time_utc: Some(ended_at),
            execution_successful: Some(regression_cases.is_empty()),
            tool_execution_notifications: None,
        }]);
    }

    report.to_json()
}

fn rule_id(case: &WafRegressionSarifCase) -> String {
    format!(
        "eggsec/waf/regression/{}/{}",
        case.payload_family,
        slug_case_name(&case.payload_type)
    )
}

fn slug_case_name(name: &str) -> String {
    name.to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn includes_regression_rule_id() {
        let cases = vec![WafRegressionSarifCase {
            payload_family: "sqli".into(),
            payload_type: "Basic SQLi".into(),
            request_summary: "GET".into(),
            behavior: "allowed".into(),
            baseline_behavior: Some("blocked".into()),
            regression: true,
        }];
        let json =
            build_waf_regression_sarif("http://127.0.0.1", Utc::now(), &cases).expect("sarif");
        assert!(json.contains("eggsec/waf/regression/sqli"));
    }
}
