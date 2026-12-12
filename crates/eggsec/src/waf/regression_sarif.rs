//! SARIF export for WAF regression CI gates (stable `eggsec/waf/regression/*` rule ids).

use serde_json::{json, Value};

use super::regression_report::{WafRegressionCase, WafRegressionReport};

fn rule_id(case: &WafRegressionCase) -> String {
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

/// Build SARIF 2.1.0 JSON for regressions (unexpected allow when baseline expected block).
pub fn regression_report_to_sarif(report: &WafRegressionReport) -> Result<String, String> {
    let regression_cases: Vec<&WafRegressionCase> =
        report.cases.iter().filter(|c| c.regression).collect();

    let mut rules: Vec<Value> = Vec::new();
    let mut results: Vec<Value> = Vec::new();
    let mut seen_rules = rustc_hash::FxHashSet::default();

    for case in &regression_cases {
        let id = rule_id(case);
        if seen_rules.insert(id.clone()) {
            rules.push(json!({
                "id": id,
                "name": format!("WAF regression: {}", case.payload_type),
                "shortDescription": { "text": format!("Unexpected behavior for {}", case.payload_family) },
                "fullDescription": { "text": "WAF policy drift: case behavior diverged from baseline expectation." },
                "defaultConfiguration": { "level": "error" }
            }));
        }
        results.push(json!({
            "ruleId": id,
            "level": "error",
            "message": { "text": format!(
                "{}: baseline {:?} -> observed {}",
                case.request_summary,
                case.baseline_behavior,
                case.behavior
            )},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": report.target },
                }
            }]
        }));
    }

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "eggsec",
                    "informationUri": "https://github.com/eggstack/eggsec",
                    "rules": rules,
                }
            },
            "results": results,
            "invocations": [{
                "executionSuccessful": regression_cases.is_empty(),
                "endTimeUtc": report.ended_at.to_rfc3339(),
            }]
        }]
    });

    serde_json::to_string_pretty(&sarif).map_err(|e| format!("SARIF JSON: {e}"))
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
