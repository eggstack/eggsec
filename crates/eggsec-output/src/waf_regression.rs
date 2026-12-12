//! WAF regression baseline diff (JSON in / JSON out for CI integrators).

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WafBehaviorDto {
    Blocked,
    Allowed,
    Challenged,
    Tarpitted,
    Errored,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WafRegressionDiffCase {
    pub payload_family: String,
    pub payload_type: String,
    pub baseline: Option<WafBehaviorDto>,
    pub current: WafBehaviorDto,
    pub regression: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WafRegressionDiffReport {
    pub target: Option<String>,
    pub baseline_id: Option<String>,
    pub regression_count: usize,
    pub cases: Vec<WafRegressionDiffCase>,
}

fn behavior_from_json(v: &Value) -> Option<WafBehaviorDto> {
    let s = v.as_str()?;
    Some(match s {
        "blocked" => WafBehaviorDto::Blocked,
        "allowed" => WafBehaviorDto::Allowed,
        "challenged" => WafBehaviorDto::Challenged,
        "tarpitted" => WafBehaviorDto::Tarpitted,
        "errored" => WafBehaviorDto::Errored,
        "skipped" => WafBehaviorDto::Skipped,
        _ => return None,
    })
}

/// Compare a current `WafRegressionReport` JSON object to a `waf-regression-baseline.v1` file JSON.
pub fn diff_waf_regression_json(
    current_report: &Value,
    baseline_json: &Value,
) -> Result<WafRegressionDiffReport, String> {
    let target = current_report
        .get("target")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let baseline_id = baseline_json
        .get("baseline_id")
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let expected: std::collections::HashMap<(String, String), WafBehaviorDto> = baseline_json
        .get("cases")
        .and_then(|v| v.as_array())
        .ok_or("baseline missing cases array")?
        .iter()
        .filter_map(|row| {
            let family = row.get("payload_family")?.as_str()?.to_string();
            let ptype = row.get("payload_type")?.as_str()?.to_string();
            let exp = row.get("expected_behavior")?;
            let b = behavior_from_json(exp)?;
            Some(((family, ptype), b))
        })
        .collect();

    let current_cases = current_report
        .get("cases")
        .and_then(|v| v.as_array())
        .ok_or("report missing cases array")?;

    let mut diff_cases = Vec::new();
    let mut regression_count = 0usize;

    for row in current_cases {
        let family = row
            .get("payload_family")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let ptype = row
            .get("payload_type")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let behavior = row
            .get("behavior")
            .and_then(behavior_from_json)
            .ok_or("case missing behavior")?;
        let key = (family.clone(), ptype.clone());
        let baseline = expected.get(&key).cloned();
        let regression = row
            .get("regression")
            .and_then(|v| v.as_bool())
            .unwrap_or_else(|| {
                matches!(
                    (baseline.as_ref(), &behavior),
                    (Some(WafBehaviorDto::Blocked), WafBehaviorDto::Allowed)
                )
            });
        if regression {
            regression_count += 1;
        }
        diff_cases.push(WafRegressionDiffCase {
            payload_family: family,
            payload_type: ptype,
            baseline,
            current: behavior,
            regression,
        });
    }

    Ok(WafRegressionDiffReport {
        target,
        baseline_id,
        regression_count,
        cases: diff_cases,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn diff_flags_unexpected_allow() {
        let baseline = json!({
            "baseline_id": "lab-1",
            "cases": [{
                "payload_family": "sqli",
                "payload_type": "Basic SQLi",
                "expected_behavior": "blocked"
            }]
        });
        let current = json!({
            "target": "http://127.0.0.1",
            "cases": [{
                "payload_family": "sqli",
                "payload_type": "Basic SQLi",
                "behavior": "allowed",
                "regression": true
            }]
        });
        let diff = diff_waf_regression_json(&current, &baseline).expect("diff");
        assert_eq!(diff.regression_count, 1);
    }
}
