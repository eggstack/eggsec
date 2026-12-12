//! CLI entry for WAF regression runs (`eggsec waf --regression`).

#[cfg(feature = "cli")]
use crate::cli::WafArgs;
use crate::error::{EggsecError, Result};
use crate::waf::regression_runner::{export_baseline_v1, load_baseline_v1, run_waf_regression};
use crate::waf::regression_sarif::regression_report_to_sarif;
use crate::waf::WafRegressionRunConfig;

#[cfg(feature = "cli")]
pub async fn run_regression_cli(args: WafArgs) -> Result<()> {
    let baseline = args
        .baseline
        .as_ref()
        .map(|p| load_baseline_v1(p.as_path()))
        .transpose()?;

    let config = WafRegressionRunConfig {
        target: args.url.clone(),
        profile_label: args.profile.clone(),
        scope_file: None,
        baseline: baseline.clone(),
        baseline_id: args
            .baseline_id
            .clone()
            .or_else(|| args.baseline.as_ref().map(|p| p.display().to_string())),
        characterize_bypass: args.bypass,
    };

    let report = run_waf_regression(config).await?;

    if args.export_baseline {
        let id = args
            .baseline_id
            .clone()
            .unwrap_or_else(|| chrono::Utc::now().timestamp().to_string());
        let baseline_doc = export_baseline_v1(&report, id);
        let json = serde_json::to_string_pretty(&baseline_doc)?;
        if let Some(ref path) = args.output {
            tokio::fs::write(path, &json).await?;
        } else {
            println!("{json}");
        }
        return Ok(());
    }

    let regression_json = if args.json {
        serde_json::to_string_pretty(&report)?
    } else {
        report.to_human_readable()
    };

    if let Some(ref path) = args.output {
        tokio::fs::write(path, &regression_json).await?;
    } else if args.json || args.regression {
        println!("{regression_json}");
    } else {
        println!("{}", report.to_human_readable());
    }

    if let Some(ref sarif_path) = args.sarif_output {
        let sarif = regression_report_to_sarif(&report)
            .map_err(|e| EggsecError::Output(format!("SARIF export failed: {e}")))?;
        tokio::fs::write(sarif_path, sarif).await?;
    }

    if args.fail_on_regression && report.summary.regression_count > 0 {
        return Err(EggsecError::ScanFailed {
            stage: "waf-regression".to_string(),
            error: format!(
                "{} regression(s) detected (see report)",
                report.summary.regression_count
            ),
        });
    }

    Ok(())
}
