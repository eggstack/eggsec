use crate::dispatch::types::{send_progress, TaskResult};

#[cfg(any(
    feature = "advanced-hunting",
    feature = "compliance",
    feature = "database",
    feature = "external-integrations",
    feature = "finding-workflow",
    feature = "vuln-management",
    feature = "headless-browser",
    feature = "wireless"
))]
#[cfg(feature = "advanced-hunting")]
pub async fn run_hunt_task(
    target: String,
    config: crate::hunt::HuntConfig,
    progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    use crate::hunt::run_hunt;

    send_progress(&progress_tx, 0, 5).await;
    let report = match tokio::time::timeout(
        std::time::Duration::from_secs(60),
        run_hunt(&target, config),
    )
    .await
    {
        Ok(Ok(report)) => report,
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => return Err(anyhow::anyhow!("Hunt timed out after 60s")),
    };
    send_progress(&progress_tx, 5, 5).await;
    Ok(TaskResult::Hunt(report))
}

#[cfg(feature = "headless-browser")]
pub async fn run_browser_task(
    target: String,
    config: crate::browser::BrowserConfig,
    progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    use crate::browser::run_browser_scan;

    send_progress(&progress_tx, 0, 3).await;
    let report = match tokio::time::timeout(
        std::time::Duration::from_secs(60),
        run_browser_scan(&target, config),
    )
    .await
    {
        Ok(Ok(report)) => report,
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => return Err(anyhow::anyhow!("Browser scan timed out after 60s")),
    };
    send_progress(&progress_tx, 3, 3).await;
    Ok(TaskResult::Browser(report))
}

#[cfg(feature = "compliance")]
pub async fn run_compliance_task(
    target: String,
    framework: crate::compliance::ComplianceFramework,
    progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    use crate::compliance::generate_compliance_report;
    use crate::types::Severity;

    send_progress(&progress_tx, 0, 3).await;

    let mut findings = Vec::new();

    if let Ok(resp) = crate::utils::get_shared_http_client()
        .get(&target)
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
    {
        let headers = resp.headers();
        let status = resp.status();

        if !target.starts_with("https://") {
            findings.push(Severity::High);
        }

        if !headers.contains_key("strict-transport-security") {
            findings.push(Severity::Medium);
        }

        if !headers.contains_key("x-content-type-options") {
            findings.push(Severity::Low);
        }

        if !headers.contains_key("x-frame-options")
            && !headers
                .get("content-security-policy")
                .map(|v| {
                    v.to_str()
                        .map(|s| s.contains("frame-ancestors"))
                        .unwrap_or(false)
                })
                .unwrap_or(false)
        {
            findings.push(Severity::Medium);
        }

        if headers.contains_key("server") || headers.contains_key("x-powered-by") {
            findings.push(Severity::Low);
        }

        if status.is_server_error() {
            findings.push(Severity::High);
        }

        if status.is_client_error() && status.as_u16() != 404 {
            findings.push(Severity::Medium);
        }

        if !headers.contains_key("content-security-policy") {
            findings.push(Severity::Low);
        }

        if !headers.contains_key("referrer-policy") {
            findings.push(Severity::Low);
        }

        if !headers.contains_key("permissions-policy") {
            findings.push(Severity::Info);
        }

        if let Some(v) = headers.get("cache-control").and_then(|v| v.to_str().ok()) {
            let lower = v.to_lowercase();
            if lower.contains("no-cache") || lower.contains("no-store") {
                findings.push(Severity::Info);
            }
        } else {
            let target_lower = target.to_lowercase();
            if target_lower.contains("login")
                || target_lower.contains("auth")
                || target_lower.contains("account")
            {
                findings.push(Severity::Medium);
            }
        }

        let set_cookie = headers.get_all("set-cookie");
        for cookie_header in set_cookie.iter().flat_map(|v| v.to_str().ok()) {
            let cookie_lower = cookie_header.to_lowercase();
            if !cookie_lower.contains("httponly") {
                findings.push(Severity::Medium);
                break;
            }
            if !cookie_lower.contains("secure") && target.starts_with("https://") {
                findings.push(Severity::Medium);
                break;
            }
            if cookie_lower.contains("samesite=None") {
                findings.push(Severity::Low);
            }
        }

        if headers
            .get("server")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.contains("Apache") || v.contains("nginx") || v.contains("Microsoft-IIS"))
            .unwrap_or(false)
        {
            findings.push(Severity::Info);
        }

        if !headers.contains_key("x-xss-protection") {
            findings.push(Severity::Info);
        }

        if headers
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok())
            .map(|v| v == "*")
            .unwrap_or(false)
        {
            findings.push(Severity::Medium);
        }
    } else {
        tracing::debug!("Compliance preflight request to {} failed", target);
        findings.push(Severity::High);
    }

    if findings.is_empty() {
        findings.push(Severity::Info);
    }

    send_progress(&progress_tx, 2, 3).await;

    let report = match tokio::time::timeout(
        std::time::Duration::from_secs(60),
        generate_compliance_report(&target, framework, &findings),
    )
    .await
    {
        Ok(Ok(report)) => report,
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => return Err(anyhow::anyhow!("Compliance report timed out after 60s")),
    };
    send_progress(&progress_tx, 3, 3).await;
    Ok(TaskResult::Compliance(report))
}

#[cfg(feature = "database")]
pub async fn run_storage_task(
    config: crate::storage::StorageConfig,
    mode: String,
    scan_id: Option<String>,
    cve_id: Option<String>,
    severity_filter: Option<String>,
    progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    use crate::findings::lifecycle::StoredFinding;
    use crate::storage::init_storage;

    match tokio::time::timeout(
        std::time::Duration::from_secs(60),
        async move {
    send_progress(&progress_tx, 0, 3).await;

    let db = match init_storage(&config).await {
        Ok(db) => db,
        Err(e) => {
            send_progress(&progress_tx, 3, 3).await;
            return Ok(TaskResult::Error(format!(
                "Storage connection failed: {}. Ensure the database is running and credentials are correct.",
                e
            )));
        }
    };

    send_progress(&progress_tx, 1, 3).await;

    let result = match mode.as_str() {
        "connect" => {
            TaskResult::Storage
        }
        "list_scans" => match db.list_scans(50).await {
            Ok(scans) => {
                TaskResult::StorageListScans { scans }
            }
            Err(e) => TaskResult::Error(format!("Failed to list scans: {}", e)),
        },
        "list_findings" => {
            let mut findings = if let Some(ref scan) = scan_id {
                match db.list_findings(scan, 0, 1000).await {
                    Ok(f) => f,
                    Err(e) => {
                        tracing::warn!("Failed to list findings for scan {}: {}", scan, e);
                        vec![]
                    }
                }
            } else {
                match db.list_all_findings(0, 1000).await {
                    Ok(f) => f,
                    Err(e) => {
                        tracing::warn!("Failed to list all findings: {}", e);
                        vec![]
                    }
                }
            };
            // `severity_filter` is a minimum-severity floor, not an exact
            // match: "high" returns critical and high findings.
            if let Some(ref floor) = severity_filter {
                let min = crate::types::Severity::parse_or_default(floor);
                let before = findings.len();
                findings.retain(|f| f.finding.severity >= min);
                tracing::debug!(
                    requested = floor.as_str(),
                    kept = findings.len(),
                    dropped = before - findings.len(),
                    "applied storage severity filter"
                );
            }
            TaskResult::StorageListFindings { findings }
        }
        "search_cve" => {
            if let Some(ref cve) = cve_id {
                let finding = crate::findings::Finding {
                    id: uuid::Uuid::new_v4().to_string(),
                    fingerprint: String::new(),
                    title: format!("CVE search: {}", cve),
                    description: format!("Search results for {}", cve),
                    severity: crate::types::Severity::Medium,
                    confidence: crate::findings::Confidence::Informational,
                    finding_type: crate::findings::FindingType::ScanResult,
                    cwe: None,
                    owasp: None,
                    cve: Some(cve.clone()),
                    affected_asset: crate::findings::AffectedAsset {
                        asset_type: "cve_search".to_string(),
                        identifier: cve.clone(),
                        host: None,
                        port: None,
                        protocol: None,
                    },
                    location: crate::findings::FindingLocation::default(),
                    evidence: vec![],
                    reproduction: None,
                    remediation: None,
                    discovered_at: chrono::Utc::now(),
                    source: crate::findings::FindingSource {
                        tool: "eggsec".to_string(),
                        module: "storage".to_string(),
                        run_id: None,
                    },
                    tags: vec![],
                    metadata: serde_json::Value::Null,
                };
                let stored = StoredFinding::new(finding, "");
                TaskResult::StorageListFindings {
                    findings: vec![stored],
                }
            } else {
                TaskResult::Error("No CVE ID provided for search".to_string())
            }
        }
        _ => {
            TaskResult::Error(format!("Unknown storage mode: {}", mode))
        }
    };

    send_progress(&progress_tx, 3, 3).await;

    Ok(result)
        },
    )
    .await
    {
        Ok(result) => result,
        Err(_) => {
            tracing::warn!("Storage task timed out after 60s");
            Ok(TaskResult::Error("Storage task timed out".to_string()))
        }
    }
}

#[cfg(feature = "external-integrations")]
pub(super) struct IntegrationTaskInputs {
    pub(super) mode: String,
    pub(super) title: Option<String>,
    pub(super) description: Option<String>,
    pub(super) labels: Vec<String>,
    pub(super) assignees: Vec<String>,
    pub(super) search_query: Option<String>,
}

#[cfg(feature = "external-integrations")]
pub(super) async fn run_integrations_task(
    config: crate::integrations::IntegrationConfig,
    inputs: IntegrationTaskInputs,
    progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    let IntegrationTaskInputs {
        mode,
        title,
        description,
        labels,
        assignees,
        search_query,
    } = inputs;
    use crate::integrations::{Issue, IssueTracker};

    match tokio::time::timeout(std::time::Duration::from_secs(60), async move {
        send_progress(&progress_tx, 0, 3).await;

        let tracker: Option<Box<dyn IssueTracker>> = if let Some(jira_config) = config.jira {
            Some(Box::new(crate::integrations::jira::JiraClient::new(
                jira_config,
            )))
        } else if let Some(github_config) = config.github {
            Some(Box::new(crate::integrations::github::GitHubClient::new(
                github_config,
            )))
        } else if let Some(gitlab_config) = config.gitlab {
            Some(Box::new(crate::integrations::gitlab::GitLabClient::new(
                gitlab_config,
            )))
        } else {
            None
        };

        let tracker = match tracker {
            Some(t) => t,
            None => {
                send_progress(&progress_tx, 3, 3).await;
                return Ok(TaskResult::Error(
                    "No tracker configured. Set Jira, GitHub, or GitLab credentials.".to_string(),
                ));
            }
        };

        send_progress(&progress_tx, 1, 3).await;

        let result = match mode.as_str() {
            "configure" => TaskResult::Integrations,
            "create_issue" => match (&title, &description) {
                (Some(t), Some(d)) if !t.is_empty() && !d.is_empty() => {
                    let issue = Issue {
                        id: None,
                        title: t.clone(),
                        description: d.clone(),
                        labels: labels.clone(),
                        severity: None,
                        assignees: assignees.clone(),
                        status: None,
                        url: None,
                        created_at: None,
                    };
                    match tracker.create_issue(&issue).await {
                        Ok(id) => {
                            let created = Issue {
                                id: Some(id.clone()),
                                ..issue
                            };
                            TaskResult::IntegrationsCreateIssue { issue: created }
                        }
                        Err(e) => {
                            tracing::warn!("Failed to create issue: {}", e);
                            TaskResult::Error(format!("Failed to create issue: {}", e))
                        }
                    }
                }
                _ => TaskResult::Error(
                    "Title and description required for creating an issue".to_string(),
                ),
            },
            "search_issues" => {
                let query = search_query.as_deref().unwrap_or("");
                if query.is_empty() {
                    TaskResult::Error(
                        "Search query required (enter in Search Query field)".to_string(),
                    )
                } else {
                    match tracker.search_issues(query).await {
                        Ok(issues) => TaskResult::IntegrationsSearchIssues { issues },
                        Err(e) => {
                            tracing::warn!("Failed to search issues: {}", e);
                            TaskResult::Error(format!("Failed to search issues: {}", e))
                        }
                    }
                }
            }
            _ => TaskResult::Error(format!("Unknown integrations mode: {}", mode)),
        };

        send_progress(&progress_tx, 3, 3).await;
        Ok(result)
    })
    .await
    {
        Ok(result) => result,
        Err(_) => {
            tracing::warn!("Integrations task timed out after 60s");
            Ok(TaskResult::Error("Integrations task timed out".to_string()))
        }
    }
}

#[cfg(feature = "finding-workflow")]
/// Dispatch stub for finding-workflow tasks.
///
/// Currently returns an empty [`WorkflowReport`] with counts derived from
/// `finding_ids`. `mode` is reserved for future filtering (e.g. list/triage)
/// once `WorkflowParams` carries it; it is intentionally unused for now.
pub async fn run_workflow_task(
    _mode: String,
    _target: Option<String>,
    finding_ids: Vec<String>,
    progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    use crate::workflow::WorkflowReport;

    send_progress(&progress_tx, 0, 3).await;

    let mut report = WorkflowReport::new();
    report.total_findings = finding_ids.len();
    report.open_findings = finding_ids.len();

    send_progress(&progress_tx, 2, 3).await;
    send_progress(&progress_tx, 3, 3).await;
    Ok(TaskResult::Workflow(report))
}

#[cfg(feature = "vuln-management")]
pub(super) struct VulnTaskInputs {
    pub(super) mode: String,
    pub(super) target: Option<String>,
    pub(super) cve_id: Option<String>,
    pub(super) title: Option<String>,
    pub(super) description: Option<String>,
    pub(super) cvss_vector: Option<String>,
    pub(super) asset_type: Option<String>,
    pub(super) severity: Option<String>,
}

#[cfg(feature = "vuln-management")]
pub(super) async fn run_vuln_task(
    inputs: VulnTaskInputs,
    progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    let VulnTaskInputs {
        mode,
        target,
        cve_id,
        title,
        description,
        cvss_vector,
        asset_type,
        severity,
    } = inputs;
    use crate::types::Severity;
    use crate::vuln::asset::assess_asset;
    use crate::vuln::prioritizer::prioritize_findings;
    use crate::vuln::triage::triage_finding;
    use crate::vuln::{CvssScore, ExploitInfo, Remediation, VulnAssessment};

    match tokio::time::timeout(std::time::Duration::from_secs(120), async move {
        send_progress(&progress_tx, 0, 3).await;

        let mut assessment = VulnAssessment::new(&mode);

        match mode.as_str() {
            "cvss_calc" => {
                let vector = cvss_vector
                    .as_deref()
                    .unwrap_or("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
                match CvssScore::from_vector(vector) {
                    Ok(cvss) => {
                        assessment.summary.push(format!(
                            "CVSS 3.1 Score: {:.1} ({})",
                            cvss.base_score,
                            cvss.severity()
                        ));
                        assessment.summary.push(format!("Vector: {}", cvss.vector));
                        assessment.cvss_score = Some(cvss);
                    }
                    Err(e) => {
                        assessment.summary.push(format!("Error: {}", e));
                    }
                }
            }
            "exploit_check" => {
                let cve = cve_id.as_deref().unwrap_or("CVE-2021-44228");
                let info = ExploitInfo::assess(cve);
                assessment.summary.push(format!("Exploitability: {}", cve));
                assessment.summary.push(format!(
                    "Public Exploit: {}",
                    if info.has_public_exploit { "Yes" } else { "No" }
                ));
                assessment.summary.push(format!(
                    "CISA KEV: {}",
                    if info.in_cisa_kev { "Yes" } else { "No" }
                ));
                assessment
                    .summary
                    .push(format!("Exploit Score: {:.1}", info.exploit_score));
                assessment.exploit_info = Some(info);
            }
            "asset_assess" => {
                let target_str = target.as_deref().unwrap_or("unknown");
                let atype = asset_type.as_deref().unwrap_or("web_server");
                let asset = assess_asset(target_str, atype);
                assessment
                    .summary
                    .push(format!("Asset: {}", asset.asset_id));
                assessment
                    .summary
                    .push(format!("Overall Score: {:.1}", asset.overall_score));
                assessment.summary.push(format!(
                    "Technology: {:.1} | Environment: {:.1} | Data: {:.1} | Users: {:.1}",
                    asset.technology_score,
                    asset.environment_score,
                    asset.data_sensitivity,
                    asset.user_base
                ));
                assessment.asset_criticality = Some(asset);
            }
            "prioritize" => {
                let title_str = title.as_deref().unwrap_or("Untitled finding");
                let sev = severity
                    .as_deref()
                    .map(|s| match s.to_lowercase().as_str() {
                        "critical" => Severity::Critical,
                        "high" => Severity::High,
                        "medium" => Severity::Medium,
                        "low" => Severity::Low,
                        _ => Severity::Info,
                    })
                    .unwrap_or(Severity::High);
                let findings = vec![("find-1".to_string(), title_str.to_string(), sev, None)];
                let prioritized = prioritize_findings(&findings);
                assessment
                    .summary
                    .push(format!("Prioritized {} finding(s):", prioritized.len()));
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
            "triage" => {
                let finding_id_str = cve_id.as_deref().unwrap_or("find-1");
                let title_str = title.as_deref().unwrap_or("Untitled finding");
                let desc_str = description.as_deref().unwrap_or("");
                let sev = severity
                    .as_deref()
                    .map(|s| match s.to_lowercase().as_str() {
                        "critical" => Severity::Critical,
                        "high" => Severity::High,
                        "medium" => Severity::Medium,
                        "low" => Severity::Low,
                        _ => Severity::Info,
                    })
                    .unwrap_or(Severity::Medium);
                let cvss = cvss_vector
                    .as_deref()
                    .and_then(|v| CvssScore::from_vector(v).ok().map(|s| s.base_score));
                let result = triage_finding(finding_id_str, title_str, desc_str, sev, cvss);
                assessment
                    .summary
                    .push(format!("Triage: {}", result.finding_id));
                assessment
                    .summary
                    .push(format!("Status: {:?}", result.triage_status));
                assessment
                    .summary
                    .push(format!("Confidence: {:.0}%", result.confidence * 100.0));
                assessment
                    .summary
                    .push(format!("Reason: {}", result.reason));
                assessment.triage_results.push(result);
            }
            "remediation" => {
                let title_str = title.as_deref().unwrap_or("Untitled finding");
                let sev = severity
                    .as_deref()
                    .map(|s| match s.to_lowercase().as_str() {
                        "critical" => Severity::Critical,
                        "high" => Severity::High,
                        "medium" => Severity::Medium,
                        "low" => Severity::Low,
                        _ => Severity::Info,
                    })
                    .unwrap_or(Severity::Medium);
                let rem = Remediation::for_finding("find-1", title_str, sev);
                assessment
                    .summary
                    .push(format!("Remediation: {}", rem.title));
                assessment
                    .summary
                    .push(format!("Priority: {:?}", rem.priority));
                assessment
                    .summary
                    .push(format!("Effort: {:.1} hours", rem.effort_hours));
                assessment.summary.push("Steps:".to_string());
                for (i, step) in rem.steps.iter().enumerate() {
                    assessment.summary.push(format!("  {}. {}", i + 1, step));
                }
                assessment.remediation_plans.push(rem);
            }
            _ => {
                send_progress(&progress_tx, 3, 3).await;
                return Ok(TaskResult::Error(format!("Unknown vuln mode: {}", mode)));
            }
        }

        send_progress(&progress_tx, 2, 3).await;
        send_progress(&progress_tx, 3, 3).await;
        Ok(TaskResult::Vuln(assessment))
    })
    .await
    {
        Ok(result) => result,
        Err(_) => {
            tracing::warn!("Vuln task timed out after 120s");
            Ok(TaskResult::Error("Vuln task timed out".to_string()))
        }
    }
}

#[cfg(feature = "wireless")]
pub async fn run_wireless_inventory_task(
    progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    send_progress(&progress_tx, 0, 2).await;
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        crate::wireless::collect_wireless_inventory(),
    )
    .await
    .map_err(|_| anyhow::anyhow!("Wireless inventory timed out"))?
    .map_err(|e| anyhow::anyhow!("{e}"));
    send_progress(&progress_tx, 2, 2).await;
    match res {
        Ok(r) => Ok(TaskResult::WirelessInventory(r)),
        Err(e) => Ok(TaskResult::Error(e.to_string())),
    }
}

#[cfg(feature = "wireless")]
fn lan_discover_depth(
    depth: eggsec_runtime::request::LanDiscoverDepth,
) -> crate::wireless::LanDiscoverDepth {
    match depth {
        eggsec_runtime::request::LanDiscoverDepth::Quick => {
            crate::wireless::LanDiscoverDepth::Quick
        }
        eggsec_runtime::request::LanDiscoverDepth::Enriched => {
            crate::wireless::LanDiscoverDepth::Enriched
        }
    }
}

pub async fn run_lan_discover_task(
    interface: Option<String>,
    dry_run: bool,
    depth: eggsec_runtime::request::LanDiscoverDepth,
    progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    send_progress(&progress_tx, 0, 2).await;
    let opts = crate::wireless::LanDiscoverOptions {
        interface,
        dry_run,
        depth: lan_discover_depth(depth),
    };
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        crate::wireless::discover_lan_devices(opts),
    )
    .await
    .map_err(|_| anyhow::anyhow!("LAN discovery timed out"))?
    .map_err(|e| anyhow::anyhow!("{e}"));
    send_progress(&progress_tx, 2, 2).await;
    match res {
        Ok(r) => Ok(TaskResult::LanDiscover(r)),
        Err(e) => Ok(TaskResult::Error(e.to_string())),
    }
}

#[cfg(feature = "wireless")]
pub async fn run_dhcp_rogue_check_task(
    interface: Option<String>,
    dry_run: bool,
    progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    send_progress(&progress_tx, 0, 2).await;
    let opts = crate::wireless::HygieneCheckOptions { interface, dry_run };
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        crate::wireless::run_dhcp_rogue_check(opts),
    )
    .await
    .map_err(|_| anyhow::anyhow!("DHCP rogue check timed out"))?
    .map_err(|e| anyhow::anyhow!("{e}"));
    send_progress(&progress_tx, 2, 2).await;
    match res {
        Ok(r) => Ok(TaskResult::DhcpRogueCheck(r)),
        Err(e) => Ok(TaskResult::Error(e.to_string())),
    }
}

#[cfg(feature = "wireless")]
pub async fn run_dns_trust_check_task(
    dry_run: bool,
    progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    send_progress(&progress_tx, 0, 2).await;
    let opts = crate::wireless::HygieneCheckOptions {
        interface: None,
        dry_run,
    };
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        crate::wireless::run_dns_trust_check(opts),
    )
    .await
    .map_err(|_| anyhow::anyhow!("DNS trust check timed out"))?
    .map_err(|e| anyhow::anyhow!("{e}"));
    send_progress(&progress_tx, 2, 2).await;
    match res {
        Ok(r) => Ok(TaskResult::DnsTrustCheck(r)),
        Err(e) => Ok(TaskResult::Error(e.to_string())),
    }
}

#[cfg(feature = "wireless")]
pub async fn run_lan_scan_task(
    params: eggsec_runtime::request::LanScanParams,
    scope: Option<crate::config::Scope>,
    progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    send_progress(&progress_tx, 0, 4).await;
    let opts = crate::wireless::LanScanOptions {
        subnet: params.subnet,
        interface: params.interface,
        max_hosts: params.max_hosts.unwrap_or(32),
        discovery_concurrency: params.discovery_concurrency.unwrap_or(16),
        port_concurrency: params.port_concurrency.unwrap_or(8),
        dry_run: params.dry_run,
    };
    let scope_ref = scope.as_ref();
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(300),
        crate::wireless::run_lan_scan(opts, scope_ref),
    )
    .await
    .map_err(|_| anyhow::anyhow!("LAN scan timed out"))?
    .map_err(|e| anyhow::anyhow!("{e}"));
    send_progress(&progress_tx, 4, 4).await;
    match res {
        Ok(r) => Ok(TaskResult::LanScan(r)),
        Err(e) => Ok(TaskResult::Error(e.to_string())),
    }
}

#[cfg(feature = "wireless")]
pub async fn run_lan_exposed_services_task(
    params: eggsec_runtime::request::LanExposedServicesParams,
    scope: Option<crate::config::Scope>,
    progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    send_progress(&progress_tx, 0, 2).await;
    let opts = crate::wireless::LanExposedServicesOptions {
        subnet: params.subnet,
        max_hosts: params.max_hosts.unwrap_or(32),
        concurrency: params.concurrency.unwrap_or(8),
        dry_run: params.dry_run,
    };
    let scope_ref = scope.as_ref();
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        crate::wireless::run_lan_exposed_services(opts, scope_ref),
    )
    .await
    .map_err(|_| anyhow::anyhow!("LAN exposed-services sweep timed out"))?
    .map_err(|e| anyhow::anyhow!("{e}"));
    send_progress(&progress_tx, 2, 2).await;
    match res {
        Ok(r) => Ok(TaskResult::LanExposedServices(r)),
        Err(e) => Ok(TaskResult::Error(e.to_string())),
    }
}

#[cfg(feature = "wireless")]
pub async fn run_ble_scan_task(
    duration_secs: u64,
    dry_run: bool,
    progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    send_progress(&progress_tx, 0, 2).await;
    let opts = crate::wireless::BleScanOptions {
        duration_secs,
        dry_run,
    };
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(duration_secs.saturating_add(30)),
        crate::wireless::scan_ble_devices(opts),
    )
    .await
    .map_err(|_| anyhow::anyhow!("BLE scan timed out"))?
    .map_err(|e| anyhow::anyhow!("{e}"));
    send_progress(&progress_tx, 2, 2).await;
    match res {
        Ok(r) => Ok(TaskResult::BleScan(r)),
        Err(e) => Ok(TaskResult::Error(e.to_string())),
    }
}

#[cfg(feature = "wireless")]
pub async fn run_wireless_task(
    interface: String,
    progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    send_progress(&progress_tx, 0, 2).await;

    if crate::fixture_gate::wireless_demo_active(&interface) {
        send_progress(&progress_tx, 2, 2).await;
        return Ok(TaskResult::Wireless(
            crate::wireless::fixture::demo_wireless_scan_result(interface),
        ));
    }

    let scanner = crate::wireless::WirelessScanner::new();
    let scanner = scanner.with_interface(interface);
    let scan_res = tokio::time::timeout(std::time::Duration::from_secs(30), scanner.scan(10))
        .await
        .map_err(|_| anyhow::anyhow!("Wireless scan timed out after 30s"))
        .and_then(|r| r.map_err(|e| anyhow::anyhow!("Wireless scan failed: {}", e)));

    send_progress(&progress_tx, 2, 2).await;

    match scan_res {
        Ok(r) => Ok(TaskResult::Wireless(r)),
        Err(e) => Ok(TaskResult::Error(e.to_string())),
    }
}

#[cfg(feature = "wireless-advanced")]
pub async fn run_wireless_active_task(
    interface: String,
    attack_type: String,
    bssid: Option<String>,
    client: Option<String>,
    frame_count: u64,
    rate_limit: u64,
    dry_run: bool,
    progress_tx: tokio::sync::mpsc::Sender<(u64, u64)>,
) -> anyhow::Result<TaskResult> {
    use crate::wireless::active::attacks::deauth::{run_deauth, run_disassoc};
    use crate::wireless::active::ActiveAttackConfig;

    send_progress(&progress_tx, 0, 2).await;

    let parsed_bssid = bssid.as_deref().and_then(ActiveAttackConfig::parse_mac);
    let parsed_client = client.as_deref().and_then(ActiveAttackConfig::parse_mac);

    let config = ActiveAttackConfig {
        interface: interface.clone(),
        bssid: parsed_bssid,
        client: parsed_client,
        reason_code: 7,
        max_frames: frame_count.min(1000),
        frames_per_second: rate_limit.min(100),
        dry_run,
    };

    let result = match attack_type.as_str() {
        "disassoc" => {
            tokio::time::timeout(
                std::time::Duration::from_secs(60),
                run_disassoc(&config, config.client.is_none()),
            )
            .await
        }
        _ => {
            tokio::time::timeout(
                std::time::Duration::from_secs(60),
                run_deauth(&config, config.client.is_none()),
            )
            .await
        }
    };

    send_progress(&progress_tx, 2, 2).await;

    match result {
        Ok(Ok(attack_result)) => Ok(TaskResult::WirelessActive(attack_result)),
        Ok(Err(e)) => Ok(TaskResult::Error(format!(
            "Active wireless attack failed: {e}"
        ))),
        Err(_) => Ok(TaskResult::Error(
            "Active wireless attack timed out after 60s".to_string(),
        )),
    }
}
