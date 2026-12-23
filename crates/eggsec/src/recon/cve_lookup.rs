use cve_feeds::{CveClient, CveRecord, NvdClient};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveEntry {
    pub id: String,
    pub description: String,
    pub severity: CvssSeverity,
    pub cvss_score: f32,
    pub published: String,
    pub affected_products: Vec<String>,
    pub references: Vec<String>,
    pub cwe: Option<String>,
    pub has_exploit: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CvssSeverity {
    Critical,
    High,
    Medium,
    Low,
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TechnologyMatch {
    pub name: String,
    pub version: Option<String>,
    pub cves: Vec<CveEntry>,
}

pub struct CveEngine {
    cve_cache: FxHashMap<String, CveEntry>,
}

impl CveEngine {
    pub fn new() -> Self {
        Self {
            cve_cache: FxHashMap::default(),
        }
    }

    pub fn lookup_cve(
        &mut self,
        cve_id: &str,
    ) -> Result<CveEntry, Box<dyn std::error::Error + Send + Sync>> {
        if let Some(cached) = self.cve_cache.get(cve_id) {
            return Ok(cached.clone());
        }

        let entry = block_on_nvd_lookup(cve_id)?;
        self.cve_cache.insert(cve_id.to_string(), entry.clone());
        Ok(entry)
    }

    fn parse_severity(s: &str) -> CvssSeverity {
        match s.to_uppercase().as_str() {
            "CRITICAL" => CvssSeverity::Critical,
            "HIGH" => CvssSeverity::High,
            "MEDIUM" => CvssSeverity::Medium,
            "LOW" => CvssSeverity::Low,
            _ => CvssSeverity::None,
        }
    }

    pub fn match_technology_cves(
        &mut self,
        technology: &str,
        version: Option<&str>,
    ) -> Vec<TechnologyMatch> {
        let query = if let Some(ver) = version {
            format!("{technology} {ver}")
        } else {
            technology.to_string()
        };

        let records = match block_on_nvd_search(&query) {
            Ok(records) => records,
            Err(e) => {
                tracing::warn!(error = %e, "NVD technology CVE search failed");
                return Vec::new();
            }
        };

        let cves: Vec<CveEntry> = records.into_iter().take(20).map(record_to_entry).collect();

        if cves.is_empty() {
            return Vec::new();
        }

        vec![TechnologyMatch {
            name: technology.to_string(),
            version: version.map(String::from),
            cves,
        }]
    }
}

fn record_to_entry(record: CveRecord) -> CveEntry {
    let cvss_score = record.severity.unwrap_or(0.0);
    let severity = severity_from_score(cvss_score);
    CveEntry {
        id: record.id,
        description: record.description,
        severity,
        cvss_score,
        published: record.published.unwrap_or_default(),
        affected_products: record.configurations,
        references: record.references,
        cwe: record.weaknesses.first().cloned(),
        has_exploit: record.known_exploited,
    }
}

fn severity_from_score(score: f32) -> CvssSeverity {
    if score >= 9.0 {
        CvssSeverity::Critical
    } else if score >= 7.0 {
        CvssSeverity::High
    } else if score >= 4.0 {
        CvssSeverity::Medium
    } else if score > 0.0 {
        CvssSeverity::Low
    } else {
        CvssSeverity::None
    }
}

fn block_on_nvd_lookup(cve_id: &str) -> Result<CveEntry, Box<dyn std::error::Error + Send + Sync>> {
    let client = NvdClient::new(None);
    let record = tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current().block_on(client.lookup(cve_id))
    })?
    .ok_or_else(|| -> Box<dyn std::error::Error + Send + Sync> {
        format!("CVE not found: {cve_id}").into()
    })?;
    Ok(record_to_entry(record))
}

fn block_on_nvd_search(
    query: &str,
) -> Result<Vec<CveRecord>, Box<dyn std::error::Error + Send + Sync>> {
    let client = NvdClient::new(None);
    let query = query.to_string();
    tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current().block_on(async move { client.search(&query).await })
    })
    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExploitDbEntry {
    pub id: String,
    pub description: String,
    pub exploit_type: String,
    pub platform: String,
    pub author: String,
    pub date: String,
    pub url: String,
}

pub fn lookup_cve(cve_id: &str) -> Result<CveEntry, Box<dyn std::error::Error + Send + Sync>> {
    let mut engine = CveEngine::new();
    engine.lookup_cve(cve_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cvss_severity_parse() {
        assert_eq!(
            CveEngine::parse_severity("CRITICAL"),
            CvssSeverity::Critical
        );
        assert_eq!(CveEngine::parse_severity("HIGH"), CvssSeverity::High);
        assert_eq!(CveEngine::parse_severity("MEDIUM"), CvssSeverity::Medium);
        assert_eq!(CveEngine::parse_severity("LOW"), CvssSeverity::Low);
        assert_eq!(CveEngine::parse_severity("UNKNOWN"), CvssSeverity::None);
        assert_eq!(CveEngine::parse_severity(""), CvssSeverity::None);
    }

    #[test]
    fn test_cvss_severity_case_insensitive() {
        assert_eq!(
            CveEngine::parse_severity("critical"),
            CvssSeverity::Critical
        );
        assert_eq!(CveEngine::parse_severity("High"), CvssSeverity::High);
        assert_eq!(CveEngine::parse_severity("MeDiUm"), CvssSeverity::Medium);
    }

    #[test]
    fn test_severity_from_score_buckets() {
        assert_eq!(severity_from_score(9.8), CvssSeverity::Critical);
        assert_eq!(severity_from_score(7.5), CvssSeverity::High);
        assert_eq!(severity_from_score(5.0), CvssSeverity::Medium);
        assert_eq!(severity_from_score(2.0), CvssSeverity::Low);
        assert_eq!(severity_from_score(0.0), CvssSeverity::None);
    }

    #[test]
    fn test_record_to_entry_maps_weakness() {
        let record = CveRecord {
            id: "CVE-2020-0001".to_string(),
            description: "test".to_string(),
            severity: Some(7.5),
            severity_type: cve_feeds::SeverityType::CvssV31,
            published: Some("2020-01-01".to_string()),
            modified: None,
            references: vec!["https://example.com".to_string()],
            weaknesses: vec!["CWE-79".to_string()],
            configurations: vec!["product".to_string()],
            known_exploited: true,
            vendor_advisories: vec![],
        };
        let entry = record_to_entry(record);
        assert_eq!(entry.cwe.as_deref(), Some("CWE-79"));
        assert!(entry.has_exploit);
        assert_eq!(entry.severity, CvssSeverity::High);
    }

    #[test]
    fn test_cve_engine_cache_hit() {
        let mut engine = CveEngine::new();
        let sample = CveEntry {
            id: "CVE-TEST".to_string(),
            description: "cached".to_string(),
            severity: CvssSeverity::Low,
            cvss_score: 3.0,
            published: String::new(),
            affected_products: vec![],
            references: vec![],
            cwe: None,
            has_exploit: false,
        };
        engine
            .cve_cache
            .insert("CVE-TEST".to_string(), sample.clone());
        let got = engine.lookup_cve("CVE-TEST").expect("cache hit");
        assert_eq!(got.id, sample.id);
    }
}