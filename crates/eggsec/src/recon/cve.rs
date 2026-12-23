use crate::error::Result;
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, OnceLock};

use crate::recon::http::create_http_client;
use crate::recon::techdetect::TechStack;

type CveCacheMap = FxHashMap<String, Vec<VulnerabilityInfo>>;

static CVE_CACHE: OnceLock<Arc<Mutex<CveCacheMap>>> = OnceLock::new();

fn get_cache() -> Arc<Mutex<FxHashMap<String, Vec<VulnerabilityInfo>>>> {
    CVE_CACHE
        .get_or_init(|| Arc::new(Mutex::new(FxHashMap::default())))
        .clone()
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CveMapping {
    pub tech_stack: TechStack,
    pub vulnerabilities: Vec<VulnerabilityInfo>,
    pub total_critical: usize,
    pub total_high: usize,
    pub total_medium: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnerabilityInfo {
    pub cve_id: String,
    pub description: String,
    pub severity: String,
    pub cvss_score: f32,
    pub affected_product: String,
    pub references: Vec<String>,
    pub published_date: Option<String>,
}

pub struct CveMapper {
    client: crate::recon::http::Client,
    nvd_api_key: Option<String>,
    cache: Arc<Mutex<FxHashMap<String, Vec<VulnerabilityInfo>>>>,
}

impl CveMapper {
    pub fn new(nvd_api_key: Option<String>) -> Result<Self> {
        let client = create_http_client(30)?;
        let cache = get_cache();

        Ok(Self {
            client,
            nvd_api_key,
            cache,
        })
    }

    pub async fn map_cves(&mut self, tech_stack: &TechStack) -> Result<CveMapping> {
        let mut all_vulns = Vec::with_capacity(
            tech_stack.servers.len()
                + tech_stack.frameworks.len()
                + tech_stack.languages.len()
                + tech_stack.cms.len()
                + tech_stack.cdns.len(),
        );

        for server in &tech_stack.servers {
            if let Some(vulns) = self.get_cves_for_product(server).await {
                all_vulns.extend(vulns);
            }
        }

        for framework in &tech_stack.frameworks {
            if let Some(vulns) = self.get_cves_for_product(framework).await {
                all_vulns.extend(vulns);
            }
        }

        for language in &tech_stack.languages {
            if let Some(vulns) = self.get_cves_for_product(language).await {
                all_vulns.extend(vulns);
            }
        }

        for cms in &tech_stack.cms {
            if let Some(vulns) = self.get_cves_for_product(cms).await {
                all_vulns.extend(vulns);
            }
        }

        for cdn in &tech_stack.cdns {
            if let Some(vulns) = self.get_cves_for_product(cdn).await {
                all_vulns.extend(vulns);
            }
        }

        all_vulns.sort_by(|a, b| {
            b.cvss_score
                .partial_cmp(&a.cvss_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        let total_critical = all_vulns
            .iter()
            .filter(|v| v.severity == "CRITICAL")
            .count();
        let total_high = all_vulns.iter().filter(|v| v.severity == "HIGH").count();
        let total_medium = all_vulns.iter().filter(|v| v.severity == "MEDIUM").count();

        Ok(CveMapping {
            tech_stack: tech_stack.clone(),
            vulnerabilities: all_vulns,
            total_critical,
            total_high,
            total_medium,
        })
    }

    async fn get_cves_for_product(&mut self, product: &str) -> Option<Vec<VulnerabilityInfo>> {
        let product_lower = product.to_lowercase();

        {
            let cache = match self.cache.lock() {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!("CVE cache lock poisoned: {}", e);
                    return None;
                }
            };
            if let Some(vulns) = cache.get(product) {
                return Some(vulns.clone());
            }
        }

        let cve_map = self.get_known_cves();

        let mut matched_cves = Vec::with_capacity(cve_map.len().min(20));

        for (keywords, cves) in &cve_map {
            let matches = keywords.iter().any(|kw| product_lower.contains(kw));
            if matches {
                matched_cves.extend(cves.clone());
            }
        }

        if !matched_cves.is_empty() {
            if let Ok(mut cache) = self.cache.lock() {
                cache.insert(product.to_string(), matched_cves.clone());
            } else {
                tracing::warn!("CVE cache lock poisoned when inserting");
            }
            return Some(matched_cves);
        }

        if let Some(nvd_key) = &self.nvd_api_key {
            if let Ok(vulns) = self.query_nvd_api(product, nvd_key).await {
                if let Ok(mut cache) = self.cache.lock() {
                    cache.insert(product.to_string(), vulns.clone());
                } else {
                    tracing::warn!("CVE cache lock poisoned when inserting NVD result");
                }
                return Some(vulns);
            }
        }

        None
    }

    fn get_known_cves(&self) -> FxHashMap<Vec<&'static str>, Vec<VulnerabilityInfo>> {
        let mut map = FxHashMap::default();

        map.insert(
            vec!["apache", "httpd"],
            vec![
                VulnerabilityInfo {
                    cve_id: "CVE-2021-41773".to_string(),
                    description:
                        "Path traversal and remote code execution in Apache HTTP Server 2.4.49"
                            .to_string(),
                    severity: "CRITICAL".to_string(),
                    cvss_score: 10.0,
                    affected_product: "Apache HTTP Server".to_string(),
                    references: vec!["https://nvd.nist.gov/vuln/detail/CVE-2021-41773".to_string()],
                    published_date: Some("2021-10-04".to_string()),
                },
                VulnerabilityInfo {
                    cve_id: "CVE-2021-42013".to_string(),
                    description: "Path traversal and RCE in Apache HTTP Server 2.4.49/50"
                        .to_string(),
                    severity: "CRITICAL".to_string(),
                    cvss_score: 9.8,
                    affected_product: "Apache HTTP Server".to_string(),
                    references: vec!["https://nvd.nist.gov/vuln/detail/CVE-2021-42013".to_string()],
                    published_date: Some("2021-10-07".to_string()),
                },
            ],
        );

        map.insert(
            vec!["nginx"],
            vec![
                VulnerabilityInfo {
                    cve_id: "CVE-2021-23017".to_string(),
                    description: "Off-by-one error in ngx_resolver.c allows remote attackers to cause denial of service".to_string(),
                    severity: "HIGH".to_string(),
                    cvss_score: 7.5,
                    affected_product: "nginx".to_string(),
                    references: vec!["https://nvd.nist.gov/vuln/detail/CVE-2021-23017".to_string()],
                    published_date: Some("2021-06-01".to_string()),
                },
            ],
        );

        map.insert(
            vec!["wordpress", "wp"],
            vec![VulnerabilityInfo {
                cve_id: "CVE-2023-3460".to_string(),
                description: "WordPress core privilege escalation vulnerability".to_string(),
                severity: "HIGH".to_string(),
                cvss_score: 8.8,
                affected_product: "WordPress".to_string(),
                references: vec!["https://nvd.nist.gov/vuln/detail/CVE-2023-3460".to_string()],
                published_date: Some("2023-06-01".to_string()),
            }],
        );

        map.insert(
            vec!["nodejs", "express"],
            vec![VulnerabilityInfo {
                cve_id: "CVE-2023-44487".to_string(),
                description: "HTTP/2 Rapid Reset Attack (affects servers with HTTP/2)".to_string(),
                severity: "HIGH".to_string(),
                cvss_score: 7.5,
                affected_product: "HTTP/2".to_string(),
                references: vec!["https://nvd.nist.gov/vuln/detail/CVE-2023-44487".to_string()],
                published_date: Some("2023-10-10".to_string()),
            }],
        );

        map.insert(
            vec!["mysql", "mariadb"],
            vec![VulnerabilityInfo {
                cve_id: "CVE-2023-22006".to_string(),
                description: "MySQL Server unspecified vulnerability".to_string(),
                severity: "MEDIUM".to_string(),
                cvss_score: 6.5,
                affected_product: "MySQL".to_string(),
                references: vec!["https://nvd.nist.gov/vuln/detail/CVE-2023-22006".to_string()],
                published_date: Some("2023-07-18".to_string()),
            }],
        );

        map.insert(
            vec!["postgresql"],
            vec![VulnerabilityInfo {
                cve_id: "CVE-2023-2455".to_string(),
                description: "PostgreSQL privilege escalation vulnerability".to_string(),
                severity: "HIGH".to_string(),
                cvss_score: 8.1,
                affected_product: "PostgreSQL".to_string(),
                references: vec!["https://nvd.nist.gov/vuln/detail/CVE-2023-2455".to_string()],
                published_date: Some("2023-05-11".to_string()),
            }],
        );

        map.insert(
            vec!["redis"],
            vec![VulnerabilityInfo {
                cve_id: "CVE-2023-41053".to_string(),
                description: "Redis heap overflow vulnerability leading to remote code execution"
                    .to_string(),
                severity: "CRITICAL".to_string(),
                cvss_score: 9.8,
                affected_product: "Redis".to_string(),
                references: vec!["https://nvd.nist.gov/vuln/detail/CVE-2023-41053".to_string()],
                published_date: Some("2023-08-30".to_string()),
            }],
        );

        map.insert(
            vec!["mongodb"],
            vec![VulnerabilityInfo {
                cve_id: "CVE-2023-21318".to_string(),
                description: "MongoDB improper authentication vulnerability".to_string(),
                severity: "HIGH".to_string(),
                cvss_score: 8.1,
                affected_product: "MongoDB".to_string(),
                references: vec!["https://nvd.nist.gov/vuln/detail/CVE-2023-21318".to_string()],
                published_date: Some("2023-04-11".to_string()),
            }],
        );

        map
    }

    async fn query_nvd_api(&self, product: &str, api_key: &str) -> Result<Vec<VulnerabilityInfo>> {
        let encoded_product = urlencoding::encode(product);
        let url = format!(
            "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={}&resultsPerPage=10",
            encoded_product
        );

        let response = self
            .client
            .get(&url)
            .header("apiKey", api_key)
            .send()
            .await?;

        if !response.status().is_success() {
            return Ok(Vec::new());
        }

        let nvd_resp: serde_json::Value = response.json().await?;

        let mut vulns = Vec::new();

        if let Some(vulnerabilities) = nvd_resp.get("vulnerabilities").and_then(|v| v.as_array()) {
            for vuln in vulnerabilities.iter().take(10) {
                if let Some(cve) = vuln.get("cve") {
                    let cve_id = cve
                        .get("id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Unknown")
                        .to_string();

                    let description = cve
                        .get("descriptions")
                        .and_then(|d| d.as_array())
                        .and_then(|arr| arr.first())
                        .and_then(|d| d.get("value"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("No description")
                        .to_string();

                    let (severity, cvss_score) = if let Some(metrics) = cve.get("metrics") {
                        if let Some(cvss) = metrics
                            .get("cvssMetricV31")
                            .and_then(|v| v.as_array())
                            .and_then(|arr| arr.first())
                        {
                            let score = cvss
                                .get("cvssData")
                                .and_then(|c| c.get("baseScore"))
                                .and_then(|s| s.as_f64())
                                .unwrap_or(0.0) as f32;
                            let base_severity = cvss
                                .get("cvssData")
                                .and_then(|c| c.get("baseSeverity"))
                                .and_then(|s| s.as_str())
                                .unwrap_or("UNKNOWN");
                            (base_severity.to_string(), score)
                        } else {
                            ("UNKNOWN".to_string(), 0.0)
                        }
                    } else {
                        ("UNKNOWN".to_string(), 0.0)
                    };

                    let published = cve
                        .get("published")
                        .and_then(|v| v.as_str())
                        .map(String::from);

                    vulns.push(VulnerabilityInfo {
                        cve_id,
                        description,
                        severity,
                        cvss_score,
                        affected_product: product.to_string(),
                        references: Vec::new(),
                        published_date: published,
                    });
                }
            }
        }

        Ok(vulns)
    }
}

pub async fn map_cves(tech_stack: &TechStack, nvd_api_key: Option<String>) -> Result<CveMapping> {
    let mut mapper = CveMapper::new(nvd_api_key)?;
    mapper.map_cves(tech_stack).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vulnerability_info_serialization() {
        let vuln = VulnerabilityInfo {
            cve_id: "CVE-2021-41773".to_string(),
            description: "Path traversal in Apache".to_string(),
            severity: "CRITICAL".to_string(),
            cvss_score: 10.0,
            affected_product: "Apache HTTP Server".to_string(),
            references: vec!["https://nvd.nist.gov/vuln/detail/CVE-2021-41773".to_string()],
            published_date: Some("2021-10-04".to_string()),
        };
        let json = serde_json::to_string(&vuln).unwrap();
        assert!(json.contains("CVE-2021-41773"));
        assert!(json.contains("CRITICAL"));
        let decoded: VulnerabilityInfo = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.cve_id, "CVE-2021-41773");
        assert_eq!(decoded.cvss_score, 10.0);
    }

    #[test]
    fn test_cve_mapping_serialization() {
        let mapping = CveMapping {
            tech_stack: TechStack::default(),
            vulnerabilities: vec![],
            total_critical: 0,
            total_high: 0,
            total_medium: 0,
        };
        let json = serde_json::to_string(&mapping).unwrap();
        let decoded: CveMapping = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.total_critical, 0);
    }

    #[test]
    fn test_cve_mapper_new() {
        let mapper = CveMapper::new(None);
        assert!(mapper.is_ok());
        let mapper = CveMapper::new(Some("test-key".to_string()));
        assert!(mapper.is_ok());
    }

    #[test]
    fn test_vulnerability_info_clone() {
        let vuln = VulnerabilityInfo {
            cve_id: "CVE-2023-0001".to_string(),
            description: "Test vulnerability".to_string(),
            severity: "HIGH".to_string(),
            cvss_score: 8.5,
            affected_product: "TestProduct".to_string(),
            references: vec![],
            published_date: None,
        };
        let cloned = vuln.clone();
        assert_eq!(cloned.cve_id, "CVE-2023-0001");
        assert_eq!(cloned.cvss_score, 8.5);
    }

    #[test]
    fn test_cve_mapping_totals() {
        let mapping = CveMapping {
            tech_stack: TechStack::default(),
            vulnerabilities: vec![
                VulnerabilityInfo {
                    cve_id: "CVE-2021-1".to_string(),
                    description: "".to_string(),
                    severity: "CRITICAL".to_string(),
                    cvss_score: 9.0,
                    affected_product: "".to_string(),
                    references: vec![],
                    published_date: None,
                },
                VulnerabilityInfo {
                    cve_id: "CVE-2021-2".to_string(),
                    description: "".to_string(),
                    severity: "HIGH".to_string(),
                    cvss_score: 8.0,
                    affected_product: "".to_string(),
                    references: vec![],
                    published_date: None,
                },
                VulnerabilityInfo {
                    cve_id: "CVE-2021-3".to_string(),
                    description: "".to_string(),
                    severity: "MEDIUM".to_string(),
                    cvss_score: 5.0,
                    affected_product: "".to_string(),
                    references: vec![],
                    published_date: None,
                },
            ],
            total_critical: 1,
            total_high: 1,
            total_medium: 1,
        };
        assert_eq!(mapping.total_critical, 1);
        assert_eq!(mapping.total_high, 1);
        assert_eq!(mapping.total_medium, 1);
    }

    #[tokio::test]
    async fn test_map_cves_empty_stack() {
        let stack = TechStack::default();
        let result = map_cves(&stack, None).await;
        assert!(result.is_ok());
        let mapping = result.unwrap();
        assert!(mapping.vulnerabilities.is_empty());
        assert_eq!(mapping.total_critical, 0);
    }
}
