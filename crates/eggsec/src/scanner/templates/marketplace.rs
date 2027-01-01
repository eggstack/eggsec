//! Template marketplace integration
//!
//! Provides integration with template marketplaces for downloading
//! and managing community-contributed vulnerability templates.

use crate::error::{EggsecError, Result};
use crate::scanner::templates::verify::{SignedTemplate, TemplateVerifier};
use crate::scanner::templates::{TemplateLoader, VulnerabilityTemplate};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketplaceTemplate {
    pub id: String,
    pub name: String,
    pub author: String,
    pub description: String,
    pub severity: String,
    pub tags: Vec<String>,
    pub downloads: u64,
    pub rating: f32,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketplaceListing {
    pub templates: Vec<MarketplaceTemplate>,
    pub total_count: usize,
    pub page: usize,
    pub per_page: usize,
}

pub struct TemplateMarketplace {
    base_url: String,
    http_client: reqwest::Client,
    local_cache: PathBuf,
    verifier: Option<TemplateVerifier>,
    verify_downloaded: bool,
}

pub fn validate_template_id(template_id: &str) -> Result<()> {
    if template_id.is_empty() {
        return Err(EggsecError::Validation(
            "Template ID cannot be empty".to_string(),
        ));
    }
    if template_id.contains('/')
        || template_id.contains('\\')
        || template_id.contains("..")
        || template_id.contains('\0')
    {
        return Err(EggsecError::Validation(format!(
            "Invalid template ID: {}",
            template_id
        )));
    }
    Ok(())
}

impl TemplateMarketplace {
    pub fn new(base_url: &str) -> Result<Self> {
        crate::install_tls_provider();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| EggsecError::Config(format!("Failed to create HTTP client: {}", e)))?;

        Ok(Self {
            base_url: base_url.to_string(),
            http_client: client,
            local_cache: directories::ProjectDirs::from("com", "eggsec", "eggsec")
                .map(|d| d.cache_dir().join("template_marketplace"))
                .unwrap_or_else(|| PathBuf::from(".template_cache")),
            verifier: None,
            verify_downloaded: true,
        })
    }

    pub fn with_verifier(mut self, verifier: TemplateVerifier) -> Self {
        self.verifier = Some(verifier);
        self
    }

    pub fn with_verify_downloaded(mut self, verify: bool) -> Self {
        self.verify_downloaded = verify;
        self
    }

    pub fn with_cache_dir(mut self, cache_dir: PathBuf) -> Self {
        self.local_cache = cache_dir;
        self
    }

    pub async fn list_templates(
        &self,
        page: usize,
        per_page: usize,
        tag_filter: Option<&str>,
    ) -> Result<MarketplaceListing> {
        let mut url = format!(
            "{}/api/v1/templates?page={}&per_page={}",
            self.base_url, page, per_page
        );

        if let Some(tag) = tag_filter {
            url.push_str(&format!("&tag={}", urlencoding::encode(tag)));
        }

        let response = self
            .http_client
            .get(&url)
            .send()
            .await
            .map_err(|e| EggsecError::Network(format!("Failed to fetch templates: {}", e)))?;

        if !response.status().is_success() {
            return Err(EggsecError::Network(format!(
                "Marketplace returned status: {}",
                response.status()
            )));
        }

        let listing: MarketplaceListing = response.json().await.map_err(|e| {
            EggsecError::Network(format!("Failed to parse marketplace response: {}", e))
        })?;

        Ok(listing)
    }

    pub async fn download_template(&self, template_id: &str) -> Result<VulnerabilityTemplate> {
        validate_template_id(template_id)?;
        self.trusted_verifier()?;
        let url = format!(
            "{}/api/v1/templates/{}/download",
            self.base_url, template_id
        );

        let response = self
            .http_client
            .get(&url)
            .send()
            .await
            .map_err(|e| EggsecError::Network(format!("Failed to download template: {}", e)))?;

        if !response.status().is_success() {
            return Err(EggsecError::Network(format!(
                "Download failed with status: {}",
                response.status()
            )));
        }

        let content = response
            .text()
            .await
            .map_err(|e| EggsecError::Network(format!("Failed to read template content: {}", e)))?;

        let template = self.decode_template(template_id, &content)?;
        self.save_to_cache(template_id, &content)?;
        Ok(template)
    }

    fn trusted_verifier(&self) -> Result<Option<&TemplateVerifier>> {
        if !self.verify_downloaded {
            return Ok(None);
        }
        self.verifier
            .as_ref()
            .filter(|verifier| verifier.has_public_key())
            .map(Some)
            .ok_or_else(|| {
                EggsecError::Validation(
                    "Verified marketplace templates require an explicitly configured public key"
                        .to_string(),
                )
            })
    }

    fn decode_template(&self, template_id: &str, content: &str) -> Result<VulnerabilityTemplate> {
        let loader = TemplateLoader::default();
        let template = if let Some(verifier) = self.trusted_verifier()? {
            let signed: SignedTemplate = serde_yaml_neo::from_str(content)
                .or_else(|_| serde_json::from_str(content))
                .map_err(|_| {
                    EggsecError::Validation(
                        "Unsupported or invalid legacy signed template envelope".to_string(),
                    )
                })?;
            let verification = verifier.verify(&signed)?;
            if !verification.valid {
                return Err(EggsecError::Validation(
                    "Marketplace template signature verification failed".to_string(),
                ));
            }
            loader.validate_template(&signed.template)?;
            signed.template
        } else {
            loader.parse_template(content)?
        };
        if template.id != template_id {
            return Err(EggsecError::Validation(
                "Marketplace template ID does not match requested ID".to_string(),
            ));
        }
        Ok(template)
    }

    fn save_to_cache(&self, template_id: &str, content: &str) -> Result<()> {
        validate_template_id(template_id)?;

        std::fs::create_dir_all(&self.local_cache)
            .map_err(|e| EggsecError::Config(format!("Failed to create cache directory: {}", e)))?;

        let cache_path = self.local_cache.join(format!("{}.yaml", template_id));

        std::fs::write(&cache_path, content)
            .map_err(|e| EggsecError::Config(format!("Failed to write cache file: {}", e)))?;

        Ok(())
    }

    pub fn get_cached_template(&self, template_id: &str) -> Result<Option<VulnerabilityTemplate>> {
        validate_template_id(template_id)?;

        let cache_path = self.local_cache.join(format!("{}.yaml", template_id));

        if !cache_path.exists() {
            return Ok(None);
        }

        let content = std::fs::read_to_string(&cache_path)
            .map_err(|e| EggsecError::Config(format!("Failed to read cache file: {}", e)))?;

        self.decode_template(template_id, &content).map(Some)
    }

    pub fn list_cached_templates(&self) -> Result<Vec<PathBuf>> {
        if !self.local_cache.exists() {
            return Ok(Vec::new());
        }

        let entries = std::fs::read_dir(&self.local_cache)
            .map_err(|e| EggsecError::Config(format!("Failed to read cache directory: {}", e)))?;

        let templates: Vec<PathBuf> = entries
            .filter_map(|e| match e {
                Ok(entry) => Some(entry),
                Err(e) => {
                    tracing::debug!("Skipping unreadable cache entry: {:?}", e);
                    None
                }
            })
            .filter(|e| {
                e.path()
                    .extension()
                    .map(|ext| ext == "yaml" || ext == "yml")
                    .unwrap_or(false)
            })
            .map(|e| e.path())
            .collect();

        Ok(templates)
    }

    pub fn clear_cache(&self) -> Result<()> {
        if self.local_cache.exists() {
            std::fs::remove_dir_all(&self.local_cache)
                .map_err(|e| EggsecError::Config(format!("Failed to clear cache: {}", e)))?;
        }
        Ok(())
    }

    pub async fn sync_templates(&self, template_dir: &Path) -> Result<Vec<String>> {
        self.trusted_verifier()?;
        let listing = self.list_templates(1, 100, None).await?;
        let mut synced = Vec::new();

        for marketplace_template in listing.templates {
            if let Ok(Some(_)) = self.get_cached_template(&marketplace_template.id) {
                continue;
            }

            match self.download_template(&marketplace_template.id).await {
                Ok(template) => {
                    if let Err(e) = validate_template_id(&template.id) {
                        tracing::warn!(
                            "Refusing to write template with invalid ID '{}': {}",
                            template.id,
                            e
                        );
                        continue;
                    }
                    let path = template_dir.join(format!("{}.yaml", template.id));
                    let yaml = serde_yaml_neo::to_string(&template).map_err(|e| {
                        EggsecError::Config(format!("Failed to serialize template: {}", e))
                    })?;
                    tokio::fs::write(&path, yaml).await.map_err(|e| {
                        EggsecError::Config(format!("Failed to write template: {}", e))
                    })?;
                    synced.push(marketplace_template.id.clone());
                }
                Err(e) => {
                    tracing::warn!(
                        "Failed to download template {}: {}",
                        marketplace_template.id,
                        e
                    );
                }
            }
        }

        Ok(synced)
    }
}

impl Default for TemplateMarketplace {
    fn default() -> Self {
        crate::install_tls_provider();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            base_url: "https://templates.eggsec.io".to_string(),
            http_client: client,
            local_cache: directories::ProjectDirs::from("com", "eggsec", "eggsec")
                .map(|d| d.cache_dir().join("template_marketplace"))
                .unwrap_or_else(|| PathBuf::from(".template_cache")),
            verifier: None,
            verify_downloaded: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_marketplace_creation() {
        let marketplace = TemplateMarketplace::new("https://templates.example.com");
        assert!(marketplace.is_ok());
    }

    #[test]
    fn test_default_marketplace() {
        let marketplace = TemplateMarketplace::default();
        assert_eq!(marketplace.base_url, "https://templates.eggsec.io");
    }

    #[test]
    fn test_validate_template_id_rejects_traversal() {
        assert!(validate_template_id("..").is_err());
        assert!(validate_template_id("../etc/passwd").is_err());
        assert!(validate_template_id("foo/bar").is_err());
        assert!(validate_template_id("foo\\bar").is_err());
        assert!(validate_template_id("foo\0bar").is_err());
        assert!(validate_template_id("").is_err());
    }

    #[test]
    fn test_validate_template_id_accepts_valid() {
        assert!(validate_template_id("cve-2024-1234").is_ok());
        assert!(validate_template_id("simple_id").is_ok());
    }

    /// A `TempDir` rather than a fixed path under the shared system temp: two
    /// concurrent runs (or a second checkout) would otherwise share one
    /// directory and race on create/remove. The cache path is never actually
    /// written here -- both cases are rejected during validation.
    #[test]
    fn test_get_cached_template_rejects_traversal_id() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let mp = TemplateMarketplace::new("https://templates.example.com")
            .unwrap()
            .with_cache_dir(dir.path().to_path_buf());
        assert!(mp.get_cached_template("../escape").is_err());
        assert!(mp.get_cached_template("ok/../escape").is_err());
    }

    #[test]
    fn test_validate_template_id_rejects_save_traversal() {
        let dir = tempfile::tempdir().expect("create temp dir");
        let _mp = TemplateMarketplace::new("https://templates.example.com")
            .unwrap()
            .with_cache_dir(dir.path().to_path_buf());
        assert!(validate_template_id("../escape").is_err());
    }

    fn signed_fixture() -> (SignedTemplate, String) {
        use crate::scanner::templates::models::TemplateInfo;
        use crate::scanner::templates::verify::{SignerInfo, TemplateSigner};

        let signer = TemplateSigner::from_keypair(
            &[7; 32],
            SignerInfo {
                name: "fixture".to_string(),
                email: None,
                organization: None,
                timestamp: chrono::Utc::now(),
            },
        )
        .unwrap();
        let signed = signer
            .sign(&VulnerabilityTemplate {
                id: "fixture".to_string(),
                info: TemplateInfo {
                    name: "Fixture".to_string(),
                    author: "fixture".to_string(),
                    severity: "info".to_string(),
                    description: String::new(),
                    tags: vec![],
                    references: vec![],
                    remediation: String::new(),
                },
                matchers: vec![],
                requests: vec![],
            })
            .unwrap();
        (signed, signer.public_key_string())
    }

    #[tokio::test]
    async fn verified_download_requires_key_before_connecting() {
        let mp = TemplateMarketplace::new("http://127.0.0.1:0").unwrap();
        let error = mp.download_template("fixture").await.unwrap_err();
        assert!(error
            .to_string()
            .contains("explicitly configured public key"));
        let mp = mp.with_verifier(TemplateVerifier::new());
        let error = mp.download_template("fixture").await.unwrap_err();
        assert!(error
            .to_string()
            .contains("explicitly configured public key"));
    }

    #[tokio::test]
    async fn verified_download_and_cache_require_the_current_trusted_key() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let (signed, public_key) = signed_fixture();
        let body = serde_yaml_neo::to_string(&signed).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let fixture_body = body.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                assert!(head.len() < 4096);
                head.push(stream.read_u8().await.unwrap());
            }
            assert!(head.starts_with(b"GET /api/v1/templates/fixture/download HTTP/1.1\r\n"));
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                fixture_body.len(),
                fixture_body,
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let mut mp = TemplateMarketplace::new(&format!("http://{address}"))
            .unwrap()
            .with_cache_dir(dir.path().to_path_buf())
            .with_verifier(TemplateVerifier::with_public_key(&public_key).unwrap());
        mp.http_client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let downloaded = mp.download_template("fixture").await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(downloaded.id, "fixture");
        assert_eq!(
            std::fs::read_to_string(dir.path().join("fixture.yaml")).unwrap(),
            body
        );
        assert_eq!(
            mp.get_cached_template("fixture").unwrap().unwrap().id,
            "fixture"
        );
        let wrong_key = crate::scanner::templates::verify::TemplateSigner::from_keypair(
            &[8; 32],
            signed.signer_info.clone(),
        )
        .unwrap()
        .public_key_string();
        let mp = mp.with_verifier(TemplateVerifier::with_public_key(&wrong_key).unwrap());
        assert!(mp.get_cached_template("fixture").is_err());
        let mp = mp.with_verifier(TemplateVerifier::with_public_key(&public_key).unwrap());

        let mut tampered = signed.clone();
        tampered.template.info.name = "changed".to_string();
        mp.save_to_cache("fixture", &serde_yaml_neo::to_string(&tampered).unwrap())
            .unwrap();
        assert!(mp.get_cached_template("fixture").is_err());

        let mut future_envelope = serde_json::to_value(&signed).unwrap();
        future_envelope["schema_version"] = serde_json::json!(2);
        mp.save_to_cache("fixture", &future_envelope.to_string())
            .unwrap();
        assert!(mp.get_cached_template("fixture").is_err());

        mp.save_to_cache("different", &body).unwrap();
        assert!(mp.get_cached_template("different").is_err());
    }

    #[test]
    fn explicit_unsigned_cache_policy_never_appears_verified() {
        let (signed, public_key) = signed_fixture();
        let dir = tempfile::tempdir().unwrap();
        let mp = TemplateMarketplace::new("http://127.0.0.1:0")
            .unwrap()
            .with_cache_dir(dir.path().to_path_buf());
        mp.save_to_cache(
            "fixture",
            &serde_yaml_neo::to_string(&signed.template).unwrap(),
        )
        .unwrap();
        assert!(mp.get_cached_template("fixture").is_err());
        let mp = mp.with_verifier(TemplateVerifier::with_public_key(&public_key).unwrap());
        assert!(mp.get_cached_template("fixture").is_err());
        let mp = mp.with_verify_downloaded(false);
        assert_eq!(
            mp.get_cached_template("fixture").unwrap().unwrap().id,
            "fixture"
        );
    }
}

#[cfg(test)]
mod private_qualification {
    use crate::scanner::templates::{
        SignerInfo, TemplateInfo, TemplateMarketplace, TemplateSigner, TemplateVerifier,
        VulnerabilityTemplate,
    };
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn fixture() -> (VulnerabilityTemplate, TemplateSigner) {
        let template = VulnerabilityTemplate {
            id: "fixture".into(),
            info: TemplateInfo {
                name: "Fixture".into(),
                author: "test".into(),
                severity: "info".into(),
                description: String::new(),
                tags: vec![],
                references: vec![],
                remediation: String::new(),
            },
            matchers: vec![],
            requests: vec![],
        };
        let signer = TemplateSigner::from_keypair(
            &[9; 32],
            SignerInfo {
                name: "local test".into(),
                email: None,
                organization: None,
                timestamp: chrono::Utc::now(),
            },
        )
        .unwrap();
        (template, signer)
    }
    async fn fixture_server(body: String) -> (String, tokio::task::JoinHandle<bool>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let Ok(Ok((mut s, _))) =
                tokio::time::timeout(Duration::from_secs(2), listener.accept()).await
            else {
                return false;
            };
            let mut head = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), async {
                while !head.ends_with(b"\r\n\r\n") {
                    assert!(head.len() < 4096);
                    head.push(s.read_u8().await.unwrap());
                }
                assert!(head.starts_with(b"GET /api/v1/templates/fixture/download HTTP/1.1\r\n"));
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                s.write_all(response.as_bytes()).await.unwrap();
            })
            .await
            .unwrap();
            true
        });
        (format!("http://{address}"), task)
    }
    #[tokio::test]
    async fn default_unsigned_is_refused_before_connection() {
        let (template, _) = fixture();
        let dir = tempfile::tempdir().unwrap();
        let (url, task) = fixture_server(serde_yaml_neo::to_string(&template).unwrap()).await;
        let mp = TemplateMarketplace::new(&url)
            .unwrap()
            .with_cache_dir(dir.path().into());
        let result = mp.download_template("fixture").await;
        let contacted = task.await.unwrap();
        assert!(result.is_err(), "unsigned default download accepted");
        assert!(!contacted, "missing key caused network connection");
        assert!(!dir.path().join("fixture.yaml").exists());
    }
    #[tokio::test]
    async fn explicit_unsigned_download_and_cache_remain_available() {
        let (template, _) = fixture();
        let dir = tempfile::tempdir().unwrap();
        let (url, task) = fixture_server(serde_yaml_neo::to_string(&template).unwrap()).await;
        let mp = TemplateMarketplace::new(&url)
            .unwrap()
            .with_cache_dir(dir.path().into())
            .with_verify_downloaded(false);
        assert_eq!(mp.download_template("fixture").await.unwrap().id, "fixture");
        assert!(task.await.unwrap());
        assert_eq!(
            mp.get_cached_template("fixture").unwrap().unwrap().id,
            "fixture"
        );
    }
    #[tokio::test]
    async fn wrong_key_signed_download_is_refused_after_real_request() {
        let (template, signer) = fixture();
        let signed = signer.sign(&template).unwrap();
        let other = TemplateSigner::from_keypair(&[10; 32], signed.signer_info.clone()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let (url, task) = fixture_server(serde_yaml_neo::to_string(&signed).unwrap()).await;
        let mp = TemplateMarketplace::new(&url)
            .unwrap()
            .with_cache_dir(dir.path().into())
            .with_verifier(TemplateVerifier::with_public_key(&other.public_key_string()).unwrap());
        let error = mp.download_template("fixture").await.unwrap_err();
        assert!(error.to_string().contains("signature verification failed"));
        assert!(task.await.unwrap());
        assert!(!dir.path().join("fixture.yaml").exists());
    }
    #[test]
    fn invalid_public_key_is_rejected() {
        assert!(TemplateVerifier::with_public_key("invalid key").is_err());
    }
}
