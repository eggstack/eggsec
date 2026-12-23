//! Recon outbound HTTP via [`eggsec_transport::HttpTransport`] + [`EggfetchTransport`].
//!
//! Replaces direct `reqwest` in recon modules (except `ssl` / `ssl_audit`, which
//! depend on reqwest TLS peer-certificate extensions).

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use std::collections::HashMap;

use bytes::Bytes;
use eggsec_transport::{
    HttpTransport, Method, NetworkAuthority, RedirectPolicy, RequestBody, ScopedHttpRequest,
    ScopedHttpResponse, SystemTransportResolver, TimeoutPolicy, TlsPolicy, TransportError,
    TransportHints,
};
use eggsec_transport_eggfetch::EggfetchTransport;
use http::{HeaderMap, StatusCode};
use url::Url;

use crate::config::Scope;
use crate::constants;
use crate::error::{EggsecError, Result};
use crate::policy_bridge::OwnedScopeAuthority;

tokio::task_local! {
    static RECON_HTTP: Arc<Client>;
}

/// Scope-aware HTTP client for recon (Eggfetch backend).
#[derive(Clone)]
pub struct Client {
    inner: Arc<ClientInner>,
}

struct ClientInner {
    transport: Arc<EggfetchTransport>,
    authority: Arc<dyn NetworkAuthority>,
    timeout: Duration,
    tls: TlsPolicy,
    redirect: RedirectPolicy,
    user_agent: Option<String>,
}

/// Re-export for callers matching on content types.
pub use http::header;

impl Client {
    fn new(
        authority: Arc<dyn NetworkAuthority>,
        timeout: Duration,
        tls: TlsPolicy,
        redirect: RedirectPolicy,
        user_agent: Option<String>,
    ) -> Self {
        let transport = Arc::new(EggfetchTransport::new(Arc::new(SystemTransportResolver)));
        Self {
            inner: Arc::new(ClientInner {
                transport,
                authority,
                timeout,
                tls,
                redirect,
                user_agent,
            }),
        }
    }

    pub fn get(&self, url: impl AsRef<str>) -> RequestBuilder {
        RequestBuilder::new(self.clone(), Method::GET, url.as_ref().to_string())
    }

    pub fn post(&self, url: impl AsRef<str>) -> RequestBuilder {
        RequestBuilder::new(self.clone(), Method::POST, url.as_ref().to_string())
    }

    pub fn put(&self, url: impl AsRef<str>) -> RequestBuilder {
        RequestBuilder::new(self.clone(), Method::PUT, url.as_ref().to_string())
    }

    pub fn request(&self, method: Method, url: impl AsRef<str>) -> RequestBuilder {
        RequestBuilder::new(self.clone(), method, url.as_ref().to_string())
    }
}

pub struct RequestBuilder {
    client: Client,
    method: Method,
    url: String,
    headers: Vec<(String, String)>,
    body: RequestBody,
    timeout: Option<Duration>,
}

impl RequestBuilder {
    fn new(client: Client, method: Method, url: String) -> Self {
        Self {
            client,
            method,
            url,
            headers: Vec::new(),
            body: RequestBody::Empty,
            timeout: None,
        }
    }

    pub fn timeout(mut self, duration: Duration) -> Self {
        self.timeout = Some(duration);
        self
    }

    pub fn header(mut self, name: impl AsRef<str>, value: impl AsRef<str>) -> Self {
        self.headers
            .push((name.as_ref().to_string(), value.as_ref().to_string()));
        self
    }

    pub fn basic_auth(
        mut self,
        username: impl AsRef<str>,
        password: Option<impl AsRef<str>>,
    ) -> Self {
        use base64::Engine;
        let user = username.as_ref();
        let pass = password.as_ref().map(|p| p.as_ref()).unwrap_or("");
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        self.headers
            .push(("Authorization".to_string(), format!("Basic {token}")));
        self
    }

    pub fn body(mut self, bytes: impl Into<Bytes>) -> Self {
        self.body = RequestBody::from_bytes(bytes.into());
        self
    }

    pub fn json<T: serde::Serialize>(mut self, value: &T) -> Result<Self> {
        let bytes = serde_json::to_vec(value).map_err(EggsecError::from)?;
        self.body = RequestBody::from_bytes(Bytes::from(bytes));
        if !self
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        {
            self.headers
                .push(("Content-Type".to_string(), "application/json".to_string()));
        }
        Ok(self)
    }

    pub async fn send(self) -> Result<Response> {
        let RequestBuilder {
            client,
            method,
            url,
            headers,
            body,
            timeout,
        } = self;
        client.inner.execute(method, url, headers, body, timeout).await
    }
}

pub struct Response {
    inner: ScopedHttpResponse,
}

impl Response {
    pub fn status(&self) -> StatusCode {
        self.inner.status
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.inner.headers
    }

    pub fn url(&self) -> &Url {
        &self.inner.final_url
    }

    pub async fn text(self) -> Result<String> {
        Ok(self.inner.text_lossy())
    }

    pub async fn bytes(self) -> Result<Bytes> {
        Ok(self.inner.body)
    }

    pub async fn json<T: serde::de::DeserializeOwned>(self) -> Result<T> {
        serde_json::from_slice(&self.inner.body).map_err(EggsecError::from)
    }
}

impl ClientInner {
    async fn execute(
        &self,
        method: Method,
        url: String,
        headers: Vec<(String, String)>,
        body: RequestBody,
        request_timeout: Option<Duration>,
    ) -> Result<Response> {
        let url = Url::parse(&url)
            .map_err(|e| EggsecError::InvalidTarget(format!("invalid recon URL: {e}")))?;
        let timeout_secs = request_timeout
            .unwrap_or(self.timeout)
            .as_secs()
            .max(1);
        let mut req = ScopedHttpRequest::new(method, url).map_err(transport_error)?;
        let header_map: HashMap<String, String> = headers.into_iter().collect();
        req = req.with_headers(&header_map).map_err(transport_error)?;
        if let Some(ua) = &self.user_agent {
            req = req.with_header("User-Agent", ua).map_err(transport_error)?;
        }
        req = req
            .with_body(body)
            .with_timeout(
                TimeoutPolicy::with_request_timeout(timeout_secs).with_connect_timeout(10),
            )
            .with_redirect(self.redirect)
            .with_tls(self.tls.clone())
            .with_hints(TransportHints {
                user_agent: self.user_agent.clone(),
                tcp_nodelay: true,
            });
        let resp = self
            .transport
            .execute(self.authority.as_ref(), req)
            .await
            .map_err(transport_error)?;
        Ok(Response { inner: resp })
    }
}

fn transport_error(e: TransportError) -> EggsecError {
    EggsecError::Network(e.to_string())
}

fn default_authority() -> Arc<dyn NetworkAuthority> {
    Arc::new(OwnedScopeAuthority::new(Scope::default()))
}

fn resolve_client() -> Result<Arc<Client>> {
    if let Ok(client) = RECON_HTTP.try_with(|c| c.clone()) {
        return Ok(client);
    }
    Ok(Arc::new(Client::new(
        default_authority(),
        Duration::from_secs(30),
        TlsPolicy::verified(),
        same_host_redirect_policy(),
        None,
    )))
}

pub fn same_host_redirect_policy() -> RedirectPolicy {
    RedirectPolicy::SameHostOnly {
        max_redirects: constants::http::DEFAULT_MAX_REDIRECTS as u8,
    }
}

pub fn create_http_client(timeout_secs: u64) -> Result<Client> {
    let arc = resolve_client()?;
    if RECON_HTTP.try_with(|_| ()).is_ok() {
        return Ok((*arc).clone());
    }
    Ok(Client::new(
        default_authority(),
        Duration::from_secs(timeout_secs),
        TlsPolicy::verified(),
        same_host_redirect_policy(),
        None,
    ))
}

pub fn create_insecure_http_client(timeout_secs: u64) -> Result<Client> {
    tracing::warn!(
        "recon HTTP client with disabled TLS verification (scoped transport); isolated testing only"
    );
    let arc = resolve_client()?;
    if RECON_HTTP.try_with(|_| ()).is_ok() {
        return Ok((*arc).clone());
    }
    Ok(Client::new(
        default_authority(),
        Duration::from_secs(timeout_secs),
        TlsPolicy::insecure(),
        same_host_redirect_policy(),
        None,
    ))
}

pub struct HttpClientOptions {
    pub user_agent: Option<String>,
    pub same_host_redirects: Option<u8>,
}

pub fn create_http_client_with_options<F>(timeout_secs: u64, builder_fn: F) -> Result<Client>
where
    F: FnOnce(HttpClientOptions) -> HttpClientOptions,
{
    let mut opts = HttpClientOptions {
        user_agent: None,
        same_host_redirects: None,
    };
    opts = builder_fn(opts);
    let redirect = match opts.same_host_redirects {
        Some(max) => RedirectPolicy::SameHostOnly { max_redirects: max },
        None => same_host_redirect_policy(),
    };
    Ok(Client::new(
        default_authority(),
        Duration::from_secs(timeout_secs),
        TlsPolicy::verified(),
        redirect,
        opts.user_agent,
    ))
}

pub fn create_insecure_client_with_options<F>(timeout_secs: u64, builder_fn: F) -> Result<Client>
where
    F: FnOnce(HttpClientOptions) -> HttpClientOptions,
{
    let mut opts = HttpClientOptions {
        user_agent: None,
        same_host_redirects: None,
    };
    opts = builder_fn(opts);
    let redirect = match opts.same_host_redirects {
        Some(max) => RedirectPolicy::SameHostOnly { max_redirects: max },
        None => same_host_redirect_policy(),
    };
    tracing::warn!("recon insecure HTTP client options applied on scoped transport");
    Ok(Client::new(
        default_authority(),
        Duration::from_secs(timeout_secs),
        TlsPolicy::insecure(),
        redirect,
        opts.user_agent,
    ))
}

/// Install a shared recon HTTP client for nested async recon work (e.g. `tokio::join!`).
pub async fn with_shared_client<F, T>(client: Arc<Client>, f: F) -> T
where
    F: Future<Output = T>,
{
    RECON_HTTP.scope(client, f).await
}

/// Build the default scoped client for a full recon run.
/// Blocking JSON GET for sync recon helpers (e.g. ASN RDAP).
pub fn blocking_get_json(
    url: &str,
    timeout_secs: u64,
) -> std::result::Result<serde_json::Value, Box<dyn std::error::Error + Send + Sync>> {
    let client = create_http_client(timeout_secs)?;
    let url = url.to_string();
    tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current().block_on(async move {
            let resp = client
                .get(&url)
                .header("Accept", "application/json")
                .send()
                .await?;
            if !resp.status().is_success() {
                return Err(format!("HTTP {}", resp.status()).into());
            }
            let json: serde_json::Value = resp.json().await?;
            Ok(json)
        })
    })
}

pub fn shared_client_for_recon(timeout_secs: u64) -> Arc<Client> {
    Arc::new(
        create_insecure_http_client(timeout_secs).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "recon shared HTTP client build failed; using defaults");
            Client::new(
                default_authority(),
                Duration::from_secs(timeout_secs.max(30)),
                TlsPolicy::insecure(),
                same_host_redirect_policy(),
                None,
            )
        }),
    )
}
