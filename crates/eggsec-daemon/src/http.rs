use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use futures::stream::Stream;
use tokio_util::sync::CancellationToken;

use crate::host::DaemonHost;
use crate::protocol::{
    ClientCommand, DaemonRequestContext, ErrorCode, ServerMessage, TransportKind,
};

/// HTTP header carrying the caller-declared client id.
pub const CLIENT_ID_HEADER: &str = "x-eggsec-client-id";

pub struct HttpConfig {
    pub bind_addr: String,
    /// When true, every request must carry a non-empty `X-Eggsec-Client-Id`
    /// header; otherwise the daemon rejects the request with HTTP 401
    /// before the command is dispatched.
    pub require_auth: bool,
    pub allow_public_bind: bool,
    /// Optional directory of built web UI static assets (e.g. `web-ui/dist`).
    /// Served under `/ui/` on the same loopback listener as the API.
    pub static_ui_dir: Option<PathBuf>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:9876".into(),
            require_auth: false,
            allow_public_bind: false,
            static_ui_dir: None,
        }
    }
}

/// Build the API router (shared by production server and tests).
pub(crate) fn api_router(state: Arc<HttpState>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/capabilities", get(capabilities))
        .route("/clients/declare", post(declare_client))
        .route("/sessions", get(list_sessions).post(create_session))
        .route("/sessions/{session_id}/snapshot", get(get_snapshot))
        .route("/sessions/{session_id}/tasks", post(submit_task))
        .route(
            "/sessions/{session_id}/tasks/{task_id}/cancel",
            post(cancel_task),
        )
        .route(
            "/sessions/{session_id}/tasks/{task_id}",
            get(get_task_result),
        )
        .route("/sessions/{session_id}/cancel-active", post(cancel_active))
        .route("/sessions/{session_id}/events", get(subscribe_events))
        .route(
            "/sessions/{session_id}/policy/approve",
            post(approve_policy),
        )
        .route("/sessions/{session_id}", delete(close_session))
        .route("/sessions/persisted", get(list_persisted_sessions))
        .route(
            "/sessions/persisted/{session_id}",
            get(get_persisted_snapshot),
        )
        .with_state(state)
}

#[cfg(feature = "http-api")]
fn loopback_cors_layer() -> tower_http::cors::CorsLayer {
    use tower_http::cors::{AllowHeaders, AllowMethods, AllowOrigin, CorsLayer};

    CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(|origin, _| {
            origin
                .to_str()
                .ok()
                .is_some_and(|s| s.starts_with("http://127.0.0.1:") || s.starts_with("http://localhost:"))
        }))
        .allow_methods(AllowMethods::any())
        .allow_headers(AllowHeaders::any())
}

#[cfg(feature = "http-api")]
fn app_router(state: Arc<HttpState>, static_ui_dir: Option<PathBuf>) -> Router {
    use tower_http::services::{ServeDir, ServeFile};

    let api = api_router(state);
    let Some(dir) = static_ui_dir.filter(|p| p.is_dir()) else {
        return api.layer(loopback_cors_layer());
    };

    tracing::info!(path = %dir.display(), "Serving web UI static assets at /ui/");
    let ui = Router::new()
        .nest_service(
            "/ui",
            ServeDir::new(dir.clone())
                .not_found_service(ServeFile::new(dir.join("index.html"))),
        )
        .layer(loopback_cors_layer());

    Router::new().merge(api).merge(ui)
}

struct HttpState {
    host: Arc<DaemonHost>,
    require_auth: bool,
}

/// Per-request client identity derived from the `X-Eggsec-Client-Id` header.
///
/// `client_id` is `None` when the header is absent; per the daemon protocol
/// this is only acceptable for unauthenticated sub-commands (e.g.
/// `DeclareClient`, `Health`, `Capabilities`) on hosts that have not enabled
/// `require_auth`.
#[derive(Clone)]
struct AuthenticatedClientId(Option<eggsec_runtime::ClientId>);

impl<S> FromRequestParts<S> for AuthenticatedClientId
where
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let value = parts
            .headers
            .get(CLIENT_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string());
        let parsed = value.and_then(|raw| match raw.parse::<eggsec_runtime::ClientId>() {
            Ok(id) => Some(id),
            Err(_) => None,
        });
        Ok(Self(parsed))
    }
}

fn make_ctx(client_id: Option<eggsec_runtime::ClientId>) -> DaemonRequestContext {
    DaemonRequestContext {
        client_id,
        peer: None,
        transport: TransportKind::LoopbackHttp,
    }
}

fn auth_required_response() -> Response {
    error_response(
        StatusCode::UNAUTHORIZED,
        ErrorCode::InvalidRequest,
        format!(
            "authentication required: missing or invalid '{}' header",
            CLIENT_ID_HEADER
        ),
    )
}

/// Reject the request when `require_auth` is enabled and no caller identity
/// was presented. Returns `Ok(())` for callers that may proceed.
fn enforce_auth(state: &HttpState, auth: &AuthenticatedClientId) -> Result<(), Response> {
    if state.require_auth && auth.0.is_none() {
        Err(auth_required_response())
    } else {
        Ok(())
    }
}

fn error_response(status: StatusCode, code: ErrorCode, message: String) -> Response {
    (
        status,
        Json(serde_json::json!({"code": code, "message": message})),
    )
        .into_response()
}

/// Serialize a `ServerMessage` for an HTTP response.
///
/// Falls back to a 500 response instead of panicking when serialization
/// fails, so one malformed message cannot cascade into handler-wide panics.
fn json_response(msg: &ServerMessage) -> Response {
    match serde_json::to_value(msg) {
        Ok(value) => Json(value).into_response(),
        Err(error) => {
            tracing::warn!(?error, "failed to serialize daemon response");
            error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                ErrorCode::Internal,
                "response serialization failed".to_string(),
            )
        }
    }
}

async fn health(State(state): State<Arc<HttpState>>) -> Response {
    let cmd = ClientCommand::Health {
        request_id: uuid::Uuid::new_v4().to_string(),
    };
    let resp = state.host.handle_command(cmd, make_ctx(None)).await;
    json_response(&resp)
}

async fn capabilities(State(state): State<Arc<HttpState>>) -> Response {
    let cmd = ClientCommand::Capabilities {
        request_id: uuid::Uuid::new_v4().to_string(),
    };
    let resp = state.host.handle_command(cmd, make_ctx(None)).await;
    json_response(&resp)
}

async fn declare_client(
    State(state): State<Arc<HttpState>>,
    headers: HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Response {
    if state.require_auth {
        let presented = headers
            .get(CLIENT_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if !presented {
            return auth_required_response();
        }
    }
    let kind = match body
        .get("kind")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
    {
        Some(k) => k,
        None => {
            return error_response(
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidRequest,
                "missing or invalid 'kind' field".into(),
            );
        }
    };
    let label = body.get("label").and_then(|v| v.as_str()).map(String::from);
    let cmd = ClientCommand::DeclareClient {
        request_id: uuid::Uuid::new_v4().to_string(),
        kind,
        label,
    };
    let resp = state.host.handle_command(cmd, make_ctx(None)).await;
    json_response(&resp)
}

async fn list_sessions(
    State(state): State<Arc<HttpState>>,
    auth: AuthenticatedClientId,
) -> Response {
    if let Err(resp) = enforce_auth(&state, &auth) {
        return resp;
    }
    let cmd = ClientCommand::ListSessions {
        request_id: uuid::Uuid::new_v4().to_string(),
    };
    let resp = state.host.handle_command(cmd, make_ctx(auth.0)).await;
    json_response(&resp)
}

async fn create_session(
    State(state): State<Arc<HttpState>>,
    auth: AuthenticatedClientId,
    Json(body): Json<serde_json::Value>,
) -> Response {
    if let Err(resp) = enforce_auth(&state, &auth) {
        return resp;
    }
    let surface = body
        .get("surface")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or(eggsec_runtime::RuntimeSurface::Unknown);
    let scope = body
        .get("scope")
        .and_then(|v| serde_json::from_value(v.clone()).ok());
    let labels = body
        .get("labels")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let cmd = ClientCommand::CreateSession {
        request_id: uuid::Uuid::new_v4().to_string(),
        surface,
        scope,
        labels,
    };
    let resp = state.host.handle_command(cmd, make_ctx(auth.0)).await;
    json_response(&resp)
}

async fn get_snapshot(
    State(state): State<Arc<HttpState>>,
    auth: AuthenticatedClientId,
    Path(session_id): Path<String>,
) -> Response {
    if let Err(resp) = enforce_auth(&state, &auth) {
        return resp;
    }
    let session_id = match session_id.parse() {
        Ok(id) => id,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidRequest,
                "invalid session_id".into(),
            );
        }
    };
    let cmd = ClientCommand::GetSnapshot {
        request_id: uuid::Uuid::new_v4().to_string(),
        session_id,
    };
    let resp = state.host.handle_command(cmd, make_ctx(auth.0)).await;
    json_response(&resp)
}

async fn submit_task(
    State(state): State<Arc<HttpState>>,
    auth: AuthenticatedClientId,
    Path(session_id): Path<String>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    if let Err(resp) = enforce_auth(&state, &auth) {
        return resp;
    }
    let session_id = match session_id.parse() {
        Ok(id) => id,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidRequest,
                "invalid session_id".into(),
            );
        }
    };
    let request = match body
        .get("request")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
    {
        Some(r) => r,
        None => {
            return error_response(
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidRequest,
                "missing or invalid 'request' field".into(),
            );
        }
    };
    let cmd = ClientCommand::SubmitTask {
        request_id: uuid::Uuid::new_v4().to_string(),
        session_id,
        request,
    };
    let resp = state.host.handle_command(cmd, make_ctx(auth.0)).await;
    json_response(&resp)
}

async fn get_task_result(
    State(state): State<Arc<HttpState>>,
    auth: AuthenticatedClientId,
    Path((session_id, task_id)): Path<(String, String)>,
) -> Response {
    if let Err(resp) = enforce_auth(&state, &auth) {
        return resp;
    }
    let session_id = match session_id.parse() {
        Ok(id) => id,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidRequest,
                "invalid session_id".into(),
            );
        }
    };
    let task_id = match task_id.parse() {
        Ok(id) => id,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidRequest,
                "invalid task_id".into(),
            );
        }
    };
    let cmd = ClientCommand::GetTaskResult {
        request_id: uuid::Uuid::new_v4().to_string(),
        session_id,
        task_id,
    };
    let resp = state.host.handle_command(cmd, make_ctx(auth.0)).await;
    json_response(&resp)
}

async fn cancel_task(
    State(state): State<Arc<HttpState>>,
    auth: AuthenticatedClientId,
    Path((session_id, task_id)): Path<(String, String)>,
) -> Response {
    if let Err(resp) = enforce_auth(&state, &auth) {
        return resp;
    }
    let session_id = match session_id.parse() {
        Ok(id) => id,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidRequest,
                "invalid session_id".into(),
            );
        }
    };
    let task_id = match task_id.parse() {
        Ok(id) => id,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidRequest,
                "invalid task_id".into(),
            );
        }
    };
    let cmd = ClientCommand::CancelTask {
        request_id: uuid::Uuid::new_v4().to_string(),
        session_id,
        task_id,
    };
    let resp = state.host.handle_command(cmd, make_ctx(auth.0)).await;
    json_response(&resp)
}

async fn cancel_active(
    State(state): State<Arc<HttpState>>,
    auth: AuthenticatedClientId,
    Path(session_id): Path<String>,
) -> Response {
    if let Err(resp) = enforce_auth(&state, &auth) {
        return resp;
    }
    let session_id = match session_id.parse() {
        Ok(id) => id,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidRequest,
                "invalid session_id".into(),
            );
        }
    };
    let cmd = ClientCommand::CancelActive {
        request_id: uuid::Uuid::new_v4().to_string(),
        session_id,
    };
    let resp = state.host.handle_command(cmd, make_ctx(auth.0)).await;
    json_response(&resp)
}

async fn subscribe_events(
    State(state): State<Arc<HttpState>>,
    auth: AuthenticatedClientId,
    Path(session_id): Path<String>,
) -> Result<Sse<impl Stream<Item = Result<Event, std::convert::Infallible>>>, Response> {
    if let Err(resp) = enforce_auth(&state, &auth) {
        return Err(resp);
    }
    let session_id: eggsec_runtime::SessionId = session_id.parse().map_err(|_| {
        error_response(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidRequest,
            "invalid session_id".into(),
        )
    })?;

    // Mirror the Unix-socket path: require a declared client and enforce the
    // host-level session access/role check before streaming any events.
    if let Err((code, message)) = state
        .host
        .check_event_stream_access(session_id, &make_ctx(auth.0))
        .await
    {
        return Err(error_response(StatusCode::OK, code, message));
    }

    if state.host.runtime().snapshot(session_id).await.is_err() {
        return Err(error_response(
            StatusCode::OK,
            ErrorCode::SessionNotFound,
            "session not found".into(),
        ));
    }

    let mut receiver = state.host.runtime().subscribe().await;
    let sid = session_id;

    let event_stream = async_stream::stream! {
        while let Some(event) = receiver.recv().await {
            let event_session_id = crate::server::event_session_id(&event);
            if event_session_id == Some(&sid) {
                let msg = ServerMessage::RuntimeEvent {
                    session_id: sid,
                    event,
                };
                let data = match serde_json::to_string(&msg) {
                    Ok(data) => data,
                    Err(error) => {
                        tracing::warn!(?error, "failed to serialize SSE runtime event");
                        continue;
                    }
                };
                yield Ok(Event::default().data(data));
            }
        }
    };

    Ok(Sse::new(event_stream).keep_alive(KeepAlive::default()))
}

async fn approve_policy(
    State(state): State<Arc<HttpState>>,
    auth: AuthenticatedClientId,
    Path((session_id, task_id)): Path<(String, String)>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    if let Err(resp) = enforce_auth(&state, &auth) {
        return resp;
    }
    let session_id = match session_id.parse() {
        Ok(id) => id,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidRequest,
                "invalid session_id".into(),
            );
        }
    };
    let task_id = match task_id.parse() {
        Ok(id) => id,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidRequest,
                "invalid task_id".into(),
            );
        }
    };
    let approved = body
        .get("approved")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let reason = body
        .get("reason")
        .and_then(|v| v.as_str())
        .map(String::from);
    let cmd = ClientCommand::ApprovePolicy {
        request_id: uuid::Uuid::new_v4().to_string(),
        session_id,
        task_id,
        approved,
        reason,
    };
    let resp = state.host.handle_command(cmd, make_ctx(auth.0)).await;
    json_response(&resp)
}

async fn close_session(
    State(state): State<Arc<HttpState>>,
    auth: AuthenticatedClientId,
    Path(session_id): Path<String>,
) -> Response {
    if let Err(resp) = enforce_auth(&state, &auth) {
        return resp;
    }
    let session_id = match session_id.parse() {
        Ok(id) => id,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidRequest,
                "invalid session_id".into(),
            );
        }
    };
    let cmd = ClientCommand::CloseSession {
        request_id: uuid::Uuid::new_v4().to_string(),
        session_id,
    };
    let resp = state.host.handle_command(cmd, make_ctx(auth.0)).await;
    json_response(&resp)
}

async fn list_persisted_sessions(
    State(state): State<Arc<HttpState>>,
    auth: AuthenticatedClientId,
) -> Response {
    if let Err(resp) = enforce_auth(&state, &auth) {
        return resp;
    }
    let cmd = ClientCommand::ListPersistedSessions {
        request_id: uuid::Uuid::new_v4().to_string(),
    };
    let resp = state.host.handle_command(cmd, make_ctx(auth.0)).await;
    json_response(&resp)
}

async fn get_persisted_snapshot(
    State(state): State<Arc<HttpState>>,
    auth: AuthenticatedClientId,
    Path(session_id): Path<String>,
) -> Response {
    if let Err(resp) = enforce_auth(&state, &auth) {
        return resp;
    }
    let session_id = match session_id.parse() {
        Ok(id) => id,
        Err(_) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                ErrorCode::InvalidRequest,
                "invalid session_id".into(),
            );
        }
    };
    let cmd = ClientCommand::GetPersistedSnapshot {
        request_id: uuid::Uuid::new_v4().to_string(),
        session_id,
    };
    let resp = state.host.handle_command(cmd, make_ctx(auth.0)).await;
    json_response(&resp)
}

fn validate_bind_addr(addr: &SocketAddr, allow_public: bool) -> Result<(), String> {
    if !addr.ip().is_loopback() && !allow_public {
        return Err(format!(
            "refusing to bind to non-loopback address {}; \
             set allow_public_bind = true to override",
            addr
        ));
    }
    Ok(())
}

pub async fn run_http_server(
    host: Arc<DaemonHost>,
    config: HttpConfig,
    shutdown: CancellationToken,
) -> Result<(), crate::error::DaemonError> {
    let addr: SocketAddr = config
        .bind_addr
        .parse()
        .map_err(|e| crate::error::DaemonError::Protocol(format!("invalid bind address: {}", e)))?;

    validate_bind_addr(&addr, config.allow_public_bind).map_err(|e| {
        tracing::warn!("{}", e);
        crate::error::DaemonError::Protocol(e)
    })?;

    if addr.ip().is_loopback() {
        tracing::info!("HTTP API listening on {}", addr);
    } else {
        tracing::warn!(
            "HTTP API binding to non-loopback address {} — ensure network access is intentional",
            addr
        );
    }

    let state = Arc::new(HttpState {
        host,
        require_auth: config.require_auth,
    });

    let app = app_router(
        state,
        config.static_ui_dir.clone(),
    );

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| crate::error::DaemonError::Protocol(format!("failed to bind: {}", e)))?;

    // Leaked intentionally: axum's graceful shutdown future requires 'static
    // and the token lives for the remainder of the process. One leak per HTTP
    // server start; run_http_server is called at most once per daemon.
    let shutdown_static: &'static CancellationToken = Box::leak(Box::new(shutdown));

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_static.cancelled())
        .await
        .map_err(|e| crate::error::DaemonError::Protocol(format!("server error: {}", e)))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DaemonConfig;
    use crate::host::DaemonHost;
    use crate::store::NoopStore;
    use eggsec_runtime::{
        CancellationToken, RuntimeEventSink, RuntimeTaskExecutor, TaskId, TaskOutcome,
    };
    use std::future::Future;
    use std::pin::Pin;

    struct TestExecutor;

    impl RuntimeTaskExecutor for TestExecutor {
        fn execute(
            &self,
            _task_id: TaskId,
            _request: eggsec_runtime::RunRequest,
            _context: eggsec_runtime::RuntimeExecutionContext,
            _sink: RuntimeEventSink,
            _cancel: CancellationToken,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<TaskOutcome, eggsec_runtime::RuntimeError>>
                    + Send
                    + 'static,
            >,
        > {
            Box::pin(async { Ok(TaskOutcome::Text("test-result".into())) })
        }
    }

    async fn start_server() -> (String, CancellationToken) {
        // reqwest's dev-dependency uses `rustls-no-provider`; install the
        // ring provider once per test process before any client is built.
        static CRYPTO_PROVIDER: std::sync::Once = std::sync::Once::new();
        CRYPTO_PROVIDER.call_once(|| {
            if rustls::crypto::ring::default_provider()
                .install_default()
                .is_err()
            {
                tracing::debug!("rustls crypto provider already installed");
            }
        });

        let config = DaemonConfig::default();
        let host = Arc::new(DaemonHost::new(
            config,
            TestExecutor,
            crate::store::noop_store(),
        ));
        let shutdown = CancellationToken::new();

        let host_clone = host.clone();
        let shutdown_static: &'static CancellationToken = Box::leak(Box::new(shutdown.clone()));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bind_addr = addr.to_string();

        tokio::spawn(async move {
            let state = Arc::new(HttpState {
                host: host_clone,
                require_auth: false,
            });
            let app = super::app_router(state, None);

            axum::serve(listener, app)
                .with_graceful_shutdown(shutdown_static.cancelled())
                .await
                .unwrap();
        });

        (bind_addr, shutdown)
    }

    #[tokio::test]
    async fn http_health() {
        let (addr, shutdown) = start_server().await;
        let resp = reqwest::get(format!("http://{}/health", addr))
            .await
            .unwrap();
        assert!(resp.status().is_success());
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["type"], "Health");
        assert_eq!(body["status"], "ok");
        shutdown.cancel();
    }

    #[tokio::test]
    async fn http_capabilities() {
        let (addr, shutdown) = start_server().await;
        let resp = reqwest::get(format!("http://{}/capabilities", addr))
            .await
            .unwrap();
        assert!(resp.status().is_success());
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["type"], "Capabilities");
        assert!(body["capabilities"]["runtime"]["task_kinds"].is_array());
        shutdown.cancel();
    }

    async fn declare_client_id(addr: &str, label: &str) -> String {
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("http://{}/clients/declare", addr))
            .json(&serde_json::json!({"kind": {"type": "Tui"}, "label": label}))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["type"], "ClientDeclared");
        body["client_id"].as_str().unwrap().to_string()
    }

    fn auth_header(client_id: &str) -> (reqwest::header::HeaderName, reqwest::header::HeaderValue) {
        (
            reqwest::header::HeaderName::from_static(CLIENT_ID_HEADER),
            reqwest::header::HeaderValue::from_str(client_id).unwrap(),
        )
    }

    #[tokio::test]
    async fn http_declare_client() {
        let (addr, shutdown) = start_server().await;
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("http://{}/clients/declare", addr))
            .json(&serde_json::json!({"kind": {"type": "Tui"}, "label": "test"}))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["type"], "ClientDeclared");
        assert!(body["client_id"].is_string());
        shutdown.cancel();
    }

    #[tokio::test]
    async fn http_create_and_list_sessions() {
        let (addr, shutdown) = start_server().await;
        let client_id = declare_client_id(&addr, "test").await;
        let (name, value) = auth_header(&client_id);
        let client = reqwest::Client::new();

        let resp = client
            .post(format!("http://{}/sessions", addr))
            .header(name.clone(), value.clone())
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["type"], "SessionCreated");
        let session_id = body["session_id"].as_str().unwrap();

        let resp = client
            .get(format!("http://{}/sessions", addr))
            .header(name, value)
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["type"], "Sessions");
        let sessions = body["sessions"].as_array().unwrap();
        assert!(sessions.iter().any(|s| s["session_id"] == session_id));
        shutdown.cancel();
    }

    #[tokio::test]
    async fn http_get_snapshot() {
        let (addr, shutdown) = start_server().await;
        let client_id = declare_client_id(&addr, "test").await;
        let (name, value) = auth_header(&client_id);
        let client = reqwest::Client::new();

        let resp = client
            .post(format!("http://{}/sessions", addr))
            .header(name.clone(), value.clone())
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = resp.json().await.unwrap();
        let session_id = body["session_id"].as_str().unwrap();

        let resp = client
            .get(format!("http://{}/sessions/{}/snapshot", addr, session_id))
            .header(name, value)
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["type"], "Snapshot");
        assert_eq!(body["snapshot"]["session_id"], session_id);
        shutdown.cancel();
    }

    #[tokio::test]
    async fn http_close_session() {
        let (addr, shutdown) = start_server().await;
        let client_id = declare_client_id(&addr, "test").await;
        let (name, value) = auth_header(&client_id);
        let client = reqwest::Client::new();

        let resp = client
            .post(format!("http://{}/sessions", addr))
            .header(name.clone(), value.clone())
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = resp.json().await.unwrap();
        let session_id = body["session_id"].as_str().unwrap();

        let resp = client
            .delete(format!("http://{}/sessions/{}", addr, session_id))
            .header(name, value)
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["type"], "SessionClosed");
        shutdown.cancel();
    }

    #[tokio::test]
    async fn http_session_not_found() {
        let (addr, shutdown) = start_server().await;
        let client_id = declare_client_id(&addr, "test").await;
        let (name, value) = auth_header(&client_id);
        let client = reqwest::Client::new();

        let fake_id = eggsec_runtime::SessionId::new();
        let resp = client
            .get(format!("http://{}/sessions/{}/snapshot", addr, fake_id))
            .header(name, value)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["type"], "Error");
        assert_eq!(body["code"]["type"], "SessionNotFound");
        shutdown.cancel();
    }

    #[tokio::test]
    async fn http_invalid_session_id() {
        let (addr, shutdown) = start_server().await;
        let resp = reqwest::get(format!("http://{}/sessions/not-a-uuid/snapshot", addr))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        shutdown.cancel();
    }

    #[tokio::test]
    async fn validate_bind_addr_loopback() {
        let addr: SocketAddr = "127.0.0.1:9876".parse().unwrap();
        assert!(validate_bind_addr(&addr, false).is_ok());
    }

    #[tokio::test]
    async fn validate_bind_addr_public_denied() {
        let addr: SocketAddr = "0.0.0.0:9876".parse().unwrap();
        assert!(validate_bind_addr(&addr, false).is_err());
    }

    #[tokio::test]
    async fn validate_bind_addr_public_allowed() {
        let addr: SocketAddr = "0.0.0.0:9876".parse().unwrap();
        assert!(validate_bind_addr(&addr, true).is_ok());
    }

    #[tokio::test]
    async fn http_default_config() {
        let config = HttpConfig::default();
        assert_eq!(config.bind_addr, "127.0.0.1:9876");
        assert!(!config.require_auth);
        assert!(!config.allow_public_bind);
    }

    #[tokio::test]
    async fn http_submit_task() {
        let (addr, shutdown) = start_server().await;
        let client_id = declare_client_id(&addr, "test").await;
        let (name, value) = auth_header(&client_id);
        let client = reqwest::Client::new();

        let resp = client
            .post(format!("http://{}/sessions", addr))
            .header(name.clone(), value.clone())
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = resp.json().await.unwrap();
        let session_id = body["session_id"].as_str().unwrap();

        let resp = client
            .post(format!("http://{}/sessions/{}/tasks", addr, session_id))
            .header(name.clone(), value.clone())
            .json(&serde_json::json!({
                "request": {
                    "task_kind": {"kind": "PortScan", "params": {"target": "10.0.0.1"}},
                    "surface": {"CliManual": null},
                    "labels": []
                }
            }))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["type"], "TaskSubmitted");
        shutdown.cancel();
    }

    #[tokio::test]
    async fn http_cancel_active() {
        let (addr, shutdown) = start_server().await;
        let client_id = declare_client_id(&addr, "test").await;
        let (name, value) = auth_header(&client_id);
        let client = reqwest::Client::new();

        let resp = client
            .post(format!("http://{}/sessions", addr))
            .header(name.clone(), value.clone())
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = resp.json().await.unwrap();
        let session_id = body["session_id"].as_str().unwrap();

        let resp = client
            .post(format!(
                "http://{}/sessions/{}/cancel-active",
                addr, session_id
            ))
            .header(name, value)
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["type"], "Ok");
        shutdown.cancel();
    }

    #[tokio::test]
    async fn http_submit_without_declaration_denied() {
        let (addr, shutdown) = start_server().await;
        let client = reqwest::Client::new();

        let fake_session = eggsec_runtime::SessionId::new();
        let resp = client
            .post(format!("http://{}/sessions/{}/tasks", addr, fake_session))
            .json(&serde_json::json!({
                "request": {
                    "task_kind": {"kind": "PortScan", "params": {"target": "10.0.0.1"}},
                    "surface": {"CliManual": null},
                    "labels": []
                }
            }))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["type"], "Error");
        assert_eq!(body["code"]["type"], "ClientNotDeclared");
        shutdown.cancel();
    }

    #[tokio::test]
    async fn http_sse_event_delivery() {
        let (addr, shutdown) = start_server().await;
        let client_id = declare_client_id(&addr, "sse-test").await;
        let (name, value) = auth_header(&client_id);
        let client = reqwest::Client::new();

        let resp = client
            .post(format!("http://{}/sessions", addr))
            .header(name.clone(), value.clone())
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = resp.json().await.unwrap();
        let session_id = body["session_id"].as_str().unwrap();

        let resp = client
            .get(format!("http://{}/sessions/{}/events", addr, session_id))
            .header(name, value)
            .header("Accept", "text/event-stream")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "text/event-stream"
        );
        shutdown.cancel();
    }

    /// Regression test for the SSE authorization bypass: an undeclared caller
    /// must not be able to subscribe to a session's event stream.
    #[tokio::test]
    async fn http_sse_undeclared_client_denied() {
        let (addr, shutdown) = start_server().await;
        let owner_id = declare_client_id(&addr, "sse-owner").await;
        let (name, value) = auth_header(&owner_id);
        let client = reqwest::Client::new();

        let resp = client
            .post(format!("http://{}/sessions", addr))
            .header(name, value)
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = resp.json().await.unwrap();
        let session_id = body["session_id"].as_str().unwrap().to_string();

        // No X-Eggsec-Client-Id header at all.
        let resp = reqwest::Client::new()
            .get(format!("http://{}/sessions/{}/events", addr, session_id))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        // The HTTP error_response helper emits {code, message} without the
        // protocol envelope's "type" tag.
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["code"]["type"], "ClientNotDeclared");
        shutdown.cancel();
    }

    #[tokio::test]
    async fn http_list_persisted_sessions() {
        let (addr, shutdown) = start_server().await;
        let client_id = declare_client_id(&addr, "persisted-list").await;
        let (name, value) = auth_header(&client_id);
        let client = reqwest::Client::new();

        let resp = client
            .get(format!("http://{}/sessions/persisted", addr))
            .header(name, value)
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["type"], "PersistedSessions");
        assert!(body["sessions"].is_array());
        shutdown.cancel();
    }

    #[tokio::test]
    async fn http_list_persisted_sessions_undeclared_denied() {
        let (addr, shutdown) = start_server().await;
        let client = reqwest::Client::new();

        let resp = client
            .get(format!("http://{}/sessions/persisted", addr))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["type"], "Error");
        assert_eq!(body["code"]["type"], "ClientNotDeclared");
        shutdown.cancel();
    }

    #[tokio::test]
    async fn http_get_persisted_snapshot() {
        let (addr, shutdown) = start_server().await;
        let client_id = declare_client_id(&addr, "persisted-get").await;
        let (name, value) = auth_header(&client_id);
        let client = reqwest::Client::new();

        let fake_id = eggsec_runtime::SessionId::new();
        let resp = client
            .get(format!("http://{}/sessions/persisted/{}", addr, fake_id))
            .header(name, value)
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["type"], "PersistedSnapshot");
        assert!(body["snapshot"].is_null());
        shutdown.cancel();
    }

    #[tokio::test]
    async fn http_get_persisted_snapshot_undeclared_denied() {
        let (addr, shutdown) = start_server().await;
        let client = reqwest::Client::new();

        let fake_id = eggsec_runtime::SessionId::new();
        let resp = client
            .get(format!("http://{}/sessions/persisted/{}", addr, fake_id))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["type"], "Error");
        assert_eq!(body["code"]["type"], "ClientNotDeclared");
        shutdown.cancel();
    }

    #[tokio::test]
    async fn http_get_persisted_snapshot_invalid_id() {
        let (addr, shutdown) = start_server().await;
        let resp = reqwest::get(format!("http://{}/sessions/persisted/not-a-uuid", addr))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        shutdown.cancel();
    }
}
