//! MCP SSE streaming envelopes (`GET /mcp/stream/{request_id}`).
//!
//! Wire transport wraps payloads in [`StreamEvent`]; integrators should parse
//! `data` as [`ExecutionEvent`] (schema version [`EXECUTION_EVENT_SCHEMA_VERSION`]).
//!
//! See `docs/mcp-protocol.md` (SSE Streaming) and `docs/INTEGRATOR_GUIDE.md`.

use serde::{Deserialize, Serialize};

use eggsec_core::integrator::ExecutionCorrelation;

/// JSON schema version for [`ExecutionEvent`] payloads inside SSE `data`.
pub const EXECUTION_EVENT_SCHEMA_VERSION: &str = "1.0.0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamEvent {
    #[serde(rename = "event")]
    pub event_type: String,
    pub request_id: String,
    pub data: serde_json::Value,
}

/// Integrator-stable execution event carried in `StreamEvent.data`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionEvent {
    pub schema_version: String,
    pub event_type: ExecutionEventKind,
    pub task_id: String,
    pub timestamp: String,
    #[serde(flatten)]
    pub correlation: ExecutionCorrelation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress: Option<ExecutionProgress>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ExecutionEventError>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionEventKind {
    TaskStarted,
    Progress,
    ToolOutput,
    Finding,
    Error,
    TaskCompleted,
    TaskCancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionProgress {
    pub percent: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionEventError {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recoverable: Option<bool>,
}

impl ExecutionEvent {
    #[must_use]
    pub fn new(event_type: ExecutionEventKind, task_id: impl Into<String>) -> Self {
        Self {
            schema_version: EXECUTION_EVENT_SCHEMA_VERSION.to_string(),
            event_type,
            task_id: task_id.into(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            correlation: ExecutionCorrelation::default(),
            progress: None,
            payload: None,
            error: None,
        }
    }

    #[must_use]
    pub fn into_stream_event(self, request_id: impl Into<String>) -> StreamEvent {
        let event_type = serde_json::to_value(self.event_type)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| "progress".to_string());
        StreamEvent {
            event_type,
            request_id: request_id.into(),
            data: serde_json::to_value(self).unwrap_or(serde_json::Value::Null),
        }
    }
}

impl StreamEvent {
    pub fn to_sse_data(&self) -> String {
        format!(
            "event: {}\ndata: {}\n\n",
            self.event_type,
            serde_json::to_string(&self.data).unwrap_or_default()
        )
    }
}

impl ExecutionEventKind {
    #[must_use]
    pub fn as_wire_str(self) -> &'static str {
        match self {
            Self::TaskStarted => "task_started",
            Self::Progress => "progress",
            Self::ToolOutput => "tool_output",
            Self::Finding => "finding",
            Self::Error => "error",
            Self::TaskCompleted => "task_completed",
            Self::TaskCancelled => "task_cancelled",
        }
    }
}
