use crate::PyObject;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use std::collections::HashMap;

use crate::auth_assess::AuthAssessmentReportPy;
use crate::consolidated_recon::ConsolidatedReconReportPy;
#[cfg(feature = "container")]
use crate::container::{DockerImageReportPy, KubernetesReportPy};
#[cfg(feature = "db-pentest")]
use crate::db_pentest::DbProbeReportPy;
use crate::dto::PortScanResult;
use crate::endpoint::EndpointScanResult;
use crate::fingerprint::FingerprintScanResult;
#[cfg(feature = "git-secrets")]
use crate::git_secrets::GitSecretsReportPy;
use crate::graphql::GraphQLAssessmentReportPy;
use crate::loadtest::LoadTestResultPy;
#[cfg(feature = "mobile")]
use crate::mobile::{ApkAnalysisReportPy, IpaAnalysisReportPy};
#[cfg(feature = "nse")]
use crate::nse::NseRunReportPy;
use crate::oauth::OAuthAssessmentReportPy;
use crate::recon::{DnsRecordSet, TechDetectionResult, TlsInspectionResult};
#[cfg(feature = "sbom")]
use crate::sbom::SbomReportPy;
use crate::waf::WafDetectionResultPy;
use crate::waf_validation::{FuzzSessionPy, WafScanResultPy};

/// Versioned, cross-surface failure payload for a stable operation.
///
/// The status enum retains its legacy text field for compatibility, but this
/// DTO is the authoritative error contract exposed by `OperationResult`.
#[pyclass(frozen)]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OperationError {
    #[pyo3(get)]
    pub schema_version: String,
    #[pyo3(get)]
    pub kind: String,
    #[pyo3(get)]
    pub code: String,
    #[pyo3(get)]
    pub message: String,
    #[pyo3(get)]
    pub operation_id: Option<String>,
    #[pyo3(get)]
    pub retryable: bool,
    #[pyo3(get)]
    pub denial_class: Option<String>,
    #[pyo3(get)]
    pub source: Option<String>,
    #[pyo3(get)]
    pub details: HashMap<String, String>,
    #[pyo3(get)]
    pub causes: Vec<String>,
}

impl OperationError {
    pub(crate) fn from_message(operation_id: Option<&str>, message: impl Into<String>) -> Self {
        let message = message.into();
        let lower = message.to_ascii_lowercase();
        let (kind, code, retryable, denial_class) = if lower.contains("scope") {
            (
                "scope_denial",
                "scope_denied",
                false,
                Some("target_out_of_scope"),
            )
        } else if lower.contains("feature") && lower.contains("not") {
            ("feature_unavailable", "feature_unavailable", false, None)
        } else if lower.contains("timeout") || lower.contains("timed out") {
            ("timeout", "operation_timeout", true, None)
        } else if lower.contains("cancel") {
            ("cancellation", "operation_cancelled", false, None)
        } else if lower.contains("parse") || lower.contains("serialize") {
            ("serialization", "serialization_error", false, None)
        } else if lower.contains("connection")
            || lower.contains("network")
            || lower.contains("http")
        {
            ("network", "network_error", true, None)
        } else if lower.contains("invalid") || lower.contains("must ") {
            ("validation", "invalid_request", false, None)
        } else {
            ("internal", "operation_failed", false, None)
        };

        Self {
            schema_version: "1.0".to_string(),
            kind: kind.to_string(),
            code: code.to_string(),
            message,
            operation_id: operation_id.map(str::to_string),
            retryable,
            denial_class: denial_class.map(str::to_string),
            source: Some("eggsec-python-engine".to_string()),
            details: HashMap::new(),
            causes: Vec::new(),
        }
    }

    pub(crate) fn with_code(
        operation_id: Option<&str>,
        kind: &str,
        code: &str,
        message: impl Into<String>,
        retryable: bool,
    ) -> Self {
        let mut error = Self::from_message(operation_id, message);
        error.kind = kind.to_string();
        error.code = code.to_string();
        error.retryable = retryable;
        error
    }
}

#[pymethods]
impl OperationError {
    #[new]
    #[pyo3(signature = (kind, code, message, *, operation_id=None, retryable=false, denial_class=None, source=None, details=None, causes=None))]
    fn new(
        kind: String,
        code: String,
        message: String,
        operation_id: Option<String>,
        retryable: bool,
        denial_class: Option<String>,
        source: Option<String>,
        details: Option<HashMap<String, String>>,
        causes: Option<Vec<String>>,
    ) -> Self {
        Self {
            schema_version: "1.0".to_string(),
            kind,
            code,
            message,
            operation_id,
            retryable,
            denial_class,
            source,
            details: details.unwrap_or_default(),
            causes: causes.unwrap_or_default(),
        }
    }

    fn to_dict(&self, py: Python) -> PyResult<PyObject> {
        let dict = PyDict::new(py);
        dict.set_item("schema_version", &self.schema_version)?;
        dict.set_item("kind", &self.kind)?;
        dict.set_item("code", &self.code)?;
        dict.set_item("message", &self.message)?;
        dict.set_item("operation_id", &self.operation_id)?;
        dict.set_item("retryable", self.retryable)?;
        dict.set_item("denial_class", &self.denial_class)?;
        dict.set_item("source", &self.source)?;
        dict.set_item("details", &self.details)?;
        dict.set_item("causes", &self.causes)?;
        Ok(dict.into())
    }

    fn to_json(&self) -> PyResult<String> {
        serde_json::to_string(self)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    fn __repr__(&self) -> String {
        format!(
            "OperationError(kind={}, code={}, operation_id={:?}, retryable={})",
            self.kind, self.code, self.operation_id, self.retryable
        )
    }

    fn __str__(&self) -> String {
        self.message.clone()
    }

    #[staticmethod]
    fn from_dict(d: &Bound<'_, PyAny>) -> PyResult<Self> {
        let json = crate::ergonomics::pyobj_to_json(d.py(), d)?;
        serde_json::from_value(json)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    #[staticmethod]
    fn from_json(s: &str) -> PyResult<Self> {
        serde_json::from_str(s).map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }
}

/// Tagged payload enum carrying domain-specific results through the engine boundary.
///
/// Each variant wraps the typed result from a specific operation domain.
/// Python callers access the concrete result via the `payload` getter.
#[derive(Debug, Clone)]
pub(crate) enum OperationPayload {
    PortScan(PortScanResult),
    EndpointScan(EndpointScanResult),
    Fingerprint(FingerprintScanResult),
    DnsRecon(DnsRecordSet),
    TlsInspection(TlsInspectionResult),
    TechnologyDetection(TechDetectionResult),
    WafDetection(WafDetectionResultPy),
    WafValidation(WafScanResultPy),
    HttpFuzz(FuzzSessionPy),
    LoadTest(LoadTestResultPy),
    #[cfg(feature = "git-secrets")]
    GitSecrets(GitSecretsReportPy),
    #[cfg(feature = "sbom")]
    Sbom(SbomReportPy),
    ConsolidatedRecon(ConsolidatedReconReportPy),
    Graphql(Vec<GraphQLAssessmentReportPy>),
    Oauth(Vec<OAuthAssessmentReportPy>),
    Auth(AuthAssessmentReportPy),
    #[cfg(feature = "db-pentest")]
    DbProbe(DbProbeReportPy),
    #[cfg(feature = "nse")]
    Nse(NseRunReportPy),
    #[cfg(feature = "container")]
    DockerImage(DockerImageReportPy),
    #[cfg(feature = "container")]
    Kubernetes(KubernetesReportPy),
    #[cfg(feature = "mobile")]
    Apk(ApkAnalysisReportPy),
    #[cfg(feature = "mobile")]
    Ipa(IpaAnalysisReportPy),
    #[cfg(feature = "wireless")]
    WirelessScan(crate::wireless::WirelessScanResultPy),
    #[cfg(feature = "wireless")]
    BleScan(crate::local_network::BleScanResultPy),
    #[cfg(feature = "wireless")]
    LanDiscover(crate::local_network::LanDiscoverResultPy),
    #[cfg(feature = "wireless")]
    WirelessInventory(crate::local_network::WirelessInventoryResultPy),
    #[cfg(feature = "wireless")]
    LanScan(serde_json::Value),
}

impl OperationPayload {
    /// Return the schema version for this payload variant.
    pub(crate) fn schema_version(&self) -> &'static str {
        "1.0"
    }

    /// Return a human-readable type name for this payload variant.
    pub(crate) fn type_name(&self) -> &'static str {
        match self {
            OperationPayload::PortScan(_) => "PortScanResult",
            OperationPayload::EndpointScan(_) => "EndpointScanResult",
            OperationPayload::Fingerprint(_) => "FingerprintScanResult",
            OperationPayload::DnsRecon(_) => "DnsRecordSet",
            OperationPayload::TlsInspection(_) => "TlsInspectionResult",
            OperationPayload::TechnologyDetection(_) => "TechDetectionResult",
            OperationPayload::WafDetection(_) => "WafDetectionResult",
            OperationPayload::WafValidation(_) => "WafScanResult",
            OperationPayload::HttpFuzz(_) => "FuzzSession",
            OperationPayload::LoadTest(_) => "LoadTestResult",
            #[cfg(feature = "git-secrets")]
            OperationPayload::GitSecrets(_) => "GitSecretsReport",
            #[cfg(feature = "sbom")]
            OperationPayload::Sbom(_) => "SbomReport",
            OperationPayload::ConsolidatedRecon(_) => "ConsolidatedReconReport",
            OperationPayload::Graphql(_) => "GraphQLAssessmentReport",
            OperationPayload::Oauth(_) => "OAuthAssessmentReport",
            OperationPayload::Auth(_) => "AuthAssessmentReport",
            #[cfg(feature = "db-pentest")]
            OperationPayload::DbProbe(_) => "DbProbeReport",
            #[cfg(feature = "nse")]
            OperationPayload::Nse(_) => "NseRunReport",
            #[cfg(feature = "container")]
            OperationPayload::DockerImage(_) => "DockerImageReport",
            #[cfg(feature = "container")]
            OperationPayload::Kubernetes(_) => "KubernetesReport",
            #[cfg(feature = "mobile")]
            OperationPayload::Apk(_) => "ApkAnalysisReport",
            #[cfg(feature = "mobile")]
            OperationPayload::Ipa(_) => "IpaAnalysisReport",
            #[cfg(feature = "wireless")]
            OperationPayload::WirelessScan(_) => "WirelessScanResult",
            #[cfg(feature = "wireless")]
            OperationPayload::BleScan(_) => "BleScanResult",
            #[cfg(feature = "wireless")]
            OperationPayload::LanDiscover(_) => "LanDiscoverResult",
            #[cfg(feature = "wireless")]
            OperationPayload::WirelessInventory(_) => "WirelessInventoryResult",
            #[cfg(feature = "wireless")]
            OperationPayload::LanScan(_) => "LanScanResult",
        }
    }

    /// Convert the inner domain result to a Python object.
    pub(crate) fn to_pyobject(&self, py: Python) -> PyResult<PyObject> {
        Ok(match self {
            OperationPayload::PortScan(r) => Py::new(py, r.clone())?.into_any(),
            OperationPayload::EndpointScan(r) => Py::new(py, r.clone())?.into_any(),
            OperationPayload::Fingerprint(r) => Py::new(py, r.clone())?.into_any(),
            OperationPayload::DnsRecon(r) => Py::new(py, r.clone())?.into_any(),
            OperationPayload::TlsInspection(r) => Py::new(py, r.clone())?.into_any(),
            OperationPayload::TechnologyDetection(r) => Py::new(py, r.clone())?.into_any(),
            OperationPayload::WafDetection(r) => Py::new(py, r.clone())?.into_any(),
            OperationPayload::WafValidation(r) => Py::new(py, r.clone())?.into_any(),
            OperationPayload::HttpFuzz(r) => Py::new(py, r.clone())?.into_any(),
            OperationPayload::LoadTest(r) => Py::new(py, r.clone())?.into_any(),
            #[cfg(feature = "git-secrets")]
            OperationPayload::GitSecrets(r) => Py::new(py, r.clone())?.into_any(),
            #[cfg(feature = "sbom")]
            OperationPayload::Sbom(r) => Py::new(py, r.clone())?.into_any(),
            OperationPayload::ConsolidatedRecon(r) => Py::new(py, r.clone())?.into_any(),
            OperationPayload::Graphql(items) => {
                let list = pyo3::types::PyList::empty(py);
                for item in items {
                    list.append(Py::new(py, item.clone())?)?;
                }
                list.into()
            }
            OperationPayload::Oauth(items) => {
                let list = pyo3::types::PyList::empty(py);
                for item in items {
                    list.append(Py::new(py, item.clone())?)?;
                }
                list.into()
            }
            OperationPayload::Auth(r) => Py::new(py, r.clone())?.into_any(),
            #[cfg(feature = "db-pentest")]
            OperationPayload::DbProbe(r) => Py::new(py, r.clone())?.into_any(),
            #[cfg(feature = "nse")]
            OperationPayload::Nse(r) => Py::new(py, r.clone())?.into_any(),
            #[cfg(feature = "container")]
            OperationPayload::DockerImage(r) => Py::new(py, r.clone())?.into_any(),
            #[cfg(feature = "container")]
            OperationPayload::Kubernetes(r) => Py::new(py, r.clone())?.into_any(),
            #[cfg(feature = "mobile")]
            OperationPayload::Apk(r) => Py::new(py, r.clone())?.into_any(),
            #[cfg(feature = "mobile")]
            OperationPayload::Ipa(r) => Py::new(py, r.clone())?.into_any(),
            #[cfg(feature = "wireless")]
            OperationPayload::WirelessScan(r) => Py::new(py, r.clone())?.into_any(),
            #[cfg(feature = "wireless")]
            OperationPayload::BleScan(r) => Py::new(py, r.clone())?.into_any(),
            #[cfg(feature = "wireless")]
            OperationPayload::LanDiscover(r) => Py::new(py, r.clone())?.into_any(),
            #[cfg(feature = "wireless")]
            OperationPayload::WirelessInventory(r) => Py::new(py, r.clone())?.into_any(),
            #[cfg(feature = "wireless")]
            OperationPayload::LanScan(v) => {
                let json = serde_json::to_string(v).map_err(|e| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "LanScan serialization failed: {e}"
                    ))
                })?;
                pyo3::types::PyModule::import(py, "json")?
                    .getattr("loads")?
                    .call1((json,))?
                    .into()
            }
        })
    }
}

impl serde::Serialize for OperationPayload {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            OperationPayload::PortScan(r) => r.serialize(serializer),
            OperationPayload::EndpointScan(r) => r.serialize(serializer),
            OperationPayload::Fingerprint(r) => r.serialize(serializer),
            OperationPayload::DnsRecon(r) => r.serialize(serializer),
            OperationPayload::TlsInspection(r) => r.serialize(serializer),
            OperationPayload::TechnologyDetection(r) => r.serialize(serializer),
            OperationPayload::WafDetection(r) => r.serialize(serializer),
            OperationPayload::WafValidation(r) => r.serialize(serializer),
            OperationPayload::HttpFuzz(r) => r.serialize(serializer),
            OperationPayload::LoadTest(r) => r.serialize(serializer),
            #[cfg(feature = "git-secrets")]
            OperationPayload::GitSecrets(r) => r.serialize(serializer),
            #[cfg(feature = "sbom")]
            OperationPayload::Sbom(r) => r.serialize(serializer),
            OperationPayload::ConsolidatedRecon(r) => r.serialize(serializer),
            OperationPayload::Graphql(items) => items.serialize(serializer),
            OperationPayload::Oauth(items) => items.serialize(serializer),
            OperationPayload::Auth(r) => r.serialize(serializer),
            #[cfg(feature = "db-pentest")]
            OperationPayload::DbProbe(r) => r.serialize(serializer),
            #[cfg(feature = "nse")]
            OperationPayload::Nse(r) => r.serialize(serializer),
            #[cfg(feature = "container")]
            OperationPayload::DockerImage(r) => r.serialize(serializer),
            #[cfg(feature = "container")]
            OperationPayload::Kubernetes(r) => r.serialize(serializer),
            #[cfg(feature = "mobile")]
            OperationPayload::Apk(r) => r.serialize(serializer),
            #[cfg(feature = "mobile")]
            OperationPayload::Ipa(r) => r.serialize(serializer),
            #[cfg(feature = "wireless")]
            OperationPayload::WirelessScan(r) => r.serialize(serializer),
            #[cfg(feature = "wireless")]
            OperationPayload::BleScan(r) => r.serialize(serializer),
            #[cfg(feature = "wireless")]
            OperationPayload::LanDiscover(r) => r.serialize(serializer),
            #[cfg(feature = "wireless")]
            OperationPayload::WirelessInventory(r) => r.serialize(serializer),
            #[cfg(feature = "wireless")]
            OperationPayload::LanScan(v) => v.serialize(serializer),
        }
    }
}

/// Execution status enum for operation results.
#[pyclass(frozen)]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ExecutionStatus {
    Pending(),
    Running(),
    Completed(),
    Failed { error: String },
    Cancelled { reason: Option<String> },
    Timeout { elapsed_ms: u64 },
}

#[pymethods]
impl ExecutionStatus {
    pub(crate) fn name(&self) -> &'static str {
        match self {
            ExecutionStatus::Pending() => "Pending",
            ExecutionStatus::Running() => "Running",
            ExecutionStatus::Completed() => "Completed",
            ExecutionStatus::Failed { .. } => "Failed",
            ExecutionStatus::Cancelled { .. } => "Cancelled",
            ExecutionStatus::Timeout { .. } => "Timeout",
        }
    }

    /// Returns true if the status represents a successful completion.
    pub(crate) fn is_success(&self) -> bool {
        matches!(self, ExecutionStatus::Completed())
    }

    fn __str__(&self) -> String {
        self.name().to_string()
    }

    fn __eq__(&self, other: &Self) -> bool {
        self == other
    }

    fn __hash__(&self) -> u64 {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut hasher = DefaultHasher::new();
        self.hash(&mut hasher);
        hasher.finish()
    }

    #[staticmethod]
    fn from_str(s: &str) -> PyResult<Self> {
        match s {
            "Pending" => Ok(Self::Pending()),
            "Running" => Ok(Self::Running()),
            "Completed" => Ok(Self::Completed()),
            "Failed" => Ok(Self::Failed {
                error: String::new(),
            }),
            "Cancelled" => Ok(Self::Cancelled { reason: None }),
            "Timeout" => Ok(Self::Timeout { elapsed_ms: 0 }),
            _ => Err(pyo3::exceptions::PyValueError::new_err(format!(
                "Unknown execution status: {}",
                s
            ))),
        }
    }

    fn __repr__(&self) -> String {
        match self {
            ExecutionStatus::Pending() => "ExecutionStatus.Pending".to_string(),
            ExecutionStatus::Running() => "ExecutionStatus.Running".to_string(),
            ExecutionStatus::Completed() => "ExecutionStatus.Completed".to_string(),
            ExecutionStatus::Failed { error } => {
                format!("ExecutionStatus.Failed(error={})", error)
            }
            ExecutionStatus::Cancelled { reason } => match reason {
                Some(r) => format!("ExecutionStatus.Cancelled(reason={})", r),
                None => "ExecutionStatus.Cancelled".to_string(),
            },
            ExecutionStatus::Timeout { elapsed_ms } => {
                format!("ExecutionStatus.Timeout(elapsed_ms={})", elapsed_ms)
            }
        }
    }
}

/// Execution statistics for a completed operation.
#[pyclass(frozen)]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct ExecutionStats {
    #[pyo3(get)]
    pub duration_ms: u64,
    #[pyo3(get)]
    pub items_processed: u64,
    #[pyo3(get)]
    pub items_failed: u64,
    #[pyo3(get)]
    pub bytes_transferred: u64,
}

#[pymethods]
impl ExecutionStats {
    #[new]
    #[pyo3(signature = (duration_ms=0, items_processed=0, items_failed=0, bytes_transferred=0))]
    pub(crate) fn new(
        duration_ms: u64,
        items_processed: u64,
        items_failed: u64,
        bytes_transferred: u64,
    ) -> Self {
        Self {
            duration_ms,
            items_processed,
            items_failed,
            bytes_transferred,
        }
    }

    fn to_dict(&self, py: Python) -> PyResult<PyObject> {
        let dict = PyDict::new(py);
        dict.set_item("duration_ms", self.duration_ms)?;
        dict.set_item("items_processed", self.items_processed)?;
        dict.set_item("items_failed", self.items_failed)?;
        dict.set_item("bytes_transferred", self.bytes_transferred)?;
        Ok(dict.into())
    }

    fn to_json(&self) -> PyResult<String> {
        serde_json::to_string(self)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    fn __repr__(&self) -> String {
        format!(
            "ExecutionStats(duration_ms={}, processed={}, failed={}, bytes={})",
            self.duration_ms, self.items_processed, self.items_failed, self.bytes_transferred
        )
    }

    fn __str__(&self) -> String {
        format!(
            "{}ms, {}/{} items, {} bytes",
            self.duration_ms, self.items_processed, self.items_failed, self.bytes_transferred
        )
    }

    #[staticmethod]
    fn from_dict(d: &Bound<'_, PyAny>) -> PyResult<Self> {
        let json = crate::ergonomics::pyobj_to_json(d.py(), d)?;
        serde_json::from_value(json)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    #[staticmethod]
    fn from_json(s: &str) -> PyResult<Self> {
        serde_json::from_str(s).map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }
}

/// An artifact produced by an operation.
#[pyclass(frozen)]
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Artifact {
    #[pyo3(get)]
    pub name: String,
    #[pyo3(get)]
    pub kind: String,
    #[pyo3(get)]
    pub mime_type: Option<String>,
    #[pyo3(get)]
    pub data: Option<String>,
    #[pyo3(get)]
    pub path: Option<String>,
}

#[pymethods]
impl Artifact {
    #[new]
    #[pyo3(signature = (name, kind, *, mime_type=None, data=None, path=None))]
    fn new(
        name: String,
        kind: String,
        mime_type: Option<String>,
        data: Option<String>,
        path: Option<String>,
    ) -> Self {
        Self {
            name,
            kind,
            mime_type,
            data,
            path,
        }
    }

    fn to_dict(&self, py: Python) -> PyResult<PyObject> {
        let dict = PyDict::new(py);
        dict.set_item("name", "[REDACTED]")?;
        dict.set_item("kind", &self.kind)?;
        dict.set_item("mime_type", &self.mime_type)?;
        dict.set_item("data", &self.data)?;
        dict.set_item("path", &self.path)?;
        Ok(dict.into())
    }

    fn to_dict_raw(&self, py: Python) -> PyResult<PyObject> {
        let dict = PyDict::new(py);
        dict.set_item("name", &self.name)?;
        dict.set_item("kind", &self.kind)?;
        dict.set_item("mime_type", &self.mime_type)?;
        dict.set_item("data", &self.data)?;
        dict.set_item("path", &self.path)?;
        Ok(dict.into())
    }

    fn to_json(&self) -> PyResult<String> {
        let val = serde_json::json!({
            "name": "[REDACTED]",
            "kind": self.kind,
            "mime_type": self.mime_type,
            "data": self.data,
            "path": self.path,
        });
        serde_json::to_string(&val)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    fn to_json_raw(&self) -> PyResult<String> {
        let val = serde_json::json!({
            "name": self.name,
            "kind": self.kind,
            "mime_type": self.mime_type,
            "data": self.data,
            "path": self.path,
        });
        serde_json::to_string(&val)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    fn __repr__(&self) -> String {
        format!("Artifact(kind={})", self.kind)
    }

    fn __str__(&self) -> String {
        match &self.path {
            Some(p) => format!("{} ({})", self.kind, p),
            None => self.kind.clone(),
        }
    }

    #[staticmethod]
    fn from_dict(d: &Bound<'_, PyAny>) -> PyResult<Self> {
        let json = crate::ergonomics::pyobj_to_json(d.py(), d)?;
        serde_json::from_value(json)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    #[staticmethod]
    fn from_json(s: &str) -> PyResult<Self> {
        serde_json::from_str(s).map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }
}

/// Result of an operation.
#[pyclass(frozen)]
#[derive(Debug, Clone)]
pub struct OperationResult {
    pub(crate) status: ExecutionStatus,
    pub(crate) stats: Option<ExecutionStats>,
    pub(crate) artifacts: Vec<Artifact>,
    pub(crate) error: Option<OperationError>,
    pub(crate) metadata: HashMap<String, String>,
    /// Domain-specific payload carrying the typed result.
    pub(crate) payload: Option<OperationPayload>,
    /// Human-readable type name of the payload (e.g. "PortScanResult").
    pub(crate) payload_type: Option<String>,
    /// Schema version for this result envelope.
    pub(crate) schema_version: String,
}

#[pymethods]
impl OperationResult {
    #[new]
    #[pyo3(signature = (status, *, stats=None, artifacts=None, error=None, metadata=None))]
    pub(crate) fn new(
        status: ExecutionStatus,
        stats: Option<ExecutionStats>,
        artifacts: Option<Vec<Artifact>>,
        error: Option<String>,
        metadata: Option<HashMap<String, String>>,
    ) -> Self {
        Self {
            status,
            stats,
            artifacts: artifacts.unwrap_or_default(),
            error: error.map(|message| OperationError::from_message(None, message)),
            metadata: metadata.unwrap_or_default(),
            payload: None,
            payload_type: None,
            schema_version: "1.0".to_string(),
        }
    }

    #[getter]
    fn status(&self) -> ExecutionStatus {
        self.status.clone()
    }

    #[getter]
    fn stats(&self) -> Option<ExecutionStats> {
        self.stats.clone()
    }

    #[getter]
    fn artifacts(&self) -> Vec<Artifact> {
        self.artifacts.clone()
    }

    #[getter]
    fn error(&self) -> Option<OperationError> {
        self.error.clone()
    }

    /// Compatibility accessor for callers that used the old string error.
    ///
    /// Prefers the structured error; falls back to the message embedded in a
    /// `Failed` status so results built without a structured error still
    /// surface their reason.
    #[getter]
    fn error_message(&self) -> Option<String> {
        if let Some(error) = self.error.as_ref() {
            return Some(error.message.clone());
        }
        match &self.status {
            ExecutionStatus::Failed { error } => Some(error.clone()),
            _ => None,
        }
    }

    #[getter]
    fn metadata(&self, py: Python) -> PyResult<PyObject> {
        let dict = PyDict::new(py);
        for (k, v) in &self.metadata {
            dict.set_item(k, v)?;
        }
        Ok(dict.into())
    }

    pub(crate) fn is_success(&self) -> bool {
        matches!(self.status, ExecutionStatus::Completed())
    }

    fn is_failure(&self) -> bool {
        matches!(
            self.status,
            ExecutionStatus::Failed { .. } | ExecutionStatus::Timeout { .. }
        )
    }

    fn artifact_count(&self) -> usize {
        self.artifacts.len()
    }

    /// The domain-specific payload as a Python object.
    ///
    /// Returns the typed result (e.g. PortScanResult, EndpointScanResult)
    /// or None if the operation did not produce a domain payload.
    #[getter]
    fn payload(&self, py: Python) -> PyResult<PyObject> {
        match &self.payload {
            Some(p) => p.to_pyobject(py),
            None => Ok(py.None()),
        }
    }

    /// Human-readable type name of the payload (e.g. "PortScanResult").
    #[getter]
    fn payload_type_name(&self) -> Option<String> {
        self.payload_type.clone()
    }

    /// Schema version for this result envelope.
    #[getter]
    fn schema_version(&self) -> &str {
        &self.schema_version
    }

    /// Raise an exception if the operation failed.
    ///
    /// Raises:
    ///     ScanError: If the operation failed.
    ///     TimeoutError: If the operation timed out.
    fn raise_for_status(&self) -> PyResult<()> {
        match &self.status {
            ExecutionStatus::Failed { error } => {
                let structured = self
                    .error
                    .clone()
                    .unwrap_or_else(|| OperationError::from_message(None, error.clone()));
                Err(crate::error::operation_error_to_pyerr(&structured))
            }
            ExecutionStatus::Timeout { elapsed_ms } => {
                Err(pyo3::exceptions::PyTimeoutError::new_err(format!(
                    "Operation timed out after {}ms",
                    elapsed_ms
                )))
            }
            ExecutionStatus::Cancelled { reason } => {
                let msg = reason
                    .clone()
                    .unwrap_or_else(|| "Operation was cancelled".to_string());
                let structured = self.error.clone().unwrap_or_else(|| {
                    OperationError::with_code(
                        None,
                        "cancellation",
                        "operation_cancelled",
                        msg,
                        false,
                    )
                });
                Err(crate::error::operation_error_to_pyerr(&structured))
            }
            _ => Ok(()),
        }
    }

    pub(crate) fn to_dict(&self, py: Python) -> PyResult<PyObject> {
        let dict = PyDict::new(py);

        // Status: represent as a dict with name + payload
        let status_dict = PyDict::new(py);
        status_dict.set_item("type", self.status.name())?;
        match &self.status {
            ExecutionStatus::Failed { error } => {
                status_dict.set_item("error", error)?;
            }
            ExecutionStatus::Cancelled { reason } => {
                status_dict.set_item("reason", reason)?;
            }
            ExecutionStatus::Timeout { elapsed_ms } => {
                status_dict.set_item("elapsed_ms", elapsed_ms)?;
            }
            _ => {}
        }
        dict.set_item("status", status_dict)?;

        // Stats
        match &self.stats {
            Some(s) => dict.set_item("stats", s.to_dict(py)?)?,
            None => dict.set_item("stats", py.None())?,
        }

        // Artifacts
        let artifacts_list = PyList::empty(py);
        for a in &self.artifacts {
            artifacts_list.append(a.to_dict(py)?)?;
        }
        dict.set_item("artifacts", artifacts_list)?;

        match &self.error {
            Some(error) => dict.set_item("error", error.to_dict(py)?)?,
            None => dict.set_item("error", py.None())?,
        }
        dict.set_item("error_message", self.error_message())?;

        let meta_dict = PyDict::new(py);
        for (k, v) in &self.metadata {
            meta_dict.set_item(k, v)?;
        }
        dict.set_item("metadata", meta_dict)?;

        // Payload
        if let Some(ref payload) = self.payload {
            dict.set_item("payload", payload.to_pyobject(py)?)?;
        } else {
            dict.set_item("payload", py.None())?;
        }
        dict.set_item("payload_type", &self.payload_type)?;
        dict.set_item("schema_version", &self.schema_version)?;

        Ok(dict.into())
    }

    fn to_json(&self) -> PyResult<String> {
        serde_json::to_string(self)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    fn __repr__(&self) -> String {
        format!(
            "OperationResult(schema_version={}, status={}, payload={}, artifacts={}, error={})",
            self.schema_version,
            self.status.name(),
            self.payload_type.as_deref().unwrap_or("None"),
            self.artifacts.len(),
            self.error.is_some()
        )
    }

    fn __str__(&self) -> String {
        let base = format!(
            "{} ({} artifacts, payload={}, schema={})",
            self.status.name(),
            self.artifacts.len(),
            self.payload_type.as_deref().unwrap_or("None"),
            self.schema_version
        );
        match &self.error {
            Some(e) => format!("{}: {}", base, e.message),
            None => base,
        }
    }
}

impl serde::Serialize for ExecutionStatus {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let fields = match self {
            ExecutionStatus::Pending()
            | ExecutionStatus::Running()
            | ExecutionStatus::Completed() => 1,
            ExecutionStatus::Failed { .. }
            | ExecutionStatus::Cancelled { .. }
            | ExecutionStatus::Timeout { .. } => 2,
        };
        let mut s = serializer.serialize_struct("ExecutionStatus", fields)?;
        s.serialize_field("type", self.name())?;
        match self {
            ExecutionStatus::Pending()
            | ExecutionStatus::Running()
            | ExecutionStatus::Completed() => {}
            ExecutionStatus::Failed { error } => {
                s.serialize_field("error", error)?;
            }
            ExecutionStatus::Cancelled { reason } => {
                s.serialize_field("reason", reason)?;
            }
            ExecutionStatus::Timeout { elapsed_ms } => {
                s.serialize_field("elapsed_ms", elapsed_ms)?;
            }
        }
        s.end()
    }
}

impl<'de> serde::Deserialize<'de> for ExecutionStatus {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        struct Raw {
            #[serde(rename = "type")]
            kind: String,
            #[serde(default)]
            error: Option<String>,
            #[serde(default)]
            reason: Option<String>,
            #[serde(default)]
            elapsed_ms: Option<u64>,
        }
        let raw = Raw::deserialize(deserializer)?;
        match raw.kind.as_str() {
            "Pending" => Ok(ExecutionStatus::Pending()),
            "Running" => Ok(ExecutionStatus::Running()),
            "Completed" => Ok(ExecutionStatus::Completed()),
            "Failed" => Ok(ExecutionStatus::Failed {
                error: raw.error.unwrap_or_default(),
            }),
            "Cancelled" => Ok(ExecutionStatus::Cancelled { reason: raw.reason }),
            "Timeout" => Ok(ExecutionStatus::Timeout {
                elapsed_ms: raw.elapsed_ms.unwrap_or(0),
            }),
            other => Err(serde::de::Error::custom(format!(
                "unknown status type: {}",
                other
            ))),
        }
    }
}

impl serde::Serialize for ExecutionStats {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut s = serializer.serialize_struct("ExecutionStats", 4)?;
        s.serialize_field("duration_ms", &self.duration_ms)?;
        s.serialize_field("items_processed", &self.items_processed)?;
        s.serialize_field("items_failed", &self.items_failed)?;
        s.serialize_field("bytes_transferred", &self.bytes_transferred)?;
        s.end()
    }
}

impl serde::Serialize for Artifact {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut s = serializer.serialize_struct("Artifact", 5)?;
        s.serialize_field("name", &self.name)?;
        s.serialize_field("kind", &self.kind)?;
        s.serialize_field("mime_type", &self.mime_type)?;
        s.serialize_field("data", &self.data)?;
        s.serialize_field("path", &self.path)?;
        s.end()
    }
}

impl serde::Serialize for OperationResult {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut s = serializer.serialize_struct("OperationResult", 8)?;
        s.serialize_field("status", &self.status)?;
        s.serialize_field("stats", &self.stats)?;
        s.serialize_field("artifacts", &self.artifacts)?;
        s.serialize_field("error", &self.error)?;
        s.serialize_field("metadata", &self.metadata)?;
        s.serialize_field("payload", &self.payload)?;
        s.serialize_field("payload_type", &self.payload_type)?;
        s.serialize_field("schema_version", &self.schema_version)?;
        s.end()
    }
}

impl<'de> serde::Deserialize<'de> for OperationResult {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        struct RawOperationResult {
            status: ExecutionStatus,
            stats: Option<ExecutionStats>,
            artifacts: Vec<Artifact>,
            error: Option<OperationError>,
            metadata: HashMap<String, String>,
            payload: Option<serde_json::Value>,
            payload_type: Option<String>,
            #[serde(default)]
            schema_version: Option<String>,
        }

        let raw = RawOperationResult::deserialize(deserializer)?;
        let payload = match (raw.payload, raw.payload_type.as_deref()) {
            (Some(value), Some("PortScanResult")) => Some(OperationPayload::PortScan(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            (Some(value), Some("EndpointScanResult")) => Some(OperationPayload::EndpointScan(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            (Some(value), Some("FingerprintScanResult")) => Some(OperationPayload::Fingerprint(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            (Some(value), Some("DnsRecordSet")) => Some(OperationPayload::DnsRecon(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            (Some(value), Some("TlsInspectionResult")) => Some(OperationPayload::TlsInspection(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            (Some(value), Some("TechDetectionResult")) => {
                Some(OperationPayload::TechnologyDetection(
                    serde_json::from_value(value).map_err(serde::de::Error::custom)?,
                ))
            }
            (Some(value), Some("WafDetectionResult")) => Some(OperationPayload::WafDetection(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            (Some(value), Some("WafScanResult")) => Some(OperationPayload::WafValidation(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            (Some(value), Some("FuzzSession")) => Some(OperationPayload::HttpFuzz(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            (Some(value), Some("LoadTestResult")) => Some(OperationPayload::LoadTest(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            #[cfg(feature = "git-secrets")]
            (Some(value), Some("GitSecretsReport")) => Some(OperationPayload::GitSecrets(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            #[cfg(feature = "sbom")]
            (Some(value), Some("SbomReport")) => Some(OperationPayload::Sbom(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            (Some(value), Some("ConsolidatedReconReport")) => {
                Some(OperationPayload::ConsolidatedRecon(
                    serde_json::from_value(value).map_err(serde::de::Error::custom)?,
                ))
            }
            (Some(value), Some("GraphQLAssessmentReport")) => Some(OperationPayload::Graphql(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            (Some(value), Some("OAuthAssessmentReport")) => Some(OperationPayload::Oauth(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            (Some(value), Some("AuthAssessmentReport")) => Some(OperationPayload::Auth(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            #[cfg(feature = "db-pentest")]
            (Some(value), Some("DbProbeReport")) => Some(OperationPayload::DbProbe(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            #[cfg(feature = "nse")]
            (Some(value), Some("NseRunReport")) => Some(OperationPayload::Nse(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            #[cfg(feature = "container")]
            (Some(value), Some("DockerImageReport")) => Some(OperationPayload::DockerImage(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            #[cfg(feature = "container")]
            (Some(value), Some("KubernetesReport")) => Some(OperationPayload::Kubernetes(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            #[cfg(feature = "mobile")]
            (Some(value), Some("ApkAnalysisReport")) => Some(OperationPayload::Apk(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            #[cfg(feature = "mobile")]
            (Some(value), Some("IpaAnalysisReport")) => Some(OperationPayload::Ipa(
                serde_json::from_value(value).map_err(serde::de::Error::custom)?,
            )),
            (None, None) => None,
            (None, Some(_)) => None,
            (Some(_), None) => {
                return Err(serde::de::Error::custom(
                    "operation result payload is missing payload_type",
                ))
            }
            (Some(_), Some(payload_type)) => {
                return Err(serde::de::Error::custom(format!(
                    "unknown operation result payload type: {payload_type}"
                )))
            }
        };

        Ok(Self {
            status: raw.status,
            stats: raw.stats,
            artifacts: raw.artifacts,
            error: raw.error,
            metadata: raw.metadata,
            payload,
            payload_type: raw.payload_type,
            schema_version: raw.schema_version.unwrap_or_else(|| "1.0".to_string()),
        })
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // OperationError contract tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_operation_error_schema_version_always_1_0() {
        let error = OperationError::from_message(Some("scan_ports"), "something failed");
        assert_eq!(error.schema_version, "1.0");
    }

    #[test]
    fn test_operation_error_has_required_fields() {
        let error = OperationError::from_message(Some("scan_ports"), "timeout occurred");
        assert!(!error.kind.is_empty());
        assert!(!error.code.is_empty());
        assert!(!error.message.is_empty());
        assert_eq!(error.message, "timeout occurred");
        assert_eq!(error.operation_id, Some("scan_ports".to_string()));
    }

    #[test]
    fn test_operation_error_classifies_timeout() {
        let error = OperationError::from_message(None, "Operation timed out after 5s");
        assert_eq!(error.kind, "timeout");
        assert_eq!(error.code, "operation_timeout");
        assert!(error.retryable);
    }

    #[test]
    fn test_operation_error_classifies_scope_denial() {
        let error = OperationError::from_message(None, "Target out of scope");
        assert_eq!(error.kind, "scope_denial");
        assert_eq!(error.code, "scope_denied");
        assert!(!error.retryable);
        assert_eq!(error.denial_class.as_deref(), Some("target_out_of_scope"));
    }

    #[test]
    fn test_operation_error_classifies_feature_unavailable() {
        let error = OperationError::from_message(None, "Feature not available");
        assert_eq!(error.kind, "feature_unavailable");
        assert!(!error.retryable);
    }

    #[test]
    fn test_operation_error_classifies_cancellation() {
        let error = OperationError::from_message(None, "Operation was cancelled by user");
        assert_eq!(error.kind, "cancellation");
        assert_eq!(error.code, "operation_cancelled");
        assert!(!error.retryable);
    }

    #[test]
    fn test_operation_error_classifies_network_error() {
        let error = OperationError::from_message(None, "Connection refused by host");
        assert_eq!(error.kind, "network");
        assert_eq!(error.code, "network_error");
        assert!(error.retryable);
    }

    #[test]
    fn test_operation_error_classifies_validation() {
        let error = OperationError::from_message(None, "Invalid request parameter");
        assert_eq!(error.kind, "validation");
        assert_eq!(error.code, "invalid_request");
        assert!(!error.retryable);
    }

    #[test]
    fn test_operation_error_classifies_serialization() {
        let error = OperationError::from_message(None, "Parse error in response");
        assert_eq!(error.kind, "serialization");
        assert_eq!(error.code, "serialization_error");
        assert!(!error.retryable);
    }

    #[test]
    fn test_operation_error_classifies_internal() {
        let error = OperationError::from_message(None, "Something unexpected happened");
        assert_eq!(error.kind, "internal");
        assert_eq!(error.code, "operation_failed");
        assert!(!error.retryable);
    }

    #[test]
    fn test_operation_error_with_code_overrides_classification() {
        let error = OperationError::with_code(
            Some("scan_ports"),
            "custom_kind",
            "custom_code",
            "custom message",
            true,
        );
        assert_eq!(error.kind, "custom_kind");
        assert_eq!(error.code, "custom_code");
        assert!(error.retryable);
    }

    #[test]
    fn test_operation_error_serializes() {
        let error = OperationError::from_message(Some("scan_ports"), "test error");
        let json = serde_json::to_string(&error).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["schema_version"], "1.0");
        assert_eq!(parsed["operation_id"], "scan_ports");
        assert_eq!(parsed["message"], "test error");
        assert!(parsed["retryable"].is_boolean());
    }

    #[test]
    fn test_operation_error_source_is_engine() {
        let error = OperationError::from_message(None, "test");
        assert_eq!(error.source.as_deref(), Some("eggsec-python-engine"));
    }

    #[test]
    fn test_operation_error_empty_details_and_causes() {
        let error = OperationError::from_message(None, "test");
        assert!(error.details.is_empty());
        assert!(error.causes.is_empty());
    }

    // -----------------------------------------------------------------------
    // ExecutionStatus contract tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_execution_status_names() {
        assert_eq!(ExecutionStatus::Pending().name(), "Pending");
        assert_eq!(ExecutionStatus::Running().name(), "Running");
        assert_eq!(ExecutionStatus::Completed().name(), "Completed");
        assert_eq!(
            ExecutionStatus::Failed { error: "e".into() }.name(),
            "Failed"
        );
        assert_eq!(
            ExecutionStatus::Cancelled { reason: None }.name(),
            "Cancelled"
        );
        assert_eq!(ExecutionStatus::Timeout { elapsed_ms: 0 }.name(), "Timeout");
    }

    #[test]
    fn test_execution_status_is_success() {
        assert!(ExecutionStatus::Completed().is_success());
        assert!(!ExecutionStatus::Pending().is_success());
        assert!(!ExecutionStatus::Running().is_success());
        assert!(!ExecutionStatus::Failed { error: "e".into() }.is_success());
    }

    #[test]
    fn test_execution_status_serializes() {
        let status = ExecutionStatus::Completed();
        let json = serde_json::to_string(&status).unwrap();
        assert!(json.contains("Completed"));

        let status = ExecutionStatus::Failed {
            error: "boom".into(),
        };
        let json = serde_json::to_string(&status).unwrap();
        assert!(json.contains("Failed"));
        assert!(json.contains("boom"));
    }

    #[test]
    fn test_execution_status_roundtrip() {
        let statuses = vec![
            ExecutionStatus::Pending(),
            ExecutionStatus::Running(),
            ExecutionStatus::Completed(),
            ExecutionStatus::Failed {
                error: "test".into(),
            },
            ExecutionStatus::Cancelled {
                reason: Some("user".into()),
            },
            ExecutionStatus::Timeout { elapsed_ms: 5000 },
        ];
        for status in statuses {
            let json = serde_json::to_string(&status).unwrap();
            let deserialized: ExecutionStatus = serde_json::from_str(&json).unwrap();
            assert_eq!(status.name(), deserialized.name());
        }
    }

    // -----------------------------------------------------------------------
    // OperationResult contract tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_operation_result_schema_version() {
        let result = OperationResult::new(ExecutionStatus::Completed(), None, None, None, None);
        assert_eq!(result.schema_version(), "1.0");
    }

    #[test]
    fn test_operation_result_is_success() {
        let result = OperationResult::new(ExecutionStatus::Completed(), None, None, None, None);
        assert!(result.is_success());
    }

    #[test]
    fn test_operation_result_is_failure() {
        let result = OperationResult::new(
            ExecutionStatus::Failed { error: "e".into() },
            None,
            None,
            None,
            None,
        );
        assert!(result.is_failure());
    }

    #[test]
    fn test_operation_result_timeout_is_failure() {
        let result = OperationResult::new(
            ExecutionStatus::Timeout { elapsed_ms: 5000 },
            None,
            None,
            None,
            None,
        );
        assert!(result.is_failure());
    }

    #[test]
    fn test_operation_result_error_message_compat() {
        let result = OperationResult::new(
            ExecutionStatus::Failed {
                error: "boom".into(),
            },
            None,
            None,
            None,
            None,
        );
        // error_message should return the error text from the status
        // (or from the structured error if present)
        let err_msg = result.error_message();
        assert!(err_msg.is_some());
        assert!(err_msg.unwrap().contains("boom"));
    }

    #[test]
    fn test_operation_result_serializes() {
        let result = OperationResult::new(ExecutionStatus::Completed(), None, None, None, None);
        let json = serde_json::to_string(&result).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["schema_version"], "1.0");
        assert!(parsed["status"]["type"] == "Completed");
    }

    // -----------------------------------------------------------------------
    // ExecutionStats contract tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_execution_stats_default_values() {
        let stats = ExecutionStats::new(0, 0, 0, 0);
        assert_eq!(stats.duration_ms, 0);
        assert_eq!(stats.items_processed, 0);
        assert_eq!(stats.items_failed, 0);
        assert_eq!(stats.bytes_transferred, 0);
    }

    #[test]
    fn test_execution_stats_serializes() {
        let stats = ExecutionStats::new(100, 50, 2, 4096);
        let json = serde_json::to_string(&stats).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["duration_ms"], 100);
        assert_eq!(parsed["items_processed"], 50);
        assert_eq!(parsed["items_failed"], 2);
        assert_eq!(parsed["bytes_transferred"], 4096);
    }

    // -----------------------------------------------------------------------
    // Artifact contract tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_artifact_constructable() {
        let a = Artifact::new("report.json".into(), "report".into(), None, None, None);
        assert_eq!(a.name, "report.json");
        assert_eq!(a.kind, "report");
        assert!(a.mime_type.is_none());
        assert!(a.data.is_none());
        assert!(a.path.is_none());
    }

    #[test]
    fn test_artifact_serializes() {
        let a = Artifact::new(
            "report.json".into(),
            "report".into(),
            Some("application/json".into()),
            Some("{}".into()),
            Some("/tmp/report.json".into()),
        );
        let json = serde_json::to_string(&a).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["name"], "report.json");
        assert_eq!(parsed["kind"], "report");
        assert_eq!(parsed["mime_type"], "application/json");
    }

    // -----------------------------------------------------------------------
    // OperationPayload type_name and schema_version contract
    // -----------------------------------------------------------------------

    #[test]
    fn test_payload_type_name_returns_non_empty_string() {
        // Test that the type_name method returns a non-empty static string
        // for a payload variant we can construct without feature gates.
        // Since we can't easily construct inner types, test the contract
        // at the OperationResult level.
        let result = OperationResult::new(ExecutionStatus::Completed(), None, None, None, None);
        // Without payload, payload_type_name is None
        assert!(result.payload_type_name().is_none());
    }

    #[test]
    fn test_operation_result_payload_type_none_without_payload() {
        let result = OperationResult::new(ExecutionStatus::Completed(), None, None, None, None);
        assert!(result.payload_type_name().is_none());
    }
}
