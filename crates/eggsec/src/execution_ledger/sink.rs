//! Ledger sink implementations and global registry.

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use eggsec_report_model::execution_ledger::ExecutionLedgerRecord;
use parking_lot::Mutex;

use crate::config::LedgerConfig;

/// Append-only execution ledger sink.
pub trait LedgerSink: Send + Sync {
    fn append(&self, record: &ExecutionLedgerRecord) -> std::io::Result<()>;
}

#[derive(Debug)]
pub struct NoopLedgerSink;

impl LedgerSink for NoopLedgerSink {
    fn append(&self, _record: &ExecutionLedgerRecord) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct MemoryLedgerSink {
    lines: Mutex<Vec<String>>,
}

impl MemoryLedgerSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn lines(&self) -> Vec<String> {
        self.lines.lock().clone()
    }

    pub fn lines_matching(&self, correlation_id: Option<&str>) -> Vec<String> {
        let lines = self.lines.lock();
        match correlation_id {
            None => lines.clone(),
            Some(corr) => lines
                .iter()
                .filter(|line| line.contains(corr))
                .cloned()
                .collect(),
        }
    }
}

impl LedgerSink for MemoryLedgerSink {
    fn append(&self, record: &ExecutionLedgerRecord) -> std::io::Result<()> {
        let line = serde_json::to_string(record)?;
        self.lines.lock().push(line);
        Ok(())
    }
}

/// Writes JSONL to disk with simple size-based rotation.
pub struct AppendFileLedgerSink {
    path: PathBuf,
    max_file_bytes: u64,
    writer: Mutex<BufWriter<File>>,
}

impl AppendFileLedgerSink {
    pub fn open(path: PathBuf, max_file_bytes: u64) -> std::io::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        Self::maybe_rotate(&path, max_file_bytes)?;
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Self {
            path,
            max_file_bytes,
            writer: Mutex::new(BufWriter::new(file)),
        })
    }

    fn maybe_rotate(path: &Path, max_file_bytes: u64) -> std::io::Result<()> {
        if max_file_bytes == 0 {
            return Ok(());
        }
        let metadata = std::fs::metadata(path);
        if let Ok(meta) = metadata {
            if meta.len() >= max_file_bytes {
                let rotated = path.with_extension("jsonl.1");
                let _ = std::fs::rename(path, rotated);
            }
        }
        Ok(())
    }
}

impl LedgerSink for AppendFileLedgerSink {
    fn append(&self, record: &ExecutionLedgerRecord) -> std::io::Result<()> {
        Self::maybe_rotate(&self.path, self.max_file_bytes)?;
        let line = serde_json::to_string(record)?;
        let mut writer = self.writer.lock();
        writeln!(writer, "{line}")?;
        writer.flush()?;
        Ok(())
    }
}

/// Emits structured tracing when ledger rows are written (always composed in production).
pub struct TracingBridgeLedgerSink<S: LedgerSink> {
    inner: S,
}

impl<S: LedgerSink> TracingBridgeLedgerSink<S> {
    pub fn new(inner: S) -> Self {
        Self { inner }
    }
}

impl<S: LedgerSink> LedgerSink for TracingBridgeLedgerSink<S> {
    fn append(&self, record: &ExecutionLedgerRecord) -> std::io::Result<()> {
        tracing::debug!(
            execution_id = %record.execution_id,
            phase = ?record.phase,
            operation = ?record.operation_id,
            "execution ledger"
        );
        self.inner.append(record)
    }
}

static GLOBAL_LEDGER: parking_lot::Mutex<Option<Arc<dyn LedgerSink>>> =
    parking_lot::Mutex::new(None);

pub fn configure_global_ledger(sink: Option<Arc<dyn LedgerSink>>) {
    *GLOBAL_LEDGER.lock() = sink;
}

pub fn global_ledger_sink() -> Option<Arc<dyn LedgerSink>> {
    GLOBAL_LEDGER.lock().clone()
}

pub fn configure_ledger_from_config(config: &LedgerConfig) -> std::io::Result<()> {
    if config.disable {
        configure_global_ledger(Some(Arc::new(NoopLedgerSink)));
        return Ok(());
    }
    let path = config.path.clone().unwrap_or_else(default_ledger_path);
    let file = AppendFileLedgerSink::open(path, config.max_file_bytes)?;
    configure_global_ledger(Some(Arc::new(TracingBridgeLedgerSink::new(file))));
    Ok(())
}

fn default_ledger_path() -> PathBuf {
    directories::ProjectDirs::from("com", "eggsec", "eggsec")
        .map(|d| d.data_local_dir().join("execution-ledger.jsonl"))
        .unwrap_or_else(|| PathBuf::from("execution-ledger.jsonl"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use eggsec_report_model::execution_ledger::{LedgerActor, LedgerPhase};
    use tempfile::tempdir;

    fn sample_record() -> ExecutionLedgerRecord {
        ExecutionLedgerRecord {
            execution_id: "exec-1".to_string(),
            phase: LedgerPhase::Decision,
            timestamp: Utc::now(),
            correlation_id: None,
            actor: LedgerActor::default(),
            surface: None,
            profile: None,
            operation_id: Some("scan-ports".to_string()),
            target: None,
            audit_outcome: Some("allow".to_string()),
            policy_decision_id: None,
            policy_hash: None,
            scope: None,
            policy_snapshot: None,
            network: None,
            started_at: None,
            completed_at: None,
            runtime_outcome: None,
            finding_ids: vec![],
            artifact_refs: vec![],
        }
    }

    #[test]
    fn append_file_sink_writes_jsonl() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");
        let sink = AppendFileLedgerSink::open(path.clone(), 1024 * 1024).unwrap();
        sink.append(&sample_record()).unwrap();
        drop(sink);
        let text = std::fs::read_to_string(path).unwrap();
        assert!(text.contains("exec-1"));
    }

    #[test]
    fn file_rotation_when_over_limit() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");
        std::fs::write(&path, "x".repeat(10)).unwrap();
        let sink = AppendFileLedgerSink::open(path.clone(), 5).unwrap();
        sink.append(&sample_record()).unwrap();
        assert!(dir.path().join("ledger.jsonl.1").exists());
    }
}
