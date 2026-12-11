use std::io::{BufRead, Write};
use std::path::PathBuf;

use anyhow::Context;

use crate::cli::audit::AuditExportArgs;
use crate::commands::handlers::CommandContext;

pub async fn handle_audit_export(
    ctx: &CommandContext,
    args: AuditExportArgs,
) -> anyhow::Result<()> {
    let path = args
        .ledger
        .or_else(|| ctx.config.ledger.path.clone())
        .unwrap_or_else(default_ledger_path);

    let filter = args.correlation_id.as_deref();
    let mut lines_out = Vec::new();
    if path.exists() {
        let file = std::fs::File::open(&path)
            .with_context(|| format!("open ledger file {}", path.display()))?;
        let reader = std::io::BufReader::new(file);
        for line in reader.lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            if let Some(corr) = filter {
                if !line.contains(corr) {
                    continue;
                }
            }
            lines_out.push(line);
        }
    }

    let body = lines_out.join("\n");
    if let Some(out_path) = args.output {
        std::fs::write(&out_path, format!("{body}\n"))
            .with_context(|| format!("write export to {out_path}"))?;
    } else {
        let mut stdout = std::io::stdout().lock();
        if !body.is_empty() {
            writeln!(stdout, "{body}")?;
        }
    }
    Ok(())
}

fn default_ledger_path() -> PathBuf {
    directories::ProjectDirs::from("com", "eggsec", "eggsec")
        .map(|d| d.data_local_dir().join("execution-ledger.jsonl"))
        .unwrap_or_else(|| PathBuf::from("execution-ledger.jsonl"))
}
