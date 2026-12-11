use clap::Args;
use std::path::PathBuf;

const AUDIT_EXPORT_ABOUT: &str = "Export durable execution ledger rows as JSONL.";

#[derive(Args)]
pub struct AuditArgs {
    #[command(subcommand)]
    pub command: AuditCommand,
}

#[derive(clap::Subcommand)]
pub enum AuditCommand {
    #[command(about = AUDIT_EXPORT_ABOUT)]
    Export(AuditExportArgs),
}

#[derive(Args)]
pub struct AuditExportArgs {
    /// Ledger JSONL file (default: configured path or platform data dir).
    #[arg(long)]
    pub ledger: Option<PathBuf>,

    /// Emit only rows whose correlation_id matches (substring filter on JSONL).
    #[arg(long)]
    pub correlation_id: Option<String>,

    #[arg(short = 'o', long, help = "Write export to file instead of stdout")]
    pub output: Option<String>,
}
