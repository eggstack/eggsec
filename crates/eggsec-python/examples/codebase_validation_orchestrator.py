#!/usr/bin/env python3
"""Reference harness: external SARIF → eggsec validation plan → ledger-backed runs.

Not shipped as a library dependency. Parses Semgrep/CodeQL SARIF, maps findings to
stable eggsec operations (see docs/workflows/codebase-to-runtime-validation.md), and
writes a merge-friendly manifest.

Environment:
  EGGSEC_ALLOW_LOOPBACK_FIXTURE=1  — loopback staging targets
  EGGSEC_STAGING_URL               — operator-owned staging base URL (required for dynamic ops)
  EGGSEC_LEDGER_PATH               — append execution ledger rows
  EGGSEC_REPO_ROOT                 — git root for scan_git_secrets / generate_sbom

Usage:
  python codebase_validation_orchestrator.py --sarif ../fixtures/sarif/semgrep-minimal.sarif.json --dry-run
  EGGSEC_ALLOW_LOOPBACK_FIXTURE=1 EGGSEC_STAGING_URL=http://127.0.0.1/ \\
    python codebase_validation_orchestrator.py --sarif ../fixtures/sarif/semgrep-minimal.sarif.json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

# Reuse standalone bridge parsers when running from the eggsec repo.
_REPO_BRIDGE = Path(__file__).resolve().parents[3] / "scripts" / "codebase-bridge"
if _REPO_BRIDGE.is_dir():
    sys.path.insert(0, str(_REPO_BRIDGE))
from sarif_findings import NormalizedFinding, load_sarif_findings  # noqa: E402


def _staging_host(url: str) -> str:
    parsed = urlparse(url)
    return parsed.hostname or parsed.path.split("/")[0]


def _build_manifest(
    *,
    correlation_id: str,
    findings: list[NormalizedFinding],
    executions: list[dict[str, Any]],
    repo_root: str,
    staging_url: str | None,
) -> dict[str, Any]:
    return {
        "contract_version": "1.0.0",
        "workflow": "codebase-to-runtime-validation",
        "correlation_id": correlation_id,
        "declared_staging_url": staging_url,
        "harness": {
            "run_id": correlation_id,
            "repo_root": repo_root,
            "task_label": "codebase-validation-orchestrator",
        },
        "static_findings": [asdict(f) for f in findings],
        "executions": executions,
    }


def _plan_executions(
    findings: list[NormalizedFinding],
    *,
    repo_root: str,
    staging_url: str | None,
    dry_run: bool,
) -> list[dict[str, Any]]:
    planned: list[dict[str, Any]] = []
    repo_ops_done: set[str] = set()

    def add(op: str, target: str, finding_ids: list[str], note: str | None = None) -> None:
        planned.append(
            {
                "operation_id": op,
                "target": target,
                "finding_ids": finding_ids,
                "dry_run": dry_run,
                "note": note,
            }
        )

    by_op: dict[str, list[str]] = {}
    for f in findings:
        if not f.suggested_operation:
            planned.append(
                {
                    "operation_id": None,
                    "target": None,
                    "finding_ids": [f.finding_id],
                    "validation_outcome": "not_validated",
                    "note": "no mapped dynamic strategy",
                }
            )
            continue
        by_op.setdefault(f.suggested_operation, []).append(f.finding_id)

    for op, fids in by_op.items():
        if op in ("scan_git_secrets", "generate_sbom"):
            if op in repo_ops_done:
                continue
            repo_ops_done.add(op)
            add(op, repo_root, fids)
        elif op == "browser_dom_xss":
            add(
                op,
                staging_url or "",
                fids,
                note="requires engine `browser` feature; provisional — skip if unavailable",
            )
        else:
            if not staging_url:
                for fid in fids:
                    planned.append(
                        {
                            "operation_id": op,
                            "target": None,
                            "finding_ids": [fid],
                            "validation_outcome": "not_validated",
                            "note": "set EGGSEC_STAGING_URL for operator-owned staging",
                        }
                    )
                continue
            add(op, staging_url, fids)

    return planned


def _execute_plan(engine: Any, plan: list[dict[str, Any]]) -> None:
    from eggsec import (
        EndpointScanRequest,
        FuzzRequest,
        GitSecretsScanRequest,
        SbomRequest,
        TlsInspectRequest,
        WafDetectRequest,
    )

    for step in plan:
        op = step.get("operation_id")
        if not op or step.get("dry_run"):
            continue
        target = step.get("target") or ""
        if op == "scan_git_secrets":
            engine.run_git_secrets(GitSecretsScanRequest(target, max_commits=100))
        elif op == "generate_sbom":
            engine.run_sbom(SbomRequest(target, format="cyclonedx"))
        elif op == "detect_waf":
            engine.run_waf_detect(WafDetectRequest(target))
        elif op == "inspect_tls":
            engine.run_tls_inspect(TlsInspectRequest(_staging_host(target)))
        elif op == "scan_endpoints":
            engine.run_endpoint_scan(EndpointScanRequest(target))
        elif op == "fuzz_http":
            engine.run_fuzz(FuzzRequest(target, payload_type="sql"))
        elif op == "browser_dom_xss":
            print("skip: browser DOM XSS requires optional `browser` feature", file=sys.stderr)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sarif", type=Path, required=True, help="Semgrep or CodeQL SARIF")
    parser.add_argument("--tool", choices=("semgrep", "codeql"), help="Normalize tool name")
    parser.add_argument("--repo", type=Path, default=Path(os.environ.get("EGGSEC_REPO_ROOT", ".")))
    parser.add_argument("--dry-run", action="store_true", help="Plan only; no engine dispatch")
    parser.add_argument("-o", "--manifest", type=Path, help="Write manifest JSON")
    args = parser.parse_args()

    tool_override = {"semgrep": "Semgrep OSS", "codeql": "CodeQL"}.get(args.tool or "", None)
    findings = load_sarif_findings(args.sarif, tool_override=tool_override)
    correlation_id = os.environ.get("EGGSEC_CORRELATION_ID", str(uuid.uuid4()))
    staging_url = os.environ.get("EGGSEC_STAGING_URL")
    repo_root = str(args.repo.resolve())

    plan = _plan_executions(
        findings,
        repo_root=repo_root,
        staging_url=staging_url,
        dry_run=args.dry_run,
    )

    if not args.dry_run:
        from eggsec import Engine
        from eggsec.scope import Scope, ScopeRule

        hosts = ["127.0.0.1"]
        if staging_url:
            hosts.append(_staging_host(staging_url))
        scope = Scope(
            allowed_targets=[ScopeRule(pattern=h) for h in hosts if h],
            require_explicit_scope=True,
        )
        engine = Engine(
            scope,
            mode="manual",
            correlation_id=correlation_id,
            actor_label="codebase-validation-orchestrator",
            ledger_path=os.environ.get("EGGSEC_LEDGER_PATH"),
        )
        _execute_plan(engine, plan)

    manifest = _build_manifest(
        correlation_id=correlation_id,
        findings=findings,
        executions=plan,
        repo_root=repo_root,
        staging_url=staging_url,
    )

    out_path = args.manifest or Path(f"codebase-validation-{correlation_id}.manifest.json")
    with out_path.open("w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
        f.write("\n")

    print(f"findings={len(findings)} planned_steps={len(plan)} manifest={out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())