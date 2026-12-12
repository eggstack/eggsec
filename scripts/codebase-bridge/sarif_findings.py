#!/usr/bin/env python3
"""Normalize Semgrep or CodeQL SARIF 2.1.0 into JSON finding records (no eggsec import)."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterator
# Harness-owned hints — not engine policy. See docs/workflows/codebase-to-runtime-validation.md.
RULE_TO_STRATEGY: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"secret|credential|api[_-]?key|password|token", re.I), "scan_git_secrets", "repo"),
    (re.compile(r"sqli|sql-injection|formatted-sql|nosql", re.I), "fuzz_http", "staging"),
    (re.compile(r"xss|cross-site-script|dom", re.I), "browser_dom_xss", "staging_provisional"),
    (re.compile(r"tls|ssl|certificate|weak-cipher", re.I), "inspect_tls", "staging"),
    (re.compile(r"dependency|cve|supply-chain|outdated", re.I), "generate_sbom", "repo"),
    (re.compile(r"admin|exposed-path|debug-endpoint", re.I), "scan_endpoints", "staging"),
    (re.compile(r"waf|firewall", re.I), "detect_waf", "staging"),
]


@dataclass
class NormalizedFinding:
    finding_id: str
    rule_id: str
    tool_name: str
    level: str
    message: str
    uri: str | None
    start_line: int | None
    suggested_operation: str | None
    target_surface: str | None
    validation_outcome: str = "pending"
    properties: dict[str, Any] = field(default_factory=dict)


def _tool_name(run: dict[str, Any], override: str | None) -> str:
    if override:
        return override
    driver = run.get("tool", {}).get("driver", {})
    name = driver.get("name") or driver.get("fullName") or "unknown"
    return str(name)


def _strategy_for_rule(rule_id: str, message: str) -> tuple[str | None, str | None]:
    haystack = f"{rule_id} {message}"
    for pattern, operation, surface in RULE_TO_STRATEGY:
        if pattern.search(haystack):
            return operation, surface
    return None, None


def _iter_results(sarif: dict[str, Any]) -> Iterator[tuple[dict[str, Any], dict[str, Any], str]]:
    for run in sarif.get("runs", []):
        tool = _tool_name(run, None)
        for result in run.get("results", []):
            yield run, result, tool


def _location_uri(result: dict[str, Any]) -> tuple[str | None, int | None]:
    locs = result.get("locations") or []
    if not locs:
        return None, None
    phys = locs[0].get("physicalLocation") or {}
    artifact = phys.get("artifactLocation") or {}
    uri = artifact.get("uri") or artifact.get("uriBaseId")
    region = phys.get("region") or {}
    line = region.get("startLine")
    return (str(uri) if uri else None, int(line) if line is not None else None)


def _stable_finding_id(tool: str, rule_id: str, uri: str | None, line: int | None) -> str:
    parts = "|".join([tool, rule_id, uri or "", str(line or "")])
    digest = hashlib.sha256(parts.encode()).hexdigest()[:16]
    return f"static-{digest}"


def load_sarif_findings(
    path: Path,
    *,
    tool_override: str | None = None,
) -> list[NormalizedFinding]:
    with path.open(encoding="utf-8") as f:
        sarif = json.load(f)
    version = sarif.get("version")
    if version != "2.1.0":
        raise ValueError(f"unsupported SARIF version: {version!r}")

    findings: list[NormalizedFinding] = []
    for _run, result, tool in _iter_results(sarif):
        tool_name = tool_override or tool
        rule_id = str(result.get("ruleId") or result.get("rule", {}).get("id") or "unknown")
        message = (result.get("message") or {}).get("text") or ""
        uri, line = _location_uri(result)
        op, surface = _strategy_for_rule(rule_id, message)
        props = dict(result.get("properties") or {})
        findings.append(
            NormalizedFinding(
                finding_id=_stable_finding_id(tool_name, rule_id, uri, line),
                rule_id=rule_id,
                tool_name=tool_name,
                level=str(result.get("level") or "note"),
                message=message,
                uri=uri,
                start_line=line,
                suggested_operation=op,
                target_surface=surface,
                properties=props,
            )
        )
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sarif", type=Path, help="Input SARIF 2.1.0 file")
    parser.add_argument("--tool", choices=("semgrep", "codeql"), help="Normalize tool.driver.name")
    args = parser.parse_args()
    override = {"semgrep": "Semgrep OSS", "codeql": "CodeQL"}.get(args.tool or "", None)
    try:
        findings = load_sarif_findings(args.sarif, tool_override=override)
    except (OSError, json.JSONDecodeError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    json.dump([asdict(f) for f in findings], sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())