#!/usr/bin/env python3
"""Merge static (Semgrep/CodeQL) and eggsec dynamic SARIF runs with provenance."""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from pathlib import Path
from typing import Any


def _load(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as f:
        return json.load(f)


def _tag_dynamic_run(run: dict[str, Any], correlation_id: str, run_id: str) -> dict[str, Any]:
    tagged = dict(run)
    results = []
    for result in run.get("results", []):
        r = dict(result)
        props = dict(r.get("properties") or {})
        props.setdefault("validation.run_id", run_id)
        props.setdefault("validation.correlation_id", correlation_id)
        if "validation.parent_finding_id" not in props:
            parent = props.get("parentFindingId") or props.get("eggsec.parent_finding_id")
            if parent:
                props["validation.parent_finding_id"] = parent
        r["properties"] = props
        results.append(r)
    tagged["results"] = results
    driver = tagged.setdefault("tool", {}).setdefault("driver", {})
    driver.setdefault("name", "eggsec")
    return tagged


def merge(
    static_doc: dict[str, Any],
    dynamic_doc: dict[str, Any],
    *,
    correlation_id: str,
    run_id: str | None = None,
) -> dict[str, Any]:
    run_id = run_id or str(uuid.uuid4())
    merged: dict[str, Any] = {
        "version": "2.1.0",
        "$schema": static_doc.get("$schema") or dynamic_doc.get("$schema"),
        "runs": [],
    }
    for run in static_doc.get("runs", []):
        merged["runs"].append(run)
    for run in dynamic_doc.get("runs", []):
        merged["runs"].append(_tag_dynamic_run(run, correlation_id, run_id))
    merged["properties"] = {
        "eggsec.merge": {
            "correlation_id": correlation_id,
            "dynamic_run_id": run_id,
            "static_run_count": len(static_doc.get("runs", [])),
            "dynamic_run_count": len(dynamic_doc.get("runs", [])),
        }
    }
    return merged


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--static", type=Path, required=True, help="Static SARIF (Semgrep/CodeQL)")
    parser.add_argument("--dynamic", type=Path, required=True, help="eggsec-exported SARIF")
    parser.add_argument("--correlation-id", required=True, help="Harness correlation id")
    parser.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        static_doc = _load(args.static)
        dynamic_doc = _load(args.dynamic)
        out = merge(static_doc, dynamic_doc, correlation_id=args.correlation_id)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("w", encoding="utf-8") as f:
            json.dump(out, f, indent=2)
            f.write("\n")
    except (OSError, json.JSONDecodeError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(f"wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())