#!/usr/bin/env python3
"""Generate or verify docs/operations.json from ALL_OPERATION_METADATA.

Usage:
    python3 scripts/generate_operations_catalog.py
    python3 scripts/generate_operations_catalog.py --check

Requires a Rust toolchain; runs the eggsec-policy export test hook.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
OUTPUT = REPO_ROOT / "docs" / "operations.json"
MARKER = "EGGSEC_OPERATION_CATALOG_JSON:"


def export_catalog_json() -> str:
    env = os.environ.copy()
    env["EGGSEC_EXPORT_OPERATION_CATALOG"] = "1"
    proc = subprocess.run(
        [
            "cargo",
            "test",
            "-p",
            "eggsec-policy",
            "export_operation_catalog_json_line",
            "--",
            "--nocapture",
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        print(proc.stdout, file=sys.stderr)
        print(proc.stderr, file=sys.stderr)
        raise RuntimeError(f"cargo test failed with exit {proc.returncode}")

    for line in proc.stdout.splitlines():
        if line.startswith(MARKER):
            return line[len(MARKER) :]

    raise RuntimeError("export test did not emit catalog JSON (set EGGSEC_EXPORT_OPERATION_CATALOG=1)")


def normalize_json(text: str) -> str:
    """Canonical pretty JSON for stable diffs."""
    obj = json.loads(text)
    return json.dumps(obj, indent=2, sort_keys=True) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify docs/operations.json matches generated output (CI drift gate).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=OUTPUT,
        help=f"Output path (default: {OUTPUT})",
    )
    args = parser.parse_args()

    generated = normalize_json(export_catalog_json())

    if args.check:
        if not args.output.is_file():
            print(f"FAIL: missing {args.output}", file=sys.stderr)
            return 1
        committed = normalize_json(args.output.read_text(encoding="utf-8"))
        if committed != generated:
            print(
                f"FAIL: {args.output} drifts from ALL_OPERATION_METADATA — "
                "run python3 scripts/generate_operations_catalog.py",
                file=sys.stderr,
            )
            return 1
        print(f"PASS: {args.output} matches operation metadata ({json.loads(generated)['operation_count']} ops)")
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(generated, encoding="utf-8")
    count = json.loads(generated)["operation_count"]
    print(f"Wrote {args.output} ({count} operations)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())