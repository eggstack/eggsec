#!/usr/bin/env python3
"""Export a JSON catalog of TUI TabSpec metadata for the web UI.

Reads `crates/eggsec-tui/src/tabs/spec.rs` (stable_id, title, category, feature,
operation) and writes `web-ui/src/catalog/tab-catalog.json`.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = ROOT / "crates/eggsec-tui/src/tabs/spec.rs"
OUT = ROOT / "web-ui/src/catalog/tab-catalog.json"


def main() -> None:
    text = SPEC.read_text(encoding="utf-8")
    entries = []
    blocks = re.split(r"TabSpec\s*\{", text)[1:]
    for block in blocks:
        def grab(name: str) -> str | None:
            m = re.search(rf"{name}:\s*Tab::(\w+)", block)
            if m:
                return m.group(1)
            m = re.search(rf'{name}:\s*"([^"]*)"', block)
            if m:
                return m.group(1)
            m = re.search(rf"{name}:\s*TabCategory::(\w+)", block)
            if m:
                return m.group(1)
            m = re.search(rf'{name}:\s*Some\("([^"]*)"\)', block)
            if m:
                return m.group(1)
            if re.search(rf"{name}:\s*None", block):
                return None
            return None

        stable_id = grab("stable_id")
        title = grab("title")
        if not stable_id or not title:
            continue
        entries.append(
            {
                "stable_id": stable_id,
                "title": title,
                "category": grab("category"),
                "feature": grab("feature"),
                "operation": grab("operation"),
                "tab": grab("tab"),
            }
        )

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"tabs": entries}, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(entries)} tab entries to {OUT}")


if __name__ == "__main__":
    main()