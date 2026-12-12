#!/usr/bin/env python3
"""Export a minimal SARIF bundle from a loopback port scan (evidence-only demo)."""

from __future__ import annotations

import json
import os
from pathlib import Path

from eggsec import Engine
from eggsec.scope import Scope, ScopeRule


def main() -> None:
    target = os.environ.get("EGGSEC_DEMO_TARGET", "127.0.0.1")
    scope = Scope(
        allowed_targets=[ScopeRule(pattern="127.0.0.1")],
        require_explicit_scope=True,
    )
    engine = Engine(scope, mode="manual")
    result = engine.run_port_scan(target, ports="80,443")
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {"driver": {"name": "eggsec", "informationUri": "https://github.com/eggstack/eggsec"}},
                "results": [
                    {
                        "ruleId": "eggsec.port-scan",
                        "message": {"text": f"port scan summary for {target}"},
                        "properties": {"open_ports": getattr(result, "open_ports", [])},
                    }
                ],
            }
        ],
    }
    out = Path(os.environ.get("EGGSEC_SARIF_OUT", "eggsec-demo.sarif.json"))
    out.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    print("wrote", out)


if __name__ == "__main__":
    main()