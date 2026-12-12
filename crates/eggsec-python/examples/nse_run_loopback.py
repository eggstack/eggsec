#!/usr/bin/env python3
"""Run a built-in NSE script against loopback via stable Python `nse_run`.

Uses manual mode and native NSE host services (CLI/TUI parity). For MCP/REST
automation, hosts must use scope-bearing strict dispatch in the engine; see
docs/INTEGRATOR_GUIDE.md.
"""

from __future__ import annotations

import os

from eggsec import Engine
from eggsec.scope import Scope, ScopeRule


def main() -> None:
    target = os.environ.get("EGGSEC_DEMO_TARGET", "127.0.0.1")
    scope = Scope(
        allowed_targets=[ScopeRule(pattern="127.0.0.1")],
        require_explicit_scope=True,
    )
    engine = Engine(
        scope,
        mode="manual",
        correlation_id="example-nse-run",
        actor_label="eggsec-python-examples",
        ledger_path=os.environ.get("EGGSEC_LEDGER_PATH"),
    )
    report = engine.nse_run(target=target, script="default")
    print("nse_run status:", getattr(report, "compatibility", report))


if __name__ == "__main__":
    main()