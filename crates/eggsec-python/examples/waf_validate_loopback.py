#!/usr/bin/env python3
"""Validate WAF detection on an authorized loopback target (no attack payloads).

Requires: maturin develop from crates/eggsec-python with default features.
Set EGGSEC_ALLOW_LOOPBACK_FIXTURE=1 when using 127.0.0.1 fixtures.
"""

from __future__ import annotations

import os

from eggsec import Engine
from eggsec.scope import Scope, ScopeRule


def main() -> None:
    target = os.environ.get("EGGSEC_DEMO_TARGET", "http://127.0.0.1/")
    scope = Scope(
        allowed_targets=[ScopeRule(pattern="127.0.0.1")],
        require_explicit_scope=True,
    )
    engine = Engine(
        scope,
        mode="manual",
        correlation_id="example-waf-validate",
        actor_label="eggsec-python-examples",
    )
    # Stable op: passive WAF fingerprinting (see docs/python/domain-maturity.md).
    report = engine.run_waf_detect(target)
    print("waf-detect completed; signals:", len(getattr(report, "signatures", []) or []))


if __name__ == "__main__":
    main()