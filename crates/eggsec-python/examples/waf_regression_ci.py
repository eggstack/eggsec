#!/usr/bin/env python3
"""CI-oriented WAF regression using stable Python ops (detect + validate only).

Set EGGSEC_ALLOW_LOOPBACK_FIXTURE=1 for 127.0.0.1 fixtures.
"""

from __future__ import annotations

import json
import os
import sys

from eggsec import Engine
from eggsec.scope import Scope, ScopeRule


def main() -> int:
    target = os.environ.get("EGGSEC_WAF_TARGET", "http://127.0.0.1/")
    baseline_path = os.environ.get("EGGSEC_WAF_BASELINE")

    scope = Scope(
        allowed_targets=[ScopeRule(pattern="127.0.0.1")],
        require_explicit_scope=True,
    )
    engine = Engine(
        scope,
        mode="manual",
        correlation_id="waf-regression-ci",
        actor_label="eggsec-python-examples",
        ledger_path=os.environ.get("EGGSEC_LEDGER_PATH"),
    )

    detection = engine.run_waf_detect(target)
    print("detect_waf:", getattr(detection, "waf_name", None))

    validation = engine.run_waf_validate(target, test_type="headers")
    print("validate_waf cases:", len(getattr(validation, "results", []) or []))

    if baseline_path and os.path.isfile(baseline_path):
        with open(baseline_path, encoding="utf-8") as f:
            baseline = json.load(f)
        print("baseline_id:", baseline.get("baseline_id"))
        print(
            "Note: apply CLI `eggsec waf --regression --baseline` for full matrix + SARIF gate."
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())