#!/usr/bin/env python3
"""Sketch: Python integrator session (requires maturin-built eggsec)."""

from __future__ import annotations

import uuid

# import eggsec
#
# correlation_id = str(uuid.uuid4())
# scope = eggsec.Scope.allow_hosts(["127.0.0.1"])
# engine = eggsec.Engine(scope=scope, correlation_id=correlation_id)
#
# # Stable operations only — see docs/python/domain-maturity.md
# result = engine.run_scan_ports("127.0.0.1", [22, 80], scope)
# print(result.open_ports)


def main() -> None:
    print("correlation_id example:", uuid.uuid4())
    print("Install eggsec-python and uncomment the session block to run.")


if __name__ == "__main__":
    main()