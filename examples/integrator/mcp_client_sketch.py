#!/usr/bin/env python3
"""Sketch: outer agent calling eggsec MCP over STDIO (no live targets)."""

from __future__ import annotations

import json
import subprocess
import uuid

# Pseudo-code: spawn `eggsec mcp-serve --stdio --scope /path/to/scope.toml`
# and exchange newline-delimited JSON-RPC messages on stdin/stdout.


def jsonrpc_request(method: str, params: dict | None, correlation_id: str) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": correlation_id,  # harness turn id → eggsec audit correlation_id
        "method": method,
        "params": params or {},
    }


def main() -> None:
    correlation_id = str(uuid.uuid4())
    init = jsonrpc_request("initialize", {}, correlation_id)
    list_tools = jsonrpc_request(
        "tools/list",
        {"api_key": "configured-key"},
        correlation_id,
    )
    # Example call shape only — use loopback scope + fixtures in real tests.
    call = jsonrpc_request(
        "tools/call",
        {
            "api_key": "configured-key",
            "name": "scan-ports",
            "arguments": {"target": "127.0.0.1"},
        },
        correlation_id,
    )
    print("initialize:", json.dumps(init))
    print("tools/list:", json.dumps(list_tools))
    print("tools/call:", json.dumps(call))
    # process = subprocess.Popen(
    #     ["eggsec", "mcp-serve", "--stdio", "--scope", "examples/scope-localhost.toml"],
    #     stdin=subprocess.PIPE,
    #     stdout=subprocess.PIPE,
    #     text=True,
    # )


if __name__ == "__main__":
    main()