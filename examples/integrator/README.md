# Integrator examples (documentation only)

Harness patterns from [`docs/INTEGRATOR_GUIDE.md`](../../docs/INTEGRATOR_GUIDE.md). No live targets; snippets are illustrative only.

Build eggsec with MCP features before adapting:

```bash
cargo build --release -p eggsec-cli --features rest-api
```

## MCP client sketch (STDIO)

Use a string JSON-RPC `id` per harness turn so eggsec can copy it into audit `correlation_id`:

```python
import json
import uuid

def jsonrpc_request(method: str, params: dict | None, correlation_id: str) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": correlation_id,
        "method": method,
        "params": params or {},
    }

correlation_id = str(uuid.uuid4())
call = jsonrpc_request(
    "tools/call",
    {
        "api_key": "configured-key",
        "name": "scan-ports",
        "arguments": {"target": "127.0.0.1"},
    },
    correlation_id,
)
print(json.dumps(call))
# Spawn: eggsec mcp-serve --stdio --scope examples/scope-localhost.toml
```

## Python session sketch

```python
import uuid
import eggsec

correlation_id = str(uuid.uuid4())
scope = eggsec.Scope.allow_hosts(["127.0.0.1"])
engine = eggsec.Engine(scope=scope, correlation_id=correlation_id)
result = engine.run_scan_ports("127.0.0.1", [22, 80], scope)
```

Stable operations: [`docs/python/domain-maturity.md`](../../docs/python/domain-maturity.md).

## Codebase → runtime validation

Semgrep/CodeQL SARIF to eggsec dynamic checks (ledger + merged SARIF): [`docs/workflows/codebase-to-runtime-validation.md`](../../docs/workflows/codebase-to-runtime-validation.md).