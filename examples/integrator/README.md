# Integrator examples (documentation only)

These samples illustrate harness patterns from [`docs/INTEGRATOR_GUIDE.md`](../../docs/INTEGRATOR_GUIDE.md). They do not connect to real targets.

- `mcp_client_sketch.py` — STDIO MCP `tools/call` with a stable `correlation_id` JSON-RPC `id`.
- `python_session_sketch.py` — Python `Engine` with scope and correlation kwargs.

Build eggsec with MCP features before adapting:

```bash
cargo build --release -p eggsec-cli --features rest-api
```