# eggreplay integration

[eggreplay](https://github.com/eggstack/eggreplay) provides HTTP semantic record/replay and regression over `.eggr` fixtures. Eggsec does not embed eggreplay; use it as an **external harness** that shells out to eggsec or compares recorded traffic against eggsec-driven runs.

## When to use eggreplay vs eggsec proxy

| Tool | Role |
|------|------|
| eggreplay | Fixture recording, semantic diff, regression corpora for eggstack HTTP stacks |
| eggsec-web-proxy | Defense-lab assessment proxy (rules, evidence bundles, MCP) |

Do not replace `eggsec-web-proxy` with eggreplay `intercept` — different threat models (see consolidation review).

## CI pattern

1. Record or maintain `.eggr` corpora in the eggreplay repository.
2. Run `eggreplay test` / `diff` with workloads that invoke `eggsec` CLI or MCP tools against lab EggServe + fixtures.
3. Keep eggsec SARIF/JSON outputs as the scanner contract; eggreplay `.eggr` schema stays separate.

## Related

- [eggbench integration](./eggbench.md)
- WAF regression SARIF: `eggsec waf regression` and `crates/eggsec-output` SARIF helpers