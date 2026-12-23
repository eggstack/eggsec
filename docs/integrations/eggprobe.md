# eggprobe integration

[eggprobe](https://github.com/eggstack/eggprobe) emits JSON network diagnostic reports (schema 0.4): DNS, TCP, TLS, Eggfetch HTTP, Eggress-routed paths, and `compare`.

Eggsec `doctor` stays hermetic for platform/feature prerequisites. For optional path evidence, use:

```bash
eggsec doctor --network-plan /path/to/plan.json
```

When `eggprobe` is on `PATH`, eggsec shells out to `eggprobe run <plan>` after platform checks. No engine dependency on `eggprobe-core`.

## Pipelines

Operators may run `eggprobe run` before a scan and attach the report JSON to scan evidence manually, or merge reports in orchestration outside eggsec.