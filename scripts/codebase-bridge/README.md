# Codebase bridge scripts (out of engine)

Standalone helpers for the **codebase ↔ runtime validation** workflow
([`docs/workflows/codebase-to-runtime-validation.md`](../../docs/workflows/codebase-to-runtime-validation.md)).
They do not import the eggsec engine and are not shipped on PyPI.

| Script | Role |
|--------|------|
| [`sarif_findings.py`](sarif_findings.py) | Parse Semgrep/CodeQL SARIF 2.1.0 into normalized finding records |
| [`merge_validation_sarif.py`](merge_validation_sarif.py) | Merge static + eggsec dynamic SARIF with provenance properties |

## Semgrep adapter

Export SARIF from CI, then normalize:

```bash
semgrep scan --config auto --sarif -o semgrep.sarif .
python3 scripts/codebase-bridge/sarif_findings.py semgrep.sarif --tool semgrep
```

## CodeQL adapter

After `codeql database analyze … --format=sarifv2.1.0`:

```bash
python3 scripts/codebase-bridge/sarif_findings.py codeql.sarif --tool codeql
```

## Merge for review

```bash
python3 scripts/codebase-bridge/merge_validation_sarif.py \
  --static semgrep.sarif \
  --dynamic reports/eggsec-dynamic.sarif \
  --correlation-id ci-run-42 \
  -o merged.sarif
```

Dynamic runs should tag results with `validation.run_id` and `validation.parent_finding_id`
(see workflow doc). The merge script preserves `tool.driver.name` for each run.