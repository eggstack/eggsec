# ADR-0006 knowledge corpus publication deferral

See [`plans/adrs/ADR-0006-knowledge-corpus-publication.md`](../plans/adrs/ADR-0006-knowledge-corpus-publication.md).

Eggsec keeps attack payload corpora and service fingerprint tables as **in-tree workspace leaves** (`eggsec-payloads`, `eggsec-service-db`, `eggsec-secrets`, `eggsec-udp-scan`) reached only through engine facades.

Publication to standalone crates.io packages remains **deferred** until all ADR-0006 conditions are met:

1. Corpus refresh pipelines are documented and guarded (see [`architecture/knowledge_corpus.md`](../architecture/knowledge_corpus.md)).
2. Supply-chain review records owners and review-by dates for any external publication.
3. No integrator requires out-of-process corpus I/O for the stable 22-op Python surface.

NSE script corpora for authoring live in the **`eggsec-nse`** repository (`tests/fixtures/nse_corpus/`); engine consumers use registry `eggsec-nse`, not a split payload crate.