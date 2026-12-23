# Eggpack release alignment

Eggsec producer releases should follow the same [eggpack](https://github.com/eggstack/eggpack) contract as eggfetch, eggreplay, and gregg.

## Rust qualification gate

Eggpack `qualify` / CI must invoke eggsec’s existing contract:

```bash
make check          # fmt, no-default checks, deny, clippy, unit tests, architecture guards
make release-check  # local release validation (see scripts/release-check.sh)
```

Python wheel (`eggsec-python`): `make check-python` when the wheel is part of the release.

## Manifest

See `packaging/eggsec.product.toml` for the producer manifest sketch consumed by eggpack tooling.

## Non-goals

- Replacing day-to-day `Makefile` developer workflows
- Coupling eggpack to eggsec operation metadata or scope enforcement