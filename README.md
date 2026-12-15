# academici/ai-core

Shared JSON Schema Draft 2020-12 contracts, golden vectors, and minimal cross-language bindings for `academici/orch`, `academici/planner`, and `academici/skills`.

## Layout

- `schemas/v1/` — Canonical JSON Schema Draft 2020-12 contract definitions.
- `vectors/v1/` — Cross-language golden test vectors.
- `python/src/ai_core/` — Python package (`ai_core`, distribution `academici-ai-core`) with offline schema loading and validation.
- `rust/` — Rust crate (`ai-core-schemas`).
- `tests/` — Offline layout and schema validation tests.

## Local Checks

```bash
uv run --frozen pytest -q tests/test_layout.py
cargo check --manifest-path Cargo.toml
```

## License

Dual-licensed under [MIT](LICENSE-MIT) OR [Apache-2.0](LICENSE-APACHE).
