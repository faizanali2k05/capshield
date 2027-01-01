# Changelog

## Unreleased — first PyPI release preparation

- Adopt the distinct distribution, CLI and import name `structveil`; keep the source repository path.

- Expand common credential keys and normalize separator/case variants.
- Add opt-in wildcard paths, immutable policy configuration and value-free audit counts.
- Replace unsupported objects and non-finite values, drop non-string keys, handle memoryview.
- Bound traversal with a fail-closed node budget and validated depth limit.
- Add offline JSON CLI with exact/wildcard pointers, input size limit and audit summaries.
- Add regression tests, static checks and guarded PyPI Trusted Publishing.

## 0.1.0 — 2026-10-14

- Added recursive key/path redaction, reusable policies, byte summaries, and depth limits.
