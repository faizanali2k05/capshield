# StructVeil

**Structured-data redaction for logs, diagnostics and telemetry.**

StructVeil provides reusable privacy policies for mappings and sequences. It works
offline and has zero runtime dependencies.

[![CI](https://github.com/faizanali2k05/capshield/actions/workflows/ci.yml/badge.svg)](https://github.com/faizanali2k05/capshield/actions/workflows/ci.yml)

## Installation

Before the first PyPI release:

```bash
pip install git+https://github.com/faizanali2k05/capshield.git
```

After publication:

```bash
pip install structveil
```

## Python API

```python
from structveil import DEFAULT_SENSITIVE_KEYS, RedactionPolicy

policy = RedactionPolicy(
    keys=DEFAULT_SENSITIVE_KEYS | {"customer_pin"},
    wildcard_paths=frozenset({("users", "*", "email")}),
)

result = policy.apply_with_report({
    "Authorization": "synthetic-secret",
    "users": [{"email": "example@example.invalid", "name": "Ada"}],
})

assert result.value == {
    "Authorization": "[REDACTED]",
    "users": [{"email": "[REDACTED]", "name": "Ada"}],
}
assert result.stats.redacted_values == 2

# Use policy.apply(payload) if only the redacted payload is needed.
```

The original input is never mutated. Exact paths are literal tuples of
mapping keys or string sequence indexes. Wildcard paths are opt-in:
`*` matches exactly one key or index. Key names are casefolded and
normalized by removing separators, so `api_key`, `API-Key`, and
`apiKey` match the same default key.

Passing a custom `keys` set **replaces** the defaults. Union it with
`DEFAULT_SENSITIVE_KEYS` to preserve the common credential rules.

## Command line

```bash
printf '%s\n' '{"apiKey":"synthetic-secret","status":"ok"}' | structveil
structveil payload.json --key customer_pin --wildcard-path '/users/*/email'
structveil payload.json --path '/customer/contact' --report
```

JSON output goes to standard output. The optional value-free audit summary goes
to standard error. Paths use JSON Pointer escaping (`~1` for slash and `~0`
for tilde). Files and stdin are supported. Exit codes: 0 for a processed payload,
1 when the node budget is exhausted, 2 for invalid input or configuration.

## Integrate before logging

```python
import logging
from structveil import RedactionPolicy

logger = logging.getLogger(__name__)
policy = RedactionPolicy(wildcard_paths=frozenset({("customers", "*", "email")}))
logger.info("request completed", extra={"payload": policy.apply({"token": "synthetic-secret"})})
```

Apply the policy before the raw object reaches the logging or telemetry system.
Do not additionally log the unredacted payload.

## Bounded handling and privacy limitations

- A configurable depth limit (0–100, default 20) replaces deeper values.
- A node budget (default 10,000) replaces the **entire** output with
  `[NODE_LIMIT]` if exhausted, rather than returning a partially redacted payload.
- Cycles are replaced and shared acyclic references remain supported.
- Bytes, bytearrays and memoryviews are summarized by length.
- Unsupported objects and non-finite floats are replaced; non-string mapping
  keys are discarded. Arbitrary instances are never returned or formatted.
- CLI input defaults to an 8 MiB limit and rejects duplicate JSON object keys.

**This is a structured-data helper, not a guarantee that a payload is safe.**
Unmatched string contents and mapping key names are retained. It does not
detect all secrets or personally identifiable information in free-form text,
URLs, or dynamic key names. Custom mappings and sequences can execute Python
methods during iteration; do not pass hostile Python objects. A caller must
choose appropriate rules, review the output and ensure every logging path uses
the policy. Redaction is not anonymization or a compliance certification.

## Publishing

The manually triggered `.github/workflows/publish.yml` workflow tests and
builds the package, validates both distributions, and smoke-tests a clean
wheel installation. Its separate publish job uses PyPI Trusted Publishing.

Configure a pending publisher for project `structveil`, owner `faizanali2k05`,
repository `capshield`, workflow `publish.yml`, and environment `pypi`.
Protect the release environment and trigger publication on `main` only after
reviewing CI and confirming the name.

[MIT License](LICENSE)
