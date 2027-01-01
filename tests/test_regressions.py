from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest

from structveil import RedactionPolicy, redact
from structveil.cli import main


@pytest.mark.parametrize(
    "key",
    [
        "api-key",
        "API_KEY",
        "apiKey",
        "Api Key",
        "api.key",
        "APIKEY",
        "proxyAuthorization",
        "AWSSecretAccessKey",
    ],
)
def test_key_variants(key: str) -> None:
    assert redact({key: "synthetic-secret"}) == {key: "[REDACTED]"}


def test_wildcards_match_all_indexes_without_mutation() -> None:
    source = {"users": [{"email": "a@example.invalid"}, {"email": "b@example.invalid"}]}
    policy = RedactionPolicy(wildcard_paths=frozenset({("users", "*", "email")}))
    assert policy.apply(source) == {"users": [{"email": "[REDACTED]"}, {"email": "[REDACTED]"}]}
    assert source["users"][0]["email"] == "a@example.invalid"


def test_literal_star_exact_path() -> None:
    assert redact({"*": "a", "other": "b"}, paths={("*",)}) == {"*": "[REDACTED]", "other": "b"}


def test_root_wildcard_path() -> None:
    assert redact({"x": 1, "y": 2}, wildcard_paths={("*",)}) == {
        "x": "[REDACTED]",
        "y": "[REDACTED]",
    }


def test_unknown_object_never_returns_or_formats_original() -> None:
    class Secret:
        def __repr__(self) -> str:
            raise AssertionError("repr must not run")

        def __str__(self) -> str:
            raise AssertionError("str must not run")

    assert redact({"value": Secret()}) == {"value": "[UNSUPPORTED]"}


def test_non_string_keys_dropped() -> None:
    assert redact({b"synthetic-secret": "value", "ok": 1}) == {"ok": 1}


def test_nonfinite_numbers_and_memoryview() -> None:
    result = redact({"number": float("nan"), "memory": memoryview(b"secret")})
    assert result == {"number": "[UNSUPPORTED]", "memory": "<bytes:6>"}
    json.dumps(result, allow_nan=False)


def test_node_budget_discards_partial_result() -> None:
    result = RedactionPolicy(max_nodes=2).apply_with_report({"first": 1, "second": "x"})
    assert result.value == "[NODE_LIMIT]"
    assert result.stats.node_limit_hit
    assert result.stats.visited_nodes == 2


def test_value_free_report_and_shared_references() -> None:
    shared = {"password": "synthetic-secret"}
    result = RedactionPolicy().apply_with_report([shared, shared])
    assert result.value == [{"password": "[REDACTED]"}, {"password": "[REDACTED]"}]
    assert result.stats.redacted_values == 2
    assert result.stats.cycles == 0
    assert "synthetic-secret" not in json.dumps(asdict(result.stats))


@pytest.mark.parametrize(
    "kwargs", [{"max_depth": -1}, {"max_depth": 101}, {"max_nodes": 0}, {"keys": frozenset({" "})}]
)
def test_invalid_policy_rejected(kwargs: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        RedactionPolicy(**kwargs)


def test_cli_pointer_and_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "input.json"
    path.write_text('{"apiKey":"secret","users":[{"email":"hidden"}],"a/b":"secret"}')
    assert (
        main([str(path), "--path", "/a~1b", "--wildcard-path", "/users/*/email", "--report"]) == 0
    )
    output = capsys.readouterr()
    assert json.loads(output.out) == {
        "apiKey": "[REDACTED]",
        "users": [{"email": "[REDACTED]"}],
        "a/b": "[REDACTED]",
    }
    assert json.loads(output.err)["redacted_values"] == 3
    assert "secret" not in output.out + output.err


@pytest.mark.parametrize(
    "payload", ['{"password":"secret","password":"secret"}', "NaN", '{"value":1e999}', "{secret"]
)
def test_cli_rejects_bad_input_without_leaking(
    payload: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "input.json"
    path.write_text(payload)
    assert main([str(path)]) == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert "secret" not in output.err


def test_cli_budget_limits(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "input.json"
    path.write_text('{"a":1,"b":2}')
    assert main([str(path), "--max-nodes", "2"]) == 1
    assert json.loads(capsys.readouterr().out) == "[NODE_LIMIT]"
    assert main([str(path), "--max-bytes", "2"]) == 2
