"""Bounded redaction for structured diagnostics, with value-free audit counts."""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

DEFAULT_SENSITIVE_KEYS = frozenset(
    {
        "access_token",
        "api_key",
        "authorization",
        "cookie",
        "client_secret",
        "password",
        "private_key",
        "refresh_token",
        "secret",
        "set-cookie",
        "token",
        "x-api-key",
        "proxy-authorization",
        "passwd",
        "passphrase",
        "session_token",
        "session_id",
        "aws_access_key_id",
        "aws_secret_access_key",
        "aws_session_token",
        "id_token",
        "credential",
        "credentials",
    }
)


def _normalize_key(key: str) -> str:
    return "".join(char for char in key.casefold() if char.isalnum())


@dataclass(frozen=True)
class RedactionStats:
    visited_nodes: int = 0
    redacted_values: int = 0
    cycles: int = 0
    depth_limited: int = 0
    unsupported_values: int = 0
    binary_values: int = 0
    non_string_keys: int = 0
    node_limit_hit: bool = False


@dataclass(frozen=True)
class RedactionResult:
    value: Any
    stats: RedactionStats


class _NodeLimit(Exception):
    """Internal signal: discard the partial result rather than expose raw input."""


@dataclass(frozen=True)
class RedactionPolicy:
    """Reusable rules for structured diagnostic payloads."""

    keys: frozenset[str] = field(default_factory=lambda: DEFAULT_SENSITIVE_KEYS)
    paths: frozenset[tuple[str, ...]] = field(default_factory=frozenset)
    replacement: str = "[REDACTED]"
    cycle_replacement: str = "[CYCLE]"
    max_depth: int = 20
    wildcard_paths: frozenset[tuple[str, ...]] = field(default_factory=frozenset)
    max_nodes: int = 10_000

    def __post_init__(self) -> None:
        if type(self.max_depth) is not int or not 0 <= self.max_depth <= 100:
            raise ValueError("max_depth must be an integer between 0 and 100")
        if type(self.max_nodes) is not int or self.max_nodes <= 0:
            raise ValueError("max_nodes must be a positive integer")
        if type(self.replacement) is not str or type(self.cycle_replacement) is not str:
            raise TypeError("replacement markers must be plain strings")
        keys = frozenset(self.keys)
        for key in keys:
            if type(key) is not str or not _normalize_key(key):
                raise ValueError("sensitive keys must be nonempty strings")
        object.__setattr__(self, "keys", keys)
        for attribute in ("paths", "wildcard_paths"):
            patterns = frozenset(getattr(self, attribute))
            for pattern in patterns:
                if not isinstance(pattern, tuple) or any(type(part) is not str for part in pattern):
                    raise TypeError("paths must be tuples of strings")
            object.__setattr__(self, attribute, patterns)

    def apply(self, value: Any) -> Any:
        return self.apply_with_report(value).value

    def apply_with_report(self, value: Any) -> RedactionResult:
        """Return a detached redacted result and counts that include no raw values."""
        keyset = {_normalize_key(key) for key in self.keys}
        active: set[int] = set()
        counts = {
            "visited_nodes": 0,
            "redacted_values": 0,
            "cycles": 0,
            "depth_limited": 0,
            "unsupported_values": 0,
            "binary_values": 0,
            "non_string_keys": 0,
        }

        def consume() -> None:
            if counts["visited_nodes"] >= self.max_nodes:
                raise _NodeLimit
            counts["visited_nodes"] += 1

        def matches(path: tuple[str, ...]) -> bool:
            return path in self.paths or any(
                len(pattern) == len(path)
                and all(a == "*" or a == b for a, b in zip(pattern, path, strict=True))
                for pattern in self.wildcard_paths
            )

        def visit(item: Any, path: tuple[str, ...], depth: int, sensitive: bool = False) -> Any:
            consume()
            if sensitive or matches(path):
                counts["redacted_values"] += 1
                return self.replacement
            if depth > self.max_depth:
                counts["depth_limited"] += 1
                return "[DEPTH_LIMIT]"
            if isinstance(item, (bytes, bytearray, memoryview)):
                counts["binary_values"] += 1
                size = item.nbytes if isinstance(item, memoryview) else len(item)
                return f"<bytes:{size}>"
            if item is None or type(item) in (str, bool, int):
                return item
            if type(item) is float and math.isfinite(item):
                return item
            if isinstance(item, (Mapping, Sequence)) and not isinstance(item, str):
                identity = id(item)
                if identity in active:
                    counts["cycles"] += 1
                    return self.cycle_replacement
                active.add(identity)
                try:
                    if isinstance(item, Mapping):
                        output: dict[str, Any] = {}
                        for key, child in item.items():
                            if type(key) is not str:
                                consume()
                                counts["non_string_keys"] += 1
                                continue
                            output[key] = visit(
                                child,
                                path + (key,),
                                depth + 1,
                                _normalize_key(key) in keyset,
                            )
                        return output
                    return [
                        visit(child, path + (str(index),), depth + 1)
                        for index, child in enumerate(item)
                    ]
                finally:
                    active.remove(identity)
            # Never return arbitrary instances or call their repr/str methods.
            counts["unsupported_values"] += 1
            return "[UNSUPPORTED]"

        hit = False
        try:
            result = visit(value, (), 0)
        except _NodeLimit:
            result = "[NODE_LIMIT]"
            hit = True
        return RedactionResult(result, RedactionStats(**counts, node_limit_hit=hit))


def redact(
    value: Any,
    *,
    keys: Iterable[str] = DEFAULT_SENSITIVE_KEYS,
    paths: set[tuple[str, ...]] | frozenset[tuple[str, ...]] = frozenset(),
    replacement: str = "[REDACTED]",
    cycle_replacement: str = "[CYCLE]",
    max_depth: int = 20,
    wildcard_paths: Iterable[tuple[str, ...]] = (),
    max_nodes: int = 10_000,
) -> Any:
    """Return a detached, JSON-compatible redacted payload.

    Exact paths use literal mapping keys or string sequence indexes. Wildcard
    paths are opt-in: a '*' segment matches one key or index. Keys are compared
    case-insensitively after removing separators. Passing keys replaces defaults.
    """
    return RedactionPolicy(
        keys=frozenset(keys),
        paths=frozenset(paths),
        replacement=replacement,
        cycle_replacement=cycle_replacement,
        max_depth=max_depth,
        wildcard_paths=frozenset(wildcard_paths),
        max_nodes=max_nodes,
    ).apply(value)
