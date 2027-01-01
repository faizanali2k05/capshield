"""Redact sensitive structured JSON from a file or standard input."""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .core import DEFAULT_SENSITIVE_KEYS, RedactionPolicy


def _pointer(value: str) -> tuple[str, ...]:
    if value == "":
        return ()
    if not value.startswith("/") or re.search(r"~(?![01])", value):
        raise argparse.ArgumentTypeError("path must be a valid JSON Pointer")
    return tuple(part.replace("~1", "/").replace("~0", "~") for part in value[1:].split("/"))


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _invalid_constant(_: str) -> None:
    raise ValueError("invalid JSON constant")


def _finite_number(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("invalid JSON number")
    return number


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="structveil", description=__doc__)
    parser.add_argument("file", nargs="?", default="-", help="JSON file or - for stdin")
    parser.add_argument("--key", action="append", default=[], help="add sensitive key to defaults")
    parser.add_argument(
        "--path", type=_pointer, action="append", default=[], help="exact JSON Pointer"
    )
    parser.add_argument(
        "--wildcard-path", type=_pointer, action="append", default=[], help="path with * segment"
    )
    parser.add_argument("--max-depth", type=int, default=20)
    parser.add_argument("--max-nodes", type=int, default=10_000)
    parser.add_argument("--max-bytes", type=int, default=8 * 1024 * 1024)
    parser.add_argument("--report", action="store_true", help="write value-free counts to stderr")
    parser.add_argument("--version", action="version", version="structveil 0.1.0")
    args = parser.parse_args(argv)
    try:
        if args.max_bytes <= 0:
            raise ValueError("invalid byte budget")
        if args.file == "-":
            raw = sys.stdin.buffer.read(args.max_bytes + 1)
        else:
            with Path(args.file).open("rb") as handle:
                raw = handle.read(args.max_bytes + 1)
        if len(raw) > args.max_bytes:
            raise ValueError("input too large")
        value = json.loads(
            raw,
            object_pairs_hook=_unique_object,
            parse_constant=_invalid_constant,
            parse_float=_finite_number,
        )
        policy = RedactionPolicy(
            keys=DEFAULT_SENSITIVE_KEYS | frozenset(args.key),
            paths=frozenset(args.path),
            wildcard_paths=frozenset(args.wildcard_path),
            max_depth=args.max_depth,
            max_nodes=args.max_nodes,
        )
        result = policy.apply_with_report(value)
        print(json.dumps(result.value, indent=2, allow_nan=False))
        if args.report:
            print(json.dumps(asdict(result.stats)), file=sys.stderr)
        return 1 if result.stats.node_limit_hit else 0
    except (OSError, ValueError, TypeError, RecursionError):
        # Error text deliberately excludes raw input and exception data.
        print("structveil: input could not be safely processed", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
