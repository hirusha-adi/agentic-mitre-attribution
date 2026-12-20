"""Enrich one alert or a stream of independent alerts."""

import argparse
import json
import os
import sys
from contextlib import nullcontext
from pathlib import Path

from .agent import DEFAULT_TARGET, MAX_TARGET, Attributor
from .catalog import load_catalog
from .llm import DEFAULT_BASE_URL, DEFAULT_MODEL, ChatModel


def _arguments(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", nargs="?", default="-", help="alert file (default: stdin)")
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--jsonl", action="store_true", help="read one JSON object per line")
    inputs.add_argument("--text", action="store_true", help="wrap plain text in a message field")
    parser.add_argument("--no-description", action="store_true", help="omit the alert summary")
    parser.add_argument(
        "--technique-target",
        type=int,
        default=DEFAULT_TARGET,
        choices=range(MAX_TARGET + 1),
        metavar="N",
        help=f"aim for N or more supported techniques (0 for strict review, default {DEFAULT_TARGET})",
    )
    parser.add_argument("--model", default=os.getenv("MITRE_MODEL", DEFAULT_MODEL), help="model ID")
    parser.add_argument(
        "--reasoning-effort", help="override reasoning level (none for local qwen3.5:9b)"
    )
    parser.add_argument(
        "--base-url",
        default=os.getenv("MITRE_BASE_URL", DEFAULT_BASE_URL),
        help="OpenAI-compatible API base URL including /v1",
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--catalog", type=Path, help="read a local Enterprise ATT&CK STIX file")
    source.add_argument("--offline", action="store_true", help="use only the cached catalog")
    source.add_argument("--refresh", action="store_true", help="update the catalog before use")
    source.add_argument("--update-only", action="store_true", help="update the catalog and exit")
    return parser.parse_args(argv)


def _parse(raw: str, text: bool) -> dict:
    if text:
        if not raw.strip():
            raise ValueError("empty text alert")
        return {"message": raw.rstrip("\r\n")}
    alert = json.loads(raw)
    if not isinstance(alert, dict):
        raise TypeError("expected a JSON object")
    return alert


def main(argv: list[str] | None = None) -> int:
    args = _arguments(argv)
    try:
        catalog = load_catalog(
            args.catalog, offline=args.offline, refresh=args.refresh or args.update_only
        )
        if args.update_only:
            print(json.dumps({"techniques": len(catalog)}))
            return 0

        model = ChatModel(
            model=args.model,
            base_url=args.base_url,
            api_key=os.getenv("MITRE_API_KEY") or None,
            reasoning_effort=args.reasoning_effort,
        )
        agent = Attributor(catalog, model, technique_target=args.technique_target)
        status = 0
        with (
            nullcontext(sys.stdin) if args.file == "-" else open(args.file, encoding="utf-8") as src
        ):
            records = src if args.jsonl else [src.read()]
            for number, raw in enumerate(records, start=1):
                if args.jsonl and not raw.strip():
                    continue
                try:
                    alert = _parse(raw, args.text)
                    result = agent.enrich(alert, include_description=not args.no_description)
                    print(json.dumps(result, allow_nan=False), flush=True)
                except (TypeError, ValueError, RuntimeError) as exc:
                    prefix = f"line {number}: " if args.jsonl else ""
                    print(f"error: {prefix}{exc}", file=sys.stderr)
                    status = 1
        return status
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
