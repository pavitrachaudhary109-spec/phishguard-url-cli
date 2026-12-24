"""Command-line interface for PhishGuard URL CLI."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from . import __version__
from .analyzer import UrlAnalysis, analyze_url

RISK_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}


def _format_text(result: UrlAnalysis) -> str:
    lines = [
        f"URL:        {result.url}",
        f"Hostname:   {result.hostname}",
        f"Risk Score: {result.score}/100 ({result.risk_level})",
    ]
    if result.findings:
        lines.append("Findings:")
        for finding in result.findings:
            lines.append(
                f"  - [{finding.severity.upper():6}] (+{finding.points:2}) {finding.message}"
            )
    else:
        lines.append("Findings:   None triggered.")
    lines.append(f"Advice:     {result.recommendation}")
    return "\n".join(lines)


def _load_urls(args: argparse.Namespace) -> list[str]:
    urls: list[str] = list(args.urls)
    if args.file:
        path = Path(args.file)
        if not path.is_file():
            raise FileNotFoundError(f"Input file not found: {path}")
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                urls.append(stripped)
    return urls


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishguard",
        description="Offline heuristic phishing URL analyzer (no network calls).",
    )
    parser.add_argument("urls", nargs="*", help="One or more URLs to analyze.")
    parser.add_argument(
        "-f", "--file", help="Path to a text file with one URL per line (# comments ignored)."
    )
    parser.add_argument(
        "--json", action="store_true", help="Emit structured JSON output."
    )
    parser.add_argument(
        "--fail-on",
        choices=["medium", "high"],
        help="Exit with status 2 if any analyzed URL meets or exceeds the chosen risk level.",
    )
    parser.add_argument(
        "--version", action="version", version=f"phishguard {__version__}"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        urls = _load_urls(args)
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if not urls:
        parser.print_help()
        return 1

    results: list[UrlAnalysis] = []
    errors: list[dict[str, str]] = []

    for raw in urls:
        try:
            results.append(analyze_url(raw))
        except ValueError as exc:
            errors.append({"url": raw, "error": str(exc)})

    if args.json:
        payload: dict[str, object] = {
            "results": [r.to_dict() for r in results],
            "errors": errors,
        }
        print(json.dumps(payload, indent=2))
    else:
        for idx, res in enumerate(results):
            if idx:
                print("\n" + "-" * 60 + "\n")
            print(_format_text(res))
        for err in errors:
            print(f"\nError analyzing '{err['url']}': {err['error']}", file=sys.stderr)

    if errors and not results:
        return 1

    if args.fail_on:
        threshold = RISK_ORDER[args.fail_on.upper()]
        if any(RISK_ORDER[r.risk_level] >= threshold for r in results):
            return 2

    return 0
