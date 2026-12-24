"""CLI entrypoint for env-guard."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional, Sequence

from . import __version__
from .scanner import Finding, diff_env_files, findings_to_sarif, scan_env_file


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="env-guard",
        description="Zero-dependency .env secret scanner, drift checker & validator.",
    )
    parser.add_argument("--version", action="version", version=f"env-guard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan one or more .env files for secrets and syntax issues")
    p_scan.add_argument("files", nargs="+", help="Paths to .env files")
    p_scan.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p_scan.add_argument("--fail-on", choices=["none", "high", "medium", "warning"], default="high")

    p_diff = sub.add_parser("diff", help="Compare .env against .env.example for drift")
    p_diff.add_argument("env_file", help="Path to .env")
    p_diff.add_argument("example_file", help="Path to .env.example")
    p_diff.add_argument("--json", action="store_true")
    p_diff.add_argument("--fail-on-missing", action="store_true")
    return parser


def _should_fail(findings: Sequence[Finding], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    ranks = {"info": 0, "warning": 1, "medium": 2, "high": 3}
    threshold = ranks[fail_on]
    return any(ranks.get(f.severity, 0) >= threshold for f in findings)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        findings: List[Finding] = []
        for f in args.files:
            p = Path(f)
            if not p.is_file():
                print(f"File not found: {p}", file=sys.stderr)
                return 2
            findings.extend(scan_env_file(p))

        if args.format == "json":
            print(json.dumps([x.to_dict() for x in findings], indent=2))
        elif args.format == "sarif":
            print(json.dumps(findings_to_sarif(findings), indent=2))
        else:
            if not findings:
                print("OK: no issues found.")
            for item in findings:
                extra = f" [{item.redacted}]" if item.redacted else ""
                print(f"[{item.severity.upper()}] {item.file}:{item.line} ({item.rule}) {item.message}{extra}")
        return 1 if _should_fail(findings, args.fail_on) else 0

    if args.command == "diff":
        env_p = Path(args.env_file)
        ex_p = Path(args.example_file)
        if not env_p.is_file() or not ex_p.is_file():
            print("Both env_file and example_file must exist.", file=sys.stderr)
            return 2
        result = diff_env_files(env_p, ex_p)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print(f"Missing in .env: {', '.join(result['missing_in_env']) or 'none'}")
            print(f"Extra in .env:   {', '.join(result['extra_in_env']) or 'none'}")
            print(f"Empty in .env:   {', '.join(result['empty_in_env']) or 'none'}")
        if args.fail_on_missing and result["missing_in_env"]:
            return 1
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
