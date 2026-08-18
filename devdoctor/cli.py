from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import run_scan, score, to_json


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="devdoctor",
        description="Fast repository health checks for local development and CI.",
    )
    parser.add_argument("path", nargs="?", default=".", help="Repository directory (default: current directory)")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    parser.add_argument("--threshold-mb", type=float, default=10.0, help="Flag files at or above this size in MiB")
    parser.add_argument("--version", action="version", version=__version__)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    root = Path(args.path).expanduser()
    try:
        findings = run_scan(root, args.threshold_mb)
    except (FileNotFoundError, NotADirectoryError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(to_json(findings), indent=2, sort_keys=True))
        return 1 if any(f.severity == "high" for f in findings) else 0

    print(f"DevDoctor {__version__} — {root.resolve()}")
    print(f"Health score: {score(findings)}/100")
    print()
    if not findings:
        print("✓ No findings")
        return 0

    for finding in findings:
        marker = {"high": "✗", "medium": "!", "info": "i"}.get(finding.severity, "?")
        print(f"{marker} [{finding.kind}] {finding.path}: {finding.detail}")
    return 1 if any(f.severity == "high" for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
