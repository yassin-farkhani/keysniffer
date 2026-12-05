"""Command line interface.

Exit codes:
    0  scan finished, no secrets found
    1  scan finished, secrets found
    2  usage or configuration error
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from keysniffer import __version__
from keysniffer.report import print_report
from keysniffer.rules import RuleError, load_rules
from keysniffer.scanner import scan_path

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="keysniffer",
        description="Find leaked secrets (API keys, tokens, private keys) in your code.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="scan a file or directory")
    scan.add_argument("path", nargs="?", default=".", type=Path,
                      help="file or directory to scan (default: current directory)")
    scan.add_argument("--rules", type=Path, metavar="FILE",
                      help="use a custom TOML rules file instead of the built-in rules")
    return parser


def run_scan(args: argparse.Namespace) -> int:
    if not args.path.exists():
        print(f"keysniffer: error: path not found: {args.path}", file=sys.stderr)
        return EXIT_ERROR

    try:
        rules = load_rules(args.rules)
    except (RuleError, OSError) as exc:
        print(f"keysniffer: error: could not load rules: {exc}", file=sys.stderr)
        return EXIT_ERROR

    result = scan_path(args.path, rules)
    print_report(result)
    return EXIT_FINDINGS if result.findings else EXIT_CLEAN


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        return run_scan(args)
    return EXIT_ERROR  # unreachable: argparse enforces a command
