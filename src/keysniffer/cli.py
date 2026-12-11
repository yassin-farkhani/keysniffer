"""Exit codes: 0 = no secrets found, 1 = secrets found, 2 = error."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from keysniffer import __version__
from keysniffer.ignore import IGNORE_FILE_NAME, IgnoreFileError, PathIgnore
from keysniffer.report import print_report
from keysniffer.rules import RuleError, load_rules
from keysniffer.scanner import decode_text, scan_path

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
    ignores = scan.add_mutually_exclusive_group()
    ignores.add_argument("--ignore-file", type=Path, metavar="FILE",
                         help=f"paths to skip (default: {IGNORE_FILE_NAME} in PATH)")
    ignores.add_argument("--no-ignore", action="store_true",
                         help="report everything, ignoring inline comments and ignore files")
    return parser


def load_path_ignore(args: argparse.Namespace) -> PathIgnore | None:
    if args.no_ignore:
        return None
    path = args.ignore_file
    if path is None:
        path = args.path / IGNORE_FILE_NAME
        if not path.is_file():
            return None
    text = decode_text(path.read_bytes())
    if text is None:
        raise IgnoreFileError("not a text file")
    return PathIgnore.parse(text)


def run_scan(args: argparse.Namespace) -> int:
    if not args.path.exists():
        print(f"keysniffer: error: path not found: {args.path}", file=sys.stderr)
        return EXIT_ERROR

    try:
        rules = load_rules(args.rules)
    except (RuleError, OSError) as exc:
        print(f"keysniffer: error: could not load rules: {exc}", file=sys.stderr)
        return EXIT_ERROR

    try:
        ignore = load_path_ignore(args)
    except (IgnoreFileError, OSError) as exc:
        print(f"keysniffer: error: could not load ignore file: {exc}", file=sys.stderr)
        return EXIT_ERROR

    result = scan_path(args.path, rules, ignore, inline_ignores=not args.no_ignore)
    print_report(result)
    return EXIT_FINDINGS if result.findings else EXIT_CLEAN


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        return run_scan(args)
    return EXIT_ERROR
