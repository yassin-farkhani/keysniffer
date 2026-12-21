"""Exit codes: 0 = no secrets found, 1 = secrets found, 2 = error."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import TextIO

from rich.console import Console

from keysniffer import __version__
from keysniffer.baseline import BASELINE_FILE_NAME, Baseline, default_baseline_path
from keysniffer.git import GitError
from keysniffer.hook import HookError, install_hook, uninstall_hook
from keysniffer.ignore import IGNORE_FILE_NAME, PathIgnore
from keysniffer.models import ScanResult
from keysniffer.report import print_report
from keysniffer.report_json import render_json
from keysniffer.report_sarif import render_sarif
from keysniffer.rules import RuleError, load_rules
from keysniffer.scanner import decode_text, scan_history, scan_path, scan_staged

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


class CliError(Exception):
    pass


def _add_scan_options(parser: argparse.ArgumentParser, staged: bool = False) -> None:
    parser.add_argument("path", nargs="?", default=".", type=Path,
                        help="file or directory to scan (default: current directory)")
    parser.add_argument("--rules", type=Path, metavar="FILE",
                        help="use a custom TOML rules file instead of the built-in rules")
    sources = parser.add_mutually_exclusive_group()
    sources.add_argument("--history", action="store_true",
                         help="scan every commit in the Git history instead of the files on disk")
    if staged:
        sources.add_argument("--staged", action="store_true",
                             help="scan only the changes staged for the next commit")
    else:
        parser.set_defaults(staged=False)
    ignores = parser.add_mutually_exclusive_group()
    ignores.add_argument("--ignore-file", type=Path, metavar="FILE",
                         help=f"paths to skip (default: {IGNORE_FILE_NAME} in PATH)")
    ignores.add_argument("--no-ignore", action="store_true",
                         help="report everything: no ignore comments, ignore file or baseline")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="keysniffer",
        description="Find leaked secrets (API keys, tokens, private keys) in your code.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="scan a file or directory")
    _add_scan_options(scan, staged=True)
    scan.add_argument("--baseline", type=Path, metavar="FILE",
                      help=f"known findings to leave out (default: {BASELINE_FILE_NAME} in PATH)")
    scan.add_argument("--format", choices=["text", "json", "sarif"], default="text",
                      help="report format (default: text)")
    scan.add_argument("-o", "--output", type=Path, metavar="FILE",
                      help="write the report to FILE, in UTF-8, instead of the console")

    baseline = commands.add_parser(
        "baseline", help="record the current findings as known, so scan leaves them out"
    )
    _add_scan_options(baseline)
    baseline.add_argument("-o", "--output", type=Path, metavar="FILE",
                          help=f"file to write (default: {BASELINE_FILE_NAME} in PATH)")

    hook = commands.add_parser(
        "install-hook", help="install a Git pre-commit hook that runs scan --staged"
    )
    hook.add_argument("path", nargs="?", default=".", type=Path,
                      help="any folder inside the repository (default: current directory)")
    actions = hook.add_mutually_exclusive_group()
    actions.add_argument("--force", action="store_true",
                         help="replace an existing pre-commit hook not installed by keysniffer")
    actions.add_argument("--uninstall", action="store_true",
                         help="remove the hook installed by keysniffer")
    return parser


def read_text_file(path: Path) -> str:
    text = decode_text(path.read_bytes())
    if text is None:
        raise ValueError("not a text file")
    return text


def load_path_ignore(args: argparse.Namespace) -> PathIgnore | None:
    if args.no_ignore:
        return None
    path = args.ignore_file
    if path is None:
        path = args.path / IGNORE_FILE_NAME
        if not path.is_file():
            return None
    return PathIgnore.parse(read_text_file(path))


def load_baseline(args: argparse.Namespace) -> Baseline | None:
    if args.no_ignore:
        return None
    path = args.baseline
    if path is None:
        path = default_baseline_path(args.path)
        if not path.is_file():
            return None
    return Baseline.parse(read_text_file(path))


def scan(args: argparse.Namespace) -> ScanResult:
    if not args.path.exists():
        raise CliError(f"path not found: {args.path}")
    try:
        rules = load_rules(args.rules)
    except (RuleError, OSError) as exc:
        raise CliError(f"could not load rules: {exc}") from None
    try:
        ignore = load_path_ignore(args)
    except (ValueError, OSError) as exc:
        raise CliError(f"could not load ignore file: {exc}") from None

    inline_ignores = not args.no_ignore
    if not (args.history or args.staged):
        return scan_path(args.path, rules, ignore, inline_ignores)

    option, what = ("--history", "history") if args.history else ("--staged", "changes")
    if not args.path.is_dir():
        raise CliError(f"{option} needs a directory inside a Git repository")
    try:
        if args.history:
            return scan_history(args.path, rules, ignore, inline_ignores)
        return scan_staged(args.path, rules, ignore, inline_ignores)
    except GitError as exc:
        raise CliError(f"could not read Git {what}: {exc}") from None


def run_scan(args: argparse.Namespace) -> int:
    if args.no_ignore and args.baseline:
        raise CliError("--baseline cannot be used with --no-ignore")
    # Loaded before scanning so a broken baseline fails fast.
    try:
        baseline = load_baseline(args)
    except (ValueError, OSError) as exc:
        raise CliError(f"could not load baseline: {exc}") from None

    result = scan(args)
    if baseline is not None:
        baseline.apply(result)

    if args.output is None:
        write_report(result, args.format, sys.stdout)
    else:
        # Redirecting with > in Windows PowerShell 5.1 saves UTF-16, which
        # most tools cannot read, so the file is written here instead.
        try:
            with args.output.open("w", encoding="utf-8", newline="\n") as file:
                write_report(result, args.format, file)
        except OSError as exc:
            raise CliError(f"could not write report: {exc}") from None
    return EXIT_FINDINGS if result.findings else EXIT_CLEAN


def write_report(result: ScanResult, report_format: str, file: TextIO) -> None:
    if report_format == "json":
        file.write(render_json(result))
    elif report_format == "sarif":
        file.write(render_sarif(result))
    else:
        print_report(result, Console(file=file, highlight=False))


def run_baseline(args: argparse.Namespace) -> int:
    result = scan(args)
    output = args.output or default_baseline_path(args.path)
    try:
        output.write_text(Baseline.render(result), encoding="utf-8", newline="\n")
    except OSError as exc:
        raise CliError(f"could not write baseline: {exc}") from None
    count = len(result.findings)
    print(f"Baseline with {count} finding{'' if count == 1 else 's'} written to {output}")
    return EXIT_CLEAN


def run_install_hook(args: argparse.Namespace) -> int:
    try:
        if args.uninstall:
            print(f"Removed {uninstall_hook(args.path)}")
            return EXIT_CLEAN
        hook = install_hook(args.path, force=args.force)
    except (GitError, HookError, OSError) as exc:
        raise CliError(str(exc)) from None
    print(f"Installed {hook}")
    print("Commits that add secrets will be blocked. "
          "Skip the check once with: git commit --no-verify")
    return EXIT_CLEAN


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    commands = {"scan": run_scan, "baseline": run_baseline, "install-hook": run_install_hook}
    try:
        return commands[args.command](args)
    except CliError as exc:
        print(f"keysniffer: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
