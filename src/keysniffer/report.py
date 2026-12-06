"""Console report, coloured when the output is a terminal."""

from __future__ import annotations

from pathlib import Path

from rich.console import Console
from rich.text import Text

from keysniffer.models import ScanResult, Severity

_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}

_SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "bold cyan",
}

_INDENT = " " * 12


def _display_path(path: Path, root: Path) -> str:
    if root.is_file():
        return path.name
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _plural(count: int, word: str) -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def print_report(result: ScanResult, console: Console | None = None) -> None:
    # Created per call so it writes to whatever sys.stdout is right now.
    # Rich turns colours off by itself when the output is not a terminal.
    console = console or Console(highlight=False)

    findings = sorted(
        result.findings,
        key=lambda f: (_SEVERITY_ORDER[f.severity], str(f.path), f.line, f.column),
    )

    for finding in findings:
        location = f"{_display_path(finding.path, result.root)}:{finding.line}:{finding.column}"
        label = f"[{finding.severity.upper()}]"
        # Text objects are never parsed as Rich markup, so a file named
        # "[red]x.py" is printed as is instead of being styled.
        console.print(
            Text.assemble(
                (f"{label:<11}", _SEVERITY_STYLE[finding.severity]),
                " ",
                (finding.rule_id, "bold"),
                "  ",
                (location, "cyan"),
            ),
            soft_wrap=True,
        )
        console.print(Text(_INDENT + finding.description, style="dim"), soft_wrap=True)
        console.print(Text(_INDENT + finding.masked), soft_wrap=True)
        console.print()

    summary_style = "bold red" if findings else "bold green"
    console.print(
        Text.assemble(
            (_plural(len(findings), "finding"), summary_style),
            f" - {_plural(result.files_scanned, 'file')} scanned, "
            f"{result.files_skipped} skipped",
        ),
        soft_wrap=True,
    )