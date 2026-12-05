"""Plain-text report printed to the terminal."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import TextIO

from keysniffer.models import ScanResult, Severity

_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}


def _display_path(path: Path, root: Path) -> str:
    if root.is_file():
        return path.name
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _plural(count: int, word: str) -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def print_report(result: ScanResult, stream: TextIO | None = None) -> None:
    # Resolve sys.stdout at call time, not import time, so redirection works.
    stream = stream or sys.stdout
    findings = sorted(
        result.findings,
        key=lambda f: (_SEVERITY_ORDER[f.severity], str(f.path), f.line, f.column),
    )

    for finding in findings:
        location = f"{_display_path(finding.path, result.root)}:{finding.line}:{finding.column}"
        label = f"[{finding.severity.upper()}]"
        print(f"{label:<11} {finding.rule_id}  {location}", file=stream)
        print(f"{'':<11} {finding.description}", file=stream)
        print(f"{'':<11} {finding.masked}", file=stream)
        print(file=stream)

    print(
        f"{_plural(len(findings), 'finding')} - "
        f"{_plural(result.files_scanned, 'file')} scanned, "
        f"{result.files_skipped} skipped",
        file=stream,
    )
