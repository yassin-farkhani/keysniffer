from __future__ import annotations

import codecs
import os
from collections.abc import Iterable, Iterator
from pathlib import Path

from keysniffer.models import Finding, ScanResult
from keysniffer.rules import Rule

EXCLUDED_DIRS = frozenset({
    ".git", ".hg", ".svn",
    "node_modules", "__pycache__", ".venv", "venv", "env",
    ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    "dist", "build", ".idea", ".vscode",
})

MAX_FILE_SIZE = 1_000_000
BINARY_SNIFF_BYTES = 8192


def scan_text(text: str, path: Path, rules: Iterable[Rule]) -> Iterator[Finding]:
    rules = list(rules)
    for line_number, line in enumerate(text.splitlines(), start=1):
        lowered = line.lower()
        # Spans already reported on this line. When rules overlap, the first
        # one wins, so a known token is not reported again as a generic secret.
        claimed: list[tuple[int, int]] = []
        for rule in rules:
            if not rule.may_match(lowered):
                continue
            for match in rule.pattern.finditer(line):
                secret = match.group(rule.secret_group)
                start, end = match.span(rule.secret_group)
                if not rule.accepts(secret):
                    continue
                if any(start < e and s < end for s, e in claimed):
                    continue
                claimed.append((start, end))
                yield Finding(
                    rule_id=rule.id,
                    description=rule.description,
                    severity=rule.severity,
                    path=path,
                    line=line_number,
                    column=start + 1,
                    secret=secret,
                )


def iter_files(root: Path) -> Iterator[Path]:
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        # Editing dirnames in place tells os.walk not to descend into them.
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in EXCLUDED_DIRS and not d.endswith(".egg-info")
        )
        for name in sorted(filenames):
            yield Path(dirpath) / name


# Order matters: the UTF-32 LE mark starts with the UTF-16 LE one.
_BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)


def decode_text(data: bytes) -> str | None:
    # Returns None for binary files. BOMs are checked first because UTF-16
    # text (PowerShell 5.1 default) is full of NUL bytes and would look binary.
    for bom, encoding in _BOMS:
        if data.startswith(bom):
            return data.decode(encoding, errors="replace")
    if b"\0" in data[:BINARY_SNIFF_BYTES]:
        return None
    return data.decode("utf-8", errors="replace")


def scan_path(root: Path, rules: Iterable[Rule]) -> ScanResult:
    rules = list(rules)
    root = Path(root)
    result = ScanResult(root=root, findings=[])

    for path in iter_files(root):
        try:
            if path.stat().st_size > MAX_FILE_SIZE:
                result.files_skipped += 1
                continue
            text = decode_text(path.read_bytes())
        except OSError:
            result.files_skipped += 1
            continue
        if text is None:
            result.files_skipped += 1
            continue

        result.files_scanned += 1
        result.findings.extend(scan_text(text, path, rules))

    return result
