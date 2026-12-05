"""Walking a directory tree and matching rules against file contents."""

from __future__ import annotations

import codecs
import os
from collections.abc import Iterable, Iterator
from pathlib import Path

from keysniffer.models import Finding, ScanResult
from keysniffer.rules import Rule

# Folders that never contain source code worth scanning.
EXCLUDED_DIRS = frozenset({
    ".git", ".hg", ".svn",
    "node_modules", "__pycache__", ".venv", "venv", "env",
    ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    "dist", "build", ".idea", ".vscode",
})

MAX_FILE_SIZE = 1_000_000  # bytes; larger files are usually data, not code
BINARY_SNIFF_BYTES = 8192


def scan_text(text: str, path: Path, rules: Iterable[Rule]) -> Iterator[Finding]:
    """Yield every finding in ``text``.

    This function knows nothing about files, so it can be reused later
    to scan Git diffs or staged changes, and it is trivial to unit test.
    """
    rules = list(rules)
    for line_number, line in enumerate(text.splitlines(), start=1):
        lowered = line.lower()
        for rule in rules:
            if not rule.may_match(lowered):
                continue
            for match in rule.pattern.finditer(line):
                yield Finding(
                    rule_id=rule.id,
                    description=rule.description,
                    severity=rule.severity,
                    path=path,
                    line=line_number,
                    column=match.start(rule.secret_group) + 1,
                    secret=match.group(rule.secret_group),
                )


def iter_files(root: Path) -> Iterator[Path]:
    """Yield files under ``root`` in a stable order, skipping excluded folders."""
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


# Byte order marks, checked longest first: the UTF-32 LE mark starts with
# the UTF-16 LE one, so the order matters.
_BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF8, "utf-8-sig"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)


def decode_text(data: bytes) -> str | None:
    """Return the text of a file, or None if it looks binary.

    Files with a byte order mark are decoded with that encoding. This matters
    on Windows: PowerShell 5.1 writes UTF-16 by default, and UTF-16 text is
    full of NUL bytes, so a plain NUL check would wrongly treat it as binary.
    """
    for bom, encoding in _BOMS:
        if data.startswith(bom):
            return data.decode(encoding, errors="replace")
    if b"\0" in data[:BINARY_SNIFF_BYTES]:
        return None
    return data.decode("utf-8", errors="replace")


def scan_path(root: Path, rules: Iterable[Rule]) -> ScanResult:
    """Scan every text file under ``root`` (or ``root`` itself if it is a file)."""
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
        if text is None:  # binary file
            result.files_skipped += 1
            continue

        result.files_scanned += 1
        result.findings.extend(scan_text(text, path, rules))

    return result
