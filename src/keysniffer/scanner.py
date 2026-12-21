from __future__ import annotations

import codecs
import os
from collections.abc import Iterable, Iterator
from dataclasses import replace
from pathlib import Path

from keysniffer.diff import DiffFile, parse_diff
from keysniffer.git import iter_commits, staged_diff
from keysniffer.ignore import PathIgnore, inline_ignored_rules, is_ignored_inline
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


def scan_text(
    text: str, path: Path, rules: Iterable[Rule], inline_ignores: bool = True
) -> Iterator[Finding]:
    rules = list(rules)
    for line_number, line in enumerate(text.splitlines(), start=1):
        lowered = line.lower()
        ignored_rules = inline_ignored_rules(lowered) if inline_ignores else None
        # Spans already reported on this line. When rules overlap, the first
        # one wins, so a known token is not reported again as a generic secret.
        # Ignored findings claim their span too, for the same reason.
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
                    ignored=is_ignored_inline(ignored_rules, rule.id),
                    remediation=rule.remediation,
                )


def _is_excluded_dir(name: str) -> bool:
    return name in EXCLUDED_DIRS or name.endswith(".egg-info")


def iter_files(root: Path, ignore: PathIgnore | None = None) -> Iterator[Path]:
    if root.is_file():
        yield root
        return

    def is_ignored(path: Path, is_dir: bool) -> bool:
        return ignore is not None and ignore.matches(
            path.relative_to(root).as_posix(), is_dir
        )

    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        # Editing dirnames in place tells os.walk not to descend into them.
        dirnames[:] = sorted(
            d for d in dirnames
            if not _is_excluded_dir(d) and not is_ignored(current / d, is_dir=True)
        )
        for name in sorted(filenames):
            if not is_ignored(current / name, is_dir=False):
                yield current / name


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


def scan_path(
    root: Path,
    rules: Iterable[Rule],
    ignore: PathIgnore | None = None,
    inline_ignores: bool = True,
) -> ScanResult:
    rules = list(rules)
    root = Path(root)
    result = ScanResult(root=root, findings=[])

    for path in iter_files(root, ignore):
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
        for finding in scan_text(text, path, rules, inline_ignores):
            _add(result, finding)

    return result


def _add(result: ScanResult, finding: Finding) -> None:
    if finding.ignored:
        result.ignored.append(finding)
    else:
        result.findings.append(finding)


def _diff_files(diff_text: str, ignore: PathIgnore | None) -> Iterator[DiffFile]:
    for diff_file in parse_diff(diff_text):
        if any(_is_excluded_dir(part) for part in diff_file.path.split("/")[:-1]):
            continue
        if ignore is not None and ignore.matches_file(diff_file.path):
            continue
        yield diff_file


def _scan_added_lines(
    diff_file: DiffFile, root: Path, rules: list[Rule], inline_ignores: bool
) -> Iterator[Finding]:
    path = root / diff_file.path
    for line_number, line in diff_file.added:
        if line_number == 1:
            # Diffs keep the UTF-8 BOM that decode_text drops from files on
            # disk; without this, columns on the first line are off by one.
            line = line.removeprefix("\ufeff")
        for finding in scan_text(line, path, rules, inline_ignores):
            yield replace(finding, line=line_number)


def scan_diff(
    diff_text: str,
    root: Path,
    rules: Iterable[Rule],
    ignore: PathIgnore | None = None,
    inline_ignores: bool = True,
) -> Iterator[Finding]:
    # Only added lines are scanned: a secret is reported in the commit that
    # introduced it, not again when it is removed.
    rules = list(rules)
    for diff_file in _diff_files(diff_text, ignore):
        yield from _scan_added_lines(diff_file, root, rules, inline_ignores)


def scan_history(
    root: Path,
    rules: Iterable[Rule],
    ignore: PathIgnore | None = None,
    inline_ignores: bool = True,
) -> ScanResult:
    rules = list(rules)
    root = Path(root)
    result = ScanResult(root=root, findings=[], commits_scanned=0)

    for commit, diff_text in iter_commits(root):
        result.commits_scanned += 1
        for finding in scan_diff(diff_text, root, rules, ignore, inline_ignores):
            _add(result, replace(finding, commit=commit))

    return result


def scan_staged(
    root: Path,
    rules: Iterable[Rule],
    ignore: PathIgnore | None = None,
    inline_ignores: bool = True,
) -> ScanResult:
    rules = list(rules)
    root = Path(root)
    result = ScanResult(root=root, findings=[], staged=True)

    for diff_file in _diff_files(staged_diff(root), ignore):
        result.files_scanned += 1
        for finding in _scan_added_lines(diff_file, root, rules, inline_ignores):
            _add(result, finding)

    return result

