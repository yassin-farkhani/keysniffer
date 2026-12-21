from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


def mask_secret(secret: str) -> str:
    if len(secret) >= 12:
        return secret[:4] + "*" * (len(secret) - 8) + secret[-4:]
    if len(secret) > 2:
        return secret[:2] + "*" * (len(secret) - 2)
    return "*" * len(secret)


@dataclass(frozen=True)
class Commit:
    sha: str
    author: str
    email: str
    date: str  # ISO 8601, as Git prints it


@dataclass(frozen=True)
class Finding:
    rule_id: str
    description: str
    severity: Severity
    path: Path
    line: int
    column: int
    secret: str
    ignored: bool = False
    commit: Commit | None = None
    remediation: tuple[str, ...] = ()

    @property
    def masked(self) -> str:
        return mask_secret(self.secret)


@dataclass
class ScanResult:
    root: Path
    findings: list[Finding]
    files_scanned: int = 0
    files_skipped: int = 0
    ignored: list[Finding] = field(default_factory=list)
    baselined: list[Finding] = field(default_factory=list)
    # Set only when scanning Git history.
    commits_scanned: int | None = None
    staged: bool = False

    @property
    def mode(self) -> str:
        if self.commits_scanned is not None:
            return "history"
        return "staged" if self.staged else "files"

    def display_path(self, path: Path) -> str:
        if self.root.is_file():
            return path.name
        try:
            return path.relative_to(self.root).as_posix()
        except ValueError:
            return path.as_posix()
