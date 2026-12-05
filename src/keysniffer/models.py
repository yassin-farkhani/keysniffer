"""Core data types shared across the project."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path


class Severity(StrEnum):
    """How dangerous a leaked secret of a given type is."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


def mask_secret(secret: str) -> str:
    """Hide most of a secret so reports never leak it again.

    Long secrets keep their first and last 4 characters, which is enough
    to recognise which key it is. Short secrets keep only the first 2.
    """
    if len(secret) >= 12:
        return secret[:4] + "*" * (len(secret) - 8) + secret[-4:]
    if len(secret) > 2:
        return secret[:2] + "*" * (len(secret) - 2)
    return "*" * len(secret)


@dataclass(frozen=True)
class Finding:
    """A possible secret found by a rule at a specific location."""

    rule_id: str
    description: str
    severity: Severity
    path: Path
    line: int
    column: int
    secret: str

    @property
    def masked(self) -> str:
        return mask_secret(self.secret)


@dataclass
class ScanResult:
    """Everything a scan produced, ready to be reported."""

    root: Path
    findings: list[Finding]
    files_scanned: int = 0
    files_skipped: int = 0
