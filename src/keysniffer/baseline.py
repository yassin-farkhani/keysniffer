from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from keysniffer.models import Finding, ScanResult

BASELINE_FILE_NAME = ".keysniffer-baseline.json"
BASELINE_VERSION = 1


class BaselineError(ValueError):
    pass


def secret_hash(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class _Key:
    rule_id: str
    path: str
    hash: str


def _key(finding: Finding, result: ScanResult) -> _Key:
    # The line number is left out on purpose: editing code above a
    # known secret must not turn it into a new finding.
    path = result.display_path(finding.path)
    return _Key(finding.rule_id, path, secret_hash(finding.secret))


class Baseline:
    def __init__(self, keys: set[_Key]):
        self._keys = keys

    def __len__(self) -> int:
        return len(self._keys)

    @classmethod
    def parse(cls, text: str) -> Baseline:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise BaselineError(f"invalid JSON: {exc}") from None
        if not isinstance(data, dict) or data.get("version") != BASELINE_VERSION:
            raise BaselineError(f"unsupported baseline, expected version {BASELINE_VERSION}")
        try:
            keys = {
                _Key(entry["rule_id"], entry["path"], entry["hash"])
                for entry in data["findings"]
            }
        except (KeyError, TypeError):
            raise BaselineError("every finding needs rule_id, path and hash") from None
        return cls(keys)

    @staticmethod
    def render(result: ScanResult) -> str:
        # A secret found in several commits gets a single entry.
        entries: dict[_Key, dict] = {}
        for finding in result.findings:
            key = _key(finding, result)
            entries.setdefault(key, {
                "rule_id": key.rule_id,
                "path": key.path,
                "line": finding.line,
                "hash": key.hash,
            })
        entries = sorted(
            entries.values(), key=lambda e: (e["path"], e["line"], e["rule_id"])
        )
        document = {"version": BASELINE_VERSION, "findings": entries}
        return json.dumps(document, indent=2) + "\n"

    def apply(self, result: ScanResult) -> None:
        new = []
        for finding in result.findings:
            if _key(finding, result) in self._keys:
                result.baselined.append(finding)
            else:
                new.append(finding)
        result.findings = new


def default_baseline_path(scan_root: Path) -> Path:
    folder = scan_root if scan_root.is_dir() else scan_root.parent
    return folder / BASELINE_FILE_NAME
