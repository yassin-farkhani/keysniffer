from __future__ import annotations

import json

from keysniffer import __version__
from keysniffer.baseline import secret_hash
from keysniffer.models import Finding, ScanResult
from keysniffer.report import SEVERITY_ORDER, sort_findings


def _mode(result: ScanResult) -> str:
    if result.commits_scanned is not None:
        return "history"
    return "staged" if result.staged else "files"


def _finding(finding: Finding, result: ScanResult) -> dict:
    commit = finding.commit
    return {
        "rule_id": finding.rule_id,
        "description": finding.description,
        "severity": str(finding.severity),
        "path": result.display_path(finding.path),
        "line": finding.line,
        "column": finding.column,
        # Masked, never the real value. The hash lets other tools tell
        # findings apart and match them against a baseline.
        "secret": finding.masked,
        "fingerprint": secret_hash(finding.secret),
        "commit": None if commit is None else {
            "sha": commit.sha,
            "author": commit.author,
            "email": commit.email,
            "date": commit.date,
        },
    }


def render_json(result: ScanResult) -> str:
    findings = sort_findings(result.findings)
    by_severity = {str(severity): 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        by_severity[str(finding.severity)] += 1

    mode = _mode(result)
    # Counters that do not apply to the mode are null rather than 0.
    document = {
        "tool": {"name": "keysniffer", "version": __version__},
        "scan": {
            "mode": mode,
            "root": result.root.as_posix(),
            "files_scanned": None if mode == "history" else result.files_scanned,
            "files_skipped": result.files_skipped if mode == "files" else None,
            "commits_scanned": result.commits_scanned,
        },
        "summary": {
            "findings": len(findings),
            "by_severity": by_severity,
            "ignored": len(result.ignored),
            "baselined": len(result.baselined),
        },
        "findings": [_finding(finding, result) for finding in findings],
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"
