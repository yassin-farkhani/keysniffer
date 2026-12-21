from __future__ import annotations

import hashlib
import json
from urllib.parse import quote

from keysniffer import __version__
from keysniffer.baseline import secret_hash
from keysniffer.models import Finding, ScanResult, Severity
from keysniffer.remediation import next_steps, next_steps_title
from keysniffer.report import sort_findings

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/yassin-farkhani/keysniffer"

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}

# GitHub code scanning reads this score to label alerts:
# 9.0+ critical, 7.0+ high, 4.0+ medium, below that low.
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
}


def _help(finding: Finding, result: ScanResult) -> dict:
    # GitHub shows this under each alert, so it carries the same steps as
    # the "How to fix" part of the text report.
    sections = []
    if finding.remediation:
        sections.append(("How to fix", finding.remediation))
    sections.append((next_steps_title(result), next_steps(result)))

    text, markdown = [], []
    for title, steps in sections:
        numbered = [f"{number}. {step}" for number, step in enumerate(steps, start=1)]
        text += [f"{title}:", *numbered, ""]
        markdown += [f"**{title}**", "", *numbered, ""]
    return {"text": "\n".join(text).strip(), "markdown": "\n".join(markdown).strip()}


def _rule(finding: Finding, result: ScanResult) -> dict:
    return {
        "id": finding.rule_id,
        "name": finding.rule_id,
        "shortDescription": {"text": finding.description},
        "help": _help(finding, result),
        "defaultConfiguration": {"level": _LEVEL[finding.severity]},
        "properties": {
            "security-severity": _SECURITY_SEVERITY[finding.severity],
            "tags": ["security", "secrets"],
        },
    }


def _message(finding: Finding) -> str:
    text = f"{finding.description} ({finding.masked})"
    if finding.commit is not None:
        commit = finding.commit
        text += f", added in commit {commit.sha[:8]} by {commit.author} on {commit.date[:10]}"
    return text


def _result(finding: Finding, rule_index: int, result: ScanResult) -> dict:
    path = result.display_path(finding.path)
    # Stable across runs and line moves, so GitHub keeps one alert per secret
    # and file instead of opening a new one whenever the code shifts.
    fingerprint = hashlib.sha256(
        f"{finding.rule_id}\0{path}\0{secret_hash(finding.secret)}".encode("utf-8")
    ).hexdigest()

    entry = {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": _LEVEL[finding.severity],
        "message": {"text": _message(finding)},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": quote(path), "uriBaseId": "%SRCROOT%"},
                "region": {
                    "startLine": finding.line,
                    "startColumn": finding.column,
                    "endColumn": finding.column + len(finding.secret),
                },
            },
        }],
        "partialFingerprints": {"keysniffer/v1": fingerprint},
    }
    if finding.commit is not None:
        commit = finding.commit
        entry["properties"] = {
            "commit": {
                "sha": commit.sha,
                "author": commit.author,
                "email": commit.email,
                "date": commit.date,
            },
        }
    return entry


def render_sarif(result: ScanResult) -> str:
    findings = sort_findings(result.findings)

    rules: list[dict] = []
    rule_index: dict[str, int] = {}
    for finding in findings:
        if finding.rule_id not in rule_index:
            rule_index[finding.rule_id] = len(rules)
            rules.append(_rule(finding, result))

    document = {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "keysniffer",
                    "version": __version__,
                    "informationUri": INFORMATION_URI,
                    "rules": rules,
                },
            },
            "results": [
                _result(finding, rule_index[finding.rule_id], result) for finding in findings
            ],
        }],
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"
