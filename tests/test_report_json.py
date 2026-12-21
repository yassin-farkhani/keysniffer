import json
from pathlib import Path

from keysniffer.baseline import secret_hash
from keysniffer.models import Commit, Finding, ScanResult, Severity
from keysniffer.report_json import render_json
from tests import fakes

ROOT = Path("project")


def finding(severity=Severity.HIGH, path="app.py", line=1, commit=None):
    return Finding(
        "aws-access-key-id", "AWS access key ID", severity,
        ROOT / path, line, 7, fakes.AWS_KEY, commit=commit,
    )


def render(**fields):
    return json.loads(render_json(ScanResult(root=ROOT, **fields)))


def test_finding_fields_never_include_the_secret():
    text = render_json(ScanResult(root=ROOT, findings=[finding()]))
    assert fakes.AWS_KEY not in text

    [entry] = json.loads(text)["findings"]
    assert entry == {
        "rule_id": "aws-access-key-id",
        "description": "AWS access key ID",
        "severity": "high",
        "path": "app.py",
        "line": 1,
        "column": 7,
        "secret": finding().masked,
        "fingerprint": secret_hash(fakes.AWS_KEY),
        "commit": None,
        "remediation": [],
    }


def test_findings_are_sorted_like_the_text_report():
    data = render(findings=[
        finding(Severity.MEDIUM, "a.py"),
        finding(Severity.CRITICAL, "z.py"),
        finding(Severity.HIGH, "b.py", line=9),
        finding(Severity.HIGH, "b.py", line=2),
    ])
    order = [(f["severity"], f["path"], f["line"]) for f in data["findings"]]
    assert order == [
        ("critical", "z.py", 1), ("high", "b.py", 2), ("high", "b.py", 9), ("medium", "a.py", 1),
    ]


def test_summary_counts_every_severity():
    data = render(
        findings=[finding(Severity.HIGH), finding(Severity.HIGH, line=2)],
        ignored=[finding()],
        baselined=[finding(), finding()],
    )
    assert data["summary"] == {
        "findings": 2,
        "by_severity": {"critical": 0, "high": 2, "medium": 0, "low": 0},
        "ignored": 1,
        "baselined": 2,
    }


def test_history_findings_include_the_commit():
    commit = Commit("1f0e3dad99908345f7439f8ffabdffc4f8b2e6e1", "Jane", "jane@example.com",
                    "2026-01-02T03:04:05+00:00")
    data = render(findings=[finding(commit=commit)], commits_scanned=3)

    assert data["findings"][0]["commit"] == {
        "sha": commit.sha, "author": "Jane", "email": "jane@example.com", "date": commit.date,
    }
    assert data["scan"] == {
        "mode": "history", "root": "project",
        "files_scanned": None, "files_skipped": None, "commits_scanned": 3,
    }


def test_scan_counters_by_mode():
    files = render(findings=[], files_scanned=4, files_skipped=1)["scan"]
    staged = render(findings=[], files_scanned=2, staged=True)["scan"]
    assert (files["mode"], files["files_scanned"], files["files_skipped"]) == ("files", 4, 1)
    assert (staged["mode"], staged["files_scanned"]) == ("staged", 2)
    assert staged["files_skipped"] is None


def test_non_ascii_paths_are_kept_readable():
    text = render_json(ScanResult(root=ROOT, findings=[finding(path="café.py")]))
    assert '"path": "café.py"' in text
