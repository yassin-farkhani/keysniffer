import json
from pathlib import Path

from keysniffer.models import Commit, Finding, ScanResult, Severity
from keysniffer.report_sarif import render_sarif
from tests import fakes

ROOT = Path("project")


def finding(rule_id="aws-access-key-id", severity=Severity.HIGH, path="app.py",
            line=1, secret=fakes.AWS_KEY, commit=None):
    return Finding(rule_id, f"{rule_id} description", severity, ROOT / path, line, 7,
                   secret, commit=commit)


def run(*findings):
    document = json.loads(render_sarif(ScanResult(root=ROOT, findings=list(findings))))
    assert document["version"] == "2.1.0"
    [run] = document["runs"]
    return run


def test_result_points_at_the_secret():
    [result] = run(finding(line=3))["results"]
    location = result["locations"][0]["physicalLocation"]
    assert location["artifactLocation"] == {"uri": "app.py", "uriBaseId": "%SRCROOT%"}
    assert location["region"] == {
        "startLine": 3, "startColumn": 7, "endColumn": 7 + len(fakes.AWS_KEY),
    }


def test_secret_is_masked_in_the_message_and_never_written():
    text = render_sarif(ScanResult(root=ROOT, findings=[finding()]))
    assert fakes.AWS_KEY not in text
    [result] = json.loads(text)["runs"][0]["results"]
    assert finding().masked in result["message"]["text"]


def test_each_rule_is_listed_once_and_results_point_to_it():
    sarif = run(
        finding("npm-token", Severity.HIGH, secret=fakes.NPM_TOKEN),
        finding("aws-access-key-id", line=2),
        finding("aws-access-key-id", line=5),
    )
    rule_ids = [rule["id"] for rule in sarif["tool"]["driver"]["rules"]]
    assert sorted(rule_ids) == ["aws-access-key-id", "npm-token"]
    for result in sarif["results"]:
        assert rule_ids[result["ruleIndex"]] == result["ruleId"]


def test_severity_maps_to_level_and_security_severity():
    sarif = run(
        finding("a", Severity.CRITICAL), finding("b", Severity.HIGH),
        finding("c", Severity.MEDIUM), finding("d", Severity.LOW),
    )
    rules = {
        rule["id"]: (
            rule["defaultConfiguration"]["level"],
            rule["properties"]["security-severity"],
        )
        for rule in sarif["tool"]["driver"]["rules"]
    }
    assert rules == {
        "a": ("error", "9.5"),
        "b": ("error", "8.0"),
        "c": ("warning", "5.5"),
        "d": ("note", "3.0"),
    }


def test_fingerprint_ignores_the_line_but_not_the_file():
    def fingerprint(f):
        return run(f)["results"][0]["partialFingerprints"]["keysniffer/v1"]

    assert fingerprint(finding(line=1)) == fingerprint(finding(line=40))
    assert fingerprint(finding(path="a.py")) != fingerprint(finding(path="b.py"))


def test_paths_are_encoded_as_uris():
    [result] = run(finding(path="docs/my café.py"))["results"]
    uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "docs/my%20caf%C3%A9.py"


def test_history_results_carry_the_commit():
    commit = Commit("1f0e3dad99908345f7439f8ffabdffc4f8b2e6e1", "Jane", "jane@example.com",
                    "2026-01-02T03:04:05+00:00")
    [result] = run(finding(commit=commit))["results"]
    assert "added in commit 1f0e3dad by Jane on 2026-01-02" in result["message"]["text"]
    assert result["properties"]["commit"]["sha"] == commit.sha


def test_clean_scan_is_still_a_valid_run():
    sarif = run()
    assert sarif["results"] == []
    assert sarif["tool"]["driver"]["name"] == "keysniffer"
