import json
from pathlib import Path

import pytest

from keysniffer.baseline import Baseline, BaselineError, secret_hash
from keysniffer.models import Finding, ScanResult, Severity
from tests import fakes

ROOT = Path("project")


def finding(secret=fakes.AWS_KEY, path="app/config.py", line=3, rule_id="aws-access-key-id"):
    return Finding(rule_id, "x", Severity.HIGH, ROOT / path, line, 1, secret)


def result(*findings):
    return ScanResult(root=ROOT, findings=list(findings))


def test_render_stores_a_hash_never_the_secret():
    text = Baseline.render(result(finding()))
    assert fakes.AWS_KEY not in text
    [entry] = json.loads(text)["findings"]
    assert entry == {
        "rule_id": "aws-access-key-id",
        "path": "app/config.py",
        "line": 3,
        "hash": secret_hash(fakes.AWS_KEY),
    }


def test_render_is_sorted_and_stable():
    text = Baseline.render(result(finding(path="b.py"), finding(path="a.py", line=9)))
    paths = [entry["path"] for entry in json.loads(text)["findings"]]
    assert paths == ["a.py", "b.py"]
    assert text == Baseline.render(result(finding(path="a.py", line=9), finding(path="b.py")))


def test_known_findings_move_out_of_the_report():
    baseline = Baseline.parse(Baseline.render(result(finding())))
    scan = result(finding(), finding(secret=fakes.NPM_TOKEN, rule_id="npm-token"))
    baseline.apply(scan)
    assert [f.rule_id for f in scan.findings] == ["npm-token"]
    assert [f.rule_id for f in scan.baselined] == ["aws-access-key-id"]


def test_moved_line_still_matches():
    baseline = Baseline.parse(Baseline.render(result(finding(line=3))))
    scan = result(finding(line=40))
    baseline.apply(scan)
    assert scan.findings == []


@pytest.mark.parametrize("changed", [
    {"path": "app/other.py"},
    {"secret": fakes.AWS_KEY[:-1] + "Z"},
])
def test_same_rule_elsewhere_or_with_another_secret_is_new(changed):
    baseline = Baseline.parse(Baseline.render(result(finding())))
    scan = result(finding(**changed))
    baseline.apply(scan)
    assert len(scan.findings) == 1


@pytest.mark.parametrize("text, message", [
    ("not json", "invalid JSON"),
    ('{"version": 2, "findings": []}', "version"),
    ('{"version": 1, "findings": [{"rule_id": "x"}]}', "rule_id, path and hash"),
    ('{"version": 1}', "rule_id, path and hash"),
])
def test_invalid_baseline_is_rejected(text, message):
    with pytest.raises(BaselineError, match=message):
        Baseline.parse(text)
