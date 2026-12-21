import re
from pathlib import Path

import pytest

from keysniffer.models import Finding, ScanResult, Severity
from keysniffer.remediation import next_steps, next_steps_title, steps_by_rule
from keysniffer.rules import load_rules


@pytest.mark.parametrize("rule", load_rules(), ids=lambda rule: rule.id)
def test_every_default_rule_explains_how_to_fix_it(rule):
    assert len(rule.remediation) >= 2
    for url in re.findall(r"https?://\S+", " ".join(rule.remediation)):
        assert url.startswith("https://")


def finding(rule_id, steps=("step",)):
    return Finding(rule_id, "x", Severity.HIGH, Path("a.py"), 1, 1, "s", remediation=steps)


def test_steps_are_grouped_by_rule_in_order_of_appearance():
    grouped = steps_by_rule([finding("b", ("b1",)), finding("a", ("a1",)), finding("b", ("b1",))])
    assert list(grouped.items()) == [("b", (2, ("b1",))), ("a", (1, ("a1",)))]


@pytest.mark.parametrize("fields, title, expected", [
    ({}, "Then, in the code", "keysniffer scan --history"),
    ({"staged": True}, "Then, before committing", "git restore --staged"),
    ({"commits_scanned": 3}, "Then, in the Git history", "git filter-repo"),
])
def test_next_steps_depend_on_what_was_scanned(fields, title, expected):
    result = ScanResult(root=Path("."), findings=[], **fields)
    assert next_steps_title(result) == title
    assert expected in " ".join(next_steps(result))
