import re
from pathlib import Path

import pytest

from keysniffer import __version__
from keysniffer.rules import load_rules

ROOT = Path(__file__).parent.parent


@pytest.mark.parametrize("name", ["README.md", "README.es.md"])
def test_rules_table_matches_the_default_rules(name):
    text = (ROOT / name).read_text("utf-8")
    documented = re.findall(r"^\| `([\w-]+)` \| .+ \| (\w+) \|$", text, re.MULTILINE)
    assert documented == [(rule.id, str(rule.severity)) for rule in load_rules()]


@pytest.mark.parametrize("name", ["README.md", "README.es.md"])
def test_install_examples_use_the_current_version(name):
    text = (ROOT / name).read_text("utf-8")
    versions = re.findall(r"keysniffer@v([\d.]+)|rev: v([\d.]+)", text)
    assert {a or b for a, b in versions} == {__version__}


@pytest.mark.parametrize("name", ["README.md", "README.es.md", "SECURITY.md"])
def test_relative_links_point_to_existing_files(name):
    text = (ROOT / name).read_text("utf-8")
    links = re.findall(r"\]\((?!https?://)([^)#]+)\)", text)
    assert [link for link in links if not (ROOT / link).exists()] == []
