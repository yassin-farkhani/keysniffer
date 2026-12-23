import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

from keysniffer.ignore import PathIgnore
from keysniffer.rules import load_rules
from keysniffer.scanner import scan_history, scan_path, scan_staged
from tests.gitrepo import requires_git

pytestmark = requires_git

RULES = load_rules()
SCRIPT = Path(__file__).parent.parent / "demo" / "make_demo.py"

spec = importlib.util.spec_from_file_location("make_demo", SCRIPT)
make_demo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(make_demo)


def rule_ids(result):
    return {finding.rule_id for finding in result.findings}


@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    folder = tmp_path_factory.mktemp("demo") / "shop"
    make_demo.make_demo(folder)
    ignore = PathIgnore.parse((folder / ".keysnifferignore").read_text("utf-8"))
    return folder, ignore


def test_demo_triggers_every_default_rule(demo):
    # A new default rule needs its example in the demo.
    folder, ignore = demo
    found = rule_ids(scan_path(folder, RULES, ignore)) | rule_ids(
        scan_history(folder, RULES, ignore)
    )
    assert found == {rule.id for rule in RULES}


def test_some_secrets_are_only_in_the_history(demo):
    folder, ignore = demo
    on_disk = rule_ids(scan_path(folder, RULES, ignore))
    in_history = rule_ids(scan_history(folder, RULES, ignore))
    assert in_history - on_disk == {
        "private-key", "aws-access-key-id", "github-token", "github-fine-grained-token",
    }


def test_one_secret_is_staged(demo):
    folder, ignore = demo
    assert rule_ids(scan_staged(folder, RULES, ignore)) == {"slack-token"}


def test_false_positives_are_silenced(demo):
    folder, ignore = demo
    result = scan_path(folder, RULES, ignore)
    assert [f.path.name for f in result.ignored] == ["test_login.py"]
    assert not {f.path.name for f in result.findings} & {".env.example", "login.json"}


def test_existing_folder_is_not_touched(tmp_path, capsys):
    (tmp_path / "notes.txt").write_text("mine")
    assert make_demo.main([str(tmp_path)]) == 2
    assert "not an empty folder" in capsys.readouterr().err
    assert [p.name for p in tmp_path.iterdir()] == ["notes.txt"]


def test_script_runs_on_its_own(tmp_path):
    folder = tmp_path / "shop"
    done = subprocess.run(
        [sys.executable, str(SCRIPT), str(folder)], capture_output=True, text=True, check=True
    )
    assert "--history" in done.stdout
    assert (folder / ".git").is_dir()
