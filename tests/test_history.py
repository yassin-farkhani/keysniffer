import pytest

from keysniffer.git import GitError
from keysniffer.ignore import PathIgnore
from keysniffer.rules import load_rules
from keysniffer.scanner import scan_history
from tests import fakes
from tests.gitrepo import Repo, requires_git

pytestmark = requires_git

RULES = load_rules()


@pytest.fixture
def repo(tmp_path):
    return Repo(tmp_path)


def test_secret_removed_later_is_still_found(repo):
    added = repo.commit({"config.py": f"DEBUG = True\nKEY = '{fakes.AWS_KEY}'\n"})
    repo.commit({"config.py": "DEBUG = True\n"})

    result = scan_history(repo.path, RULES)

    [finding] = result.findings
    assert finding.rule_id == "aws-access-key-id"
    assert (finding.path.name, finding.line) == ("config.py", 2)
    assert finding.commit.sha == added
    assert finding.commit.author == "Test Author"
    assert finding.commit.email == "author@example.com"
    assert finding.commit.date.startswith("2026-01-02")
    assert result.commits_scanned == 2


def test_secret_is_reported_only_in_the_commit_that_added_it(repo):
    added = repo.commit({"app.py": f"KEY = '{fakes.AWS_KEY}'\nNAME = 'a'\n"})
    repo.commit({"app.py": f"KEY = '{fakes.AWS_KEY}'\nNAME = 'b'\n"})
    repo.commit(remove=["app.py"])

    [finding] = scan_history(repo.path, RULES).findings
    assert finding.commit.sha == added


def test_renamed_file_is_not_reported_again(repo):
    repo.commit({"old.py": f"KEY = '{fakes.AWS_KEY}'\n"})
    repo.git("mv", "old.py", "new.py")
    repo.commit()

    [finding] = scan_history(repo.path, RULES).findings
    assert finding.path.name == "old.py"


def test_ignore_file_and_excluded_directories_apply(repo):
    repo.commit({
        "app.py": f"KEY = '{fakes.AWS_KEY}'\n",
        "tests/fixtures/keys.env": f"KEY={fakes.AWS_KEY}\n",
        "node_modules/pkg/index.js": f"var k = '{fakes.AWS_KEY}'\n",
    })
    ignore = PathIgnore.parse("fixtures/\n")

    findings = scan_history(repo.path, RULES, ignore).findings
    assert [f.path.name for f in findings] == ["app.py"]


def test_inline_ignore_applies_to_history(repo):
    repo.commit({"app.py": f"KEY = '{fakes.AWS_KEY}'  # keysniffer:ignore\n"})
    result = scan_history(repo.path, RULES)
    assert result.findings == []
    assert len(result.ignored) == 1


def test_subdirectory_limits_the_scan(repo):
    repo.commit({
        "backend/settings.py": f"KEY = '{fakes.AWS_KEY}'\n",
        "frontend/env.js": f"const t = '{fakes.NPM_TOKEN}'\n",
    })
    result = scan_history(repo.path / "backend", RULES)
    [finding] = result.findings
    assert result.display_path(finding.path) == "settings.py"


def test_repository_without_commits(repo):
    result = scan_history(repo.path, RULES)
    assert result.findings == []
    assert result.commits_scanned == 0


def test_folder_outside_a_repository_is_an_error(tmp_path, monkeypatch):
    # Stops Git from finding a repository in a parent folder of tmp_path.
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    with pytest.raises(GitError, match="not a Git repository"):
        scan_history(tmp_path, RULES)


def test_bom_does_not_shift_columns_in_history(repo):
    repo.commit({"app.py": f"\ufeffKEY = '{fakes.AWS_KEY}'\nK2 = '{fakes.AWS_KEY}'\n"})
    findings = scan_history(repo.path, RULES).findings
    assert sorted((f.line, f.column) for f in findings) == [(1, 8), (2, 7)]

