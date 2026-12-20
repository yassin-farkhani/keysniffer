import pytest

from keysniffer.git import GitError
from keysniffer.ignore import PathIgnore
from keysniffer.rules import load_rules
from keysniffer.scanner import scan_path, scan_staged
from tests import fakes
from tests.gitrepo import Repo, requires_git

pytestmark = requires_git

RULES = load_rules()


@pytest.fixture
def repo(tmp_path):
    return Repo(tmp_path)


def test_staged_secret_is_found_with_its_line(repo):
    repo.commit({"app.py": "import os\n"})
    repo.stage({"app.py": f"import os\nKEY = '{fakes.AWS_KEY}'\n"})

    result = scan_staged(repo.path, RULES)

    [finding] = result.findings
    assert (finding.path.name, finding.line, finding.commit) == ("app.py", 2, None)
    assert result.files_scanned == 1


def test_works_before_the_first_commit(repo):
    repo.stage({"app.py": f"KEY = '{fakes.AWS_KEY}'\n"})
    assert len(scan_staged(repo.path, RULES).findings) == 1


def test_unstaged_changes_are_not_scanned(repo):
    repo.commit({"app.py": "import os\n"})
    repo.write({"app.py": f"KEY = '{fakes.AWS_KEY}'\n", "new.py": f"K = '{fakes.AWS_KEY}'\n"})
    assert scan_staged(repo.path, RULES).findings == []


def test_index_is_scanned_not_the_working_tree(repo):
    # Staged with the secret, then cleaned up on disk without `git add`:
    # the commit would still contain it.
    repo.stage({"app.py": f"KEY = '{fakes.AWS_KEY}'\n"})
    repo.write({"app.py": "KEY = os.environ['KEY']\n"})
    assert len(scan_staged(repo.path, RULES).findings) == 1


def test_secrets_already_committed_are_not_reported_again(repo):
    repo.commit({"app.py": f"KEY = '{fakes.AWS_KEY}'\n"})
    repo.stage({"app.py": f"KEY = '{fakes.AWS_KEY}'\nDEBUG = False\n"})
    assert scan_staged(repo.path, RULES).findings == []


def test_ignore_file_applies(repo):
    repo.stage({
        "app.py": "DEBUG = False\n",
        "fixtures/keys.env": f"KEY={fakes.AWS_KEY}\n",
    })
    result = scan_staged(repo.path, RULES, PathIgnore.parse("fixtures/\n"))
    assert result.findings == []
    assert result.files_scanned == 1


def test_folder_outside_a_repository_is_an_error(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    with pytest.raises(GitError, match="not a Git repository"):
        scan_staged(tmp_path, RULES)


def test_bom_does_not_shift_columns_on_the_first_line(repo):
    # Out-File -Encoding utf8 in PowerShell 5.1 starts files with a BOM.
    repo.stage({"app.py": f"\ufeffKEY = '{fakes.AWS_KEY}'\n"})

    [staged] = scan_staged(repo.path, RULES).findings
    [on_disk] = scan_path(repo.path, RULES).findings
    assert staged.column == on_disk.column == 8

