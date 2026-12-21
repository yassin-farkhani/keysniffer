import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from keysniffer.cli import EXIT_CLEAN, EXIT_ERROR, main
from keysniffer.hook import MARKER, HookError, install_hook, uninstall_hook
from tests import fakes
from tests.gitrepo import Repo, requires_git

pytestmark = requires_git


@pytest.fixture
def repo(tmp_path, monkeypatch):
    # A global core.hooksPath would send the hook outside the test repo.
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "empty-gitconfig"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    path = tmp_path / "repo"
    path.mkdir()
    return Repo(path)


def test_hook_runs_this_python_with_lf_endings(repo):
    hook = install_hook(repo.path)
    assert hook == (repo.path / ".git" / "hooks" / "pre-commit").resolve()

    raw = hook.read_bytes()
    assert b"\r" not in raw
    text = raw.decode("utf-8")
    assert text.startswith("#!/bin/sh\n")
    assert MARKER in text
    assert Path(sys.executable).as_posix() in text
    assert text.rstrip().endswith("-m keysniffer scan --staged .")
    if os.name == "posix":
        assert hook.stat().st_mode & stat.S_IXUSR


def test_hook_blocks_a_commit_that_adds_a_secret(repo):
    install_hook(repo.path)

    repo.stage({"app.py": f"KEY = '{fakes.AWS_KEY}'\n"})
    with pytest.raises(subprocess.CalledProcessError) as blocked:
        repo.git("commit", "--quiet", "-m", "leak")
    # Git shows the hook's output on stderr.
    assert "aws-access-key-id" in blocked.value.stderr

    repo.stage({"app.py": "KEY = os.environ['KEY']\n"})
    repo.git("commit", "--quiet", "-m", "clean")
    assert repo.git("log", "--format=%s") == "clean"


def test_hook_goes_where_core_hookspath_points(repo):
    repo.git("config", "core.hooksPath", ".githooks")
    assert install_hook(repo.path) == (repo.path / ".githooks" / "pre-commit").resolve()


def test_install_from_a_subdirectory(repo):
    sub = repo.path / "src" / "app"
    sub.mkdir(parents=True)
    assert install_hook(sub) == (repo.path / ".git" / "hooks" / "pre-commit").resolve()


def test_existing_hook_is_kept_unless_forced(repo):
    hook = repo.path / ".git" / "hooks" / "pre-commit"
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text("#!/bin/sh\nmake lint\n")

    with pytest.raises(HookError, match="--force"):
        install_hook(repo.path)
    with pytest.raises(HookError, match="not installed by keysniffer"):
        uninstall_hook(repo.path)
    assert "make lint" in hook.read_text()

    install_hook(repo.path, force=True)
    assert MARKER in hook.read_text()


def test_reinstall_and_uninstall_own_hook(repo):
    install_hook(repo.path)
    hook = install_hook(repo.path)
    assert uninstall_hook(repo.path) == hook
    assert not hook.exists()
    with pytest.raises(HookError, match="no pre-commit hook"):
        uninstall_hook(repo.path)


def test_cli_install_and_uninstall(repo, capsys):
    assert main(["install-hook", str(repo.path)]) == EXIT_CLEAN
    output = capsys.readouterr().out
    assert "Installed" in output
    assert "git commit --no-verify" in output
    assert main(["install-hook", str(repo.path), "--uninstall"]) == EXIT_CLEAN
    assert "Removed" in capsys.readouterr().out


def test_cli_outside_a_repository(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    assert main(["install-hook", str(tmp_path)]) == EXIT_ERROR
    assert "not a Git repository" in capsys.readouterr().err


def test_pre_commit_framework_hook_definition():
    text = (Path(__file__).parent.parent / ".pre-commit-hooks.yaml").read_text("utf-8")
    assert "id: keysniffer" in text
    assert "entry: keysniffer scan --staged" in text
    assert "pass_filenames: false" in text
