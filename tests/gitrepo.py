import os
import shutil
import subprocess

import pytest

requires_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


class Repo:
    def __init__(self, path):
        self.path = path
        self.git("init", "-q")

    def git(self, *args):
        # Fixed identity and dates, and nothing from the user's config that
        # could sign commits, run hooks or convert line endings.
        env = {
            **os.environ,
            "GIT_AUTHOR_DATE": "2026-01-02T03:04:05+00:00",
            "GIT_COMMITTER_DATE": "2026-01-02T03:04:05+00:00",
        }
        command = [
            "git",
            "-c", "user.name=Test Author",
            "-c", "user.email=author@example.com",
            "-c", "commit.gpgsign=false",
            "-c", "core.autocrlf=false",
            "-c", "init.defaultBranch=main",
            *args,
        ]
        done = subprocess.run(
            command, cwd=self.path, env=env, capture_output=True, text=True, check=True
        )
        return done.stdout.strip()

    def write(self, files):
        for name, content in files.items():
            path = self.path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content.encode("utf-8"))

    def stage(self, files=None, remove=()):
        self.write(files or {})
        for name in remove:
            (self.path / name).unlink()
        self.git("add", "--all")

    def commit(self, files=None, remove=()):
        self.stage(files, remove)
        self.git("commit", "--quiet", "--no-verify", "--allow-empty", "-m", "change")
        return self.git("rev-parse", "HEAD")
