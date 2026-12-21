from __future__ import annotations

import io
import subprocess
import tempfile
from collections.abc import Iterator
from pathlib import Path

from keysniffer.models import Commit


class GitError(RuntimeError):
    pass


_FIELD_SEPARATOR = "\x1f"
_COMMIT_MARKER = "\x00"

# Fixed so that the user's Git configuration cannot change the output format.
_CONFIG = (
    "-c", "core.quotePath=false",
    "-c", "i18n.logOutputEncoding=utf-8",
)
_DIFF_OPTIONS = (
    "--patch", "--unified=0", "--relative",
    "--no-color", "--no-ext-diff", "--no-textconv",
    "--src-prefix=a/", "--dst-prefix=b/",
)
_LOG_OPTIONS = (
    *_DIFF_OPTIONS,
    "--no-show-signature",
    # Each commit starts with a NUL byte, which cannot appear in a text diff.
    "--format=%x00%H%x1f%an%x1f%ae%x1f%aI",
)


def _run(cwd: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(["git", *_CONFIG, *args], cwd=cwd, capture_output=True)
    except FileNotFoundError:
        raise GitError("git is not installed or not on PATH") from None


def _check_repository(path: Path) -> bool:
    # Returns whether the repository has any commits.
    inside = _run(path, "rev-parse", "--is-inside-work-tree")
    if inside.returncode != 0:
        raise GitError(f"not a Git repository: {path}")
    return _run(path, "rev-parse", "--verify", "--quiet", "HEAD").returncode == 0


def hooks_dir(path: Path) -> Path:
    # Honours core.hooksPath and linked worktrees, unlike a fixed .git/hooks.
    _check_repository(path)
    done = _run(path, "rev-parse", "--git-path", "hooks")
    if done.returncode != 0:
        raise GitError(done.stderr.decode("utf-8", errors="replace").strip())
    return (path / done.stdout.decode("utf-8").strip()).resolve()


def _parse_header(line: str) -> Commit:
    sha, author, email, date = line.split(_FIELD_SEPARATOR, 3)
    return Commit(sha, author, email, date)


# Commits reachable from HEAD, newest first, each with its diff limited to
# `path`. Paths in the diffs are relative to `path`.
def iter_commits(path: Path) -> Iterator[tuple[Commit, str]]:
    if not _check_repository(path):
        return

    # stderr goes to a file: a full pipe would block Git while we read stdout.
    with tempfile.TemporaryFile() as stderr, subprocess.Popen(
        ["git", *_CONFIG, "log", *_LOG_OPTIONS, "--", "."],
        cwd=path, stdout=subprocess.PIPE, stderr=stderr,
    ) as process:
        # newline="\n" keeps a lone \r inside a line instead of splitting on it.
        stdout = io.TextIOWrapper(
            process.stdout, encoding="utf-8", errors="replace", newline="\n"
        )
        commit: Commit | None = None
        lines: list[str] = []
        try:
            for line in stdout:
                if line.startswith(_COMMIT_MARKER):
                    if commit is not None:
                        yield commit, "".join(lines)
                    commit, lines = _parse_header(line[1:].rstrip("\n")), []
                else:
                    lines.append(line)
            if commit is not None:
                yield commit, "".join(lines)
        except GeneratorExit:
            process.kill()
            raise

        if process.wait() != 0:
            stderr.seek(0)
            message = stderr.read().decode("utf-8", errors="replace").strip()
            raise GitError(message or "git log failed")


# What `git commit` would record now: the index, not the working tree, so a
# file staged with a secret and cleaned up afterwards is still caught.
def staged_diff(path: Path) -> str:
    _check_repository(path)
    done = _run(path, "diff", "--cached", *_DIFF_OPTIONS, "--", ".")
    if done.returncode != 0:
        message = done.stderr.decode("utf-8", errors="replace").strip()
        raise GitError(message or "git diff failed")
    return done.stdout.decode("utf-8", errors="replace")

