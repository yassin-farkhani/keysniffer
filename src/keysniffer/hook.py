from __future__ import annotations

import shlex
import stat
import sys
from pathlib import Path

from keysniffer.git import hooks_dir

MARKER = "# keysniffer pre-commit hook"


class HookError(Exception):
    pass


def hook_script() -> str:
    # The hook calls this same Python by its full path, so it works when Git
    # runs it from an editor or a shell where the virtualenv is not active.
    python = shlex.quote(Path(sys.executable).as_posix())
    return (
        "#!/bin/sh\n"
        f"{MARKER}. Reinstall with: keysniffer install-hook\n"
        "# Blocks commits that add secrets. Skip it once with: git commit --no-verify\n"
        f"exec {python} -m keysniffer scan --staged .\n"
    )


def _is_ours(hook: Path) -> bool:
    try:
        return MARKER in hook.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


def install_hook(repo: Path, force: bool = False) -> Path:
    hook = hooks_dir(repo) / "pre-commit"
    if hook.exists() and not force and not _is_ours(hook):
        raise HookError(f"{hook} already exists and was not installed by keysniffer; "
                        "use --force to replace it")
    hook.parent.mkdir(parents=True, exist_ok=True)
    # LF only: a carriage return after "#!/bin/sh" breaks the hook.
    hook.write_text(hook_script(), encoding="utf-8", newline="\n")
    hook.chmod(hook.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hook


def uninstall_hook(repo: Path) -> Path:
    hook = hooks_dir(repo) / "pre-commit"
    if not hook.exists():
        raise HookError(f"no pre-commit hook at {hook}")
    if not _is_ours(hook):
        raise HookError(f"{hook} was not installed by keysniffer; leaving it alone")
    hook.unlink()
    return hook
