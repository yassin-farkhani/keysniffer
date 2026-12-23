"""Create a small Git repository with fake leaked secrets to try Keysniffer on.

Usage: python demo/make_demo.py FOLDER
"""

from __future__ import annotations

import argparse
import base64
import os
import subprocess
import sys
from pathlib import Path

# Every secret is fake and built from pieces, so that GitHub push protection
# and Keysniffer itself do not flag this file.
FAKE = "KeysnifferDemo"
AWS_KEY = "AKIA" + "KEYSNIFFERDEMO" + "22"
GITHUB_TOKEN = "ghp" + "_" + FAKE + "0" * 22
GITHUB_FINE_GRAINED = "github" + "_pat_" + FAKE + "0" * 68
GITLAB_TOKEN = "glpat" + "-" + FAKE + "0" * 6
GOOGLE_KEY = "AI" + "za" + FAKE + "0" * 21
NPM_TOKEN = "npm" + "_" + FAKE + "0" * 22
PYPI_TOKEN = "pypi" + "-AgEIcHlwaS5vcmc" + FAKE + "0" * 40
SLACK_TOKEN = "xox" + "b-" + "0" * 12 + "-" + FAKE
STRIPE_KEY = "sk" + "_live_" + FAKE + "0" * 10
JWT = ".".join([
    base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("="),
    base64.urlsafe_b64encode(b'{"iss":"keysniffer-demo"}').decode().rstrip("="),
    FAKE * 3,
])
DB_PASSWORD = "vR8" + "tLq2" + "Zx9" + "KmW4"
FIXTURE_TOKEN = "h7N" + "pQ3s" + "Yd6" + "BfJ1"
PRIVATE_KEY = (
    "-----BEGIN " + "OPENSSH PRIVATE" + " KEY-----\n"
    + (FAKE * 5 + "\n") * 3
    + "-----END " + "OPENSSH PRIVATE" + " KEY-----\n"
)

ALICE = ("Alice Demo", "alice@example.com")
BOB = ("Bob Demo", "bob@example.com")

SETTINGS = f"""\
import os

DEBUG = False
DATABASE_USER = "shop"
DATABASE_PASSWORD = "{DB_PASSWORD}"
SESSION_SECRET = os.environ["SESSION_SECRET"]
"""

# (author, date, message, files); None deletes the file.
COMMITS = [
    (ALICE, "2026-03-02T09:15:00+01:00", "Add shop skeleton", {
        "README.md": "# Demo shop\n\nFake project with fake secrets.\n",
        "app/main.py": "def main():\n    print('Demo shop')\n",
        # Placeholders and references, which should not be reported.
        ".env.example": (
            "STRIPE_API_KEY=your-stripe-key-here\n"
            "DATABASE_PASSWORD=changeme123456\n"
            "SLACK_TOKEN=${SLACK_TOKEN}\n"
        ),
    }),
    (ALICE, "2026-03-03T11:40:00+01:00", "Add database and payment settings", {
        "app/settings.py": SETTINGS,
        "config/payments.env": f"STRIPE_API_KEY={STRIPE_KEY}\n",
        "web/maps.js": f'const mapsKey = "{GOOGLE_KEY}";\n',
        "web/search.js": f'const headers = {{ Authorization: "Bearer {JWT}" }};\n',
    }),
    (BOB, "2026-03-05T16:05:00+01:00", "Add deployment scripts", {
        "deploy/id_ed25519": PRIVATE_KEY,
        "deploy/aws.ini": f"[default]\naws_access_key_id = {AWS_KEY}\n",
        "deploy/mirror.sh": (
            "#!/bin/sh\n"
            f"git push https://bob:{GITHUB_TOKEN}@github.com/example/shop.git\n"
            f"GH_TOKEN={GITHUB_FINE_GRAINED} gh release create v1\n"
        ),
    }),
    (BOB, "2026-03-06T10:20:00+01:00", "Publish packages from CI", {
        ".gitlab-ci.yml": f"variables:\n  DEPLOY_TOKEN: {GITLAB_TOKEN}\n",
        ".npmrc": f"//registry.npmjs.org/:_authToken={NPM_TOKEN}\n",
        ".pypirc": f"[pypi]\nusername = __token__\npassword = {PYPI_TOKEN}\n",
    }),
    # Known false positives, silenced by path and by an inline comment.
    (ALICE, "2026-03-09T12:00:00+01:00", "Add tests", {
        ".keysnifferignore": "tests/fixtures/\n",
        "tests/fixtures/login.json": f'{{"token": "{FIXTURE_TOKEN}"}}\n',
        "tests/test_login.py": f'TOKEN = "{FIXTURE_TOKEN}"  # keysniffer:ignore\n',
    }),
    # Gone from the files, but still in the history.
    (BOB, "2026-03-10T09:30:00+01:00", "Remove deployment credentials", {
        "deploy/id_ed25519": None,
        "deploy/aws.ini": None,
        "deploy/mirror.sh": None,
    }),
]

STAGED = {"app/alerts.py": f'SLACK_BOT_TOKEN = "{SLACK_TOKEN}"\n'}


class DemoError(Exception):
    pass


def git(folder: Path, *args: str, env: dict[str, str] | None = None) -> None:
    try:
        subprocess.run(
            ["git", *args], cwd=folder, env={**os.environ, **(env or {})},
            check=True, capture_output=True, text=True,
        )
    except FileNotFoundError:
        raise DemoError("git is not installed or not on PATH") from None
    except subprocess.CalledProcessError as exc:
        raise DemoError(f"git {args[0]} failed: {exc.stderr.strip()}") from None


def write(folder: Path, files: dict[str, str | None]) -> None:
    for name, content in files.items():
        path = folder / name
        if content is None:
            path.unlink()
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")


def make_demo(folder: Path) -> None:
    if folder.exists() and (not folder.is_dir() or any(folder.iterdir())):
        raise DemoError(f"{folder} already exists and is not an empty folder")
    folder.mkdir(parents=True, exist_ok=True)

    git(folder, "init", "--quiet", "--initial-branch=main")
    git(folder, "config", "core.autocrlf", "false")
    for (name, email), date, message, files in COMMITS:
        write(folder, files)
        git(folder, "add", "--all", "--force")
        # --no-verify: a global pre-commit hook may well block these commits.
        git(
            folder, "-c", "commit.gpgsign=false",
            "commit", "--quiet", "--no-verify", "-m", message,
            env={
                "GIT_AUTHOR_NAME": name, "GIT_COMMITTER_NAME": name,
                "GIT_AUTHOR_EMAIL": email, "GIT_COMMITTER_EMAIL": email,
                "GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date,
            },
        )

    write(folder, STAGED)
    git(folder, "add", "--all", "--force")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Create a Git repository with fake leaked secrets to try Keysniffer on."
    )
    parser.add_argument("folder", type=Path, help="folder to create; must not exist or be empty")
    args = parser.parse_args(argv)
    try:
        make_demo(args.folder)
    except (DemoError, OSError) as exc:
        print(f"make_demo: error: {exc}", file=sys.stderr)
        return 2

    print(f"Demo repository created in {args.folder}. All its secrets are fake. Try:")
    for options in ("", " --history", " --staged", " --no-ignore"):
        print(f'  keysniffer scan "{args.folder}"{options}')
    return 0


if __name__ == "__main__":
    sys.exit(main())
