# Keysniffer

Find leaked secrets (API keys, tokens, private keys) in your code before someone else does.

> **Status:** work in progress. This README will be expanded as the project grows.

## Quick start

```bash
pip install -e ".[dev]"
keysniffer scan path/to/project
```

Exit codes: `0` no secrets found, `1` secrets found, `2` error.

Options for `keysniffer scan [PATH]`:

| Option | What it does |
|---|---|
| `--rules FILE` | Use a custom TOML rules file instead of the built-in rules. |
| `--history` | Scan every commit in the Git history instead of the files on disk. |
| `--staged` | Scan only the changes staged for the next commit. |
| `--ignore-file FILE` | Read paths to skip from `FILE` instead of `.keysnifferignore`. |
| `--baseline FILE` | Read known findings from `FILE` instead of `.keysniffer-baseline.json`. |
| `--no-ignore` | Report everything: ignore comments, ignore file and baseline are not applied. |

## Scanning Git history

Deleting a secret in a new commit does not remove it from the repository:
anyone who clones it can still read the old commits. `--history` scans the
lines added by every commit reachable from `HEAD`, and each finding shows the
commit, date and author that introduced it:

```text
[HIGH]      github-token  deploy.yml:4:15
            GitHub personal access, OAuth or app token
            ghp_********************************0000
            commit 98a9e6a3 on 2026-12-15 by Jane Doe <jane@example.com>
```

A secret is reported once, in the commit that added it. Renaming the file or
deleting the line later does not report it again. Scanning a subdirectory
limits the history to that directory. Ignore comments, `.keysnifferignore`
and the baseline work the same way as on files.

`--staged` scans what `git commit` would record right now: the lines added in
the index, not the files on disk. A secret that was staged and then removed
from the file without running `git add` again is still reported, because it
would still be committed. It exits with `1` when it finds something, so it can
block a commit from a pre-commit hook.

## Ignoring false positives

**One line.** Add `keysniffer:ignore` anywhere on the line, usually in a comment.
To silence only some rules, list their IDs:

```python
TEST_TOKEN = "..."  # keysniffer:ignore
API_KEY = "..."     # keysniffer:ignore[generic-secret]
```

**Whole files or folders.** Create a `.keysnifferignore` file in the directory
you scan. It uses `.gitignore` syntax: `*`, `**`, `?`, `[abc]`, a trailing `/`
for directories, a leading `/` to anchor at the root and `!` to re-include.

```gitignore
# Fake credentials used by the tests, except one file
tests/fixtures/*
!tests/fixtures/real-config.yml
*.min.js
```

As in Git, a file cannot be re-included if its parent directory is excluded:
use `tests/fixtures/*` rather than `tests/fixtures/` when you need `!`.

**Findings you already know about.** When you adopt Keysniffer in an existing
project, record the current findings in a baseline and fix them over time.
`scan` then reports only new ones:

```bash
keysniffer baseline path/to/project   # writes .keysniffer-baseline.json
keysniffer scan path/to/project       # 0 findings, 5 in baseline
```

The baseline stores the rule, the file and a SHA-256 hash of each secret,
never the secret itself. A hash of a long random token cannot be reversed, but
a short or common password can be guessed from it: rotate those instead of
adding them to the baseline. Line numbers are only there for reference, so a
known secret that moves to another line is still recognised.
Run `keysniffer baseline` again to refresh it after fixing findings.
`keysniffer baseline` accepts `--rules`, `--ignore-file`, `--no-ignore` and
`--output FILE`.

Ignored and baselined findings still appear as counts in the summary, so they
are never hidden completely. Use `--no-ignore` to review all of them.

## Running the tests

```bash
pytest
```

## License

MIT
