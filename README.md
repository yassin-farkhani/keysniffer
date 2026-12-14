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
| `--ignore-file FILE` | Read paths to skip from `FILE` instead of `.keysnifferignore`. |
| `--baseline FILE` | Read known findings from `FILE` instead of `.keysniffer-baseline.json`. |
| `--no-ignore` | Report everything: ignore comments, ignore file and baseline are not applied. |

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
