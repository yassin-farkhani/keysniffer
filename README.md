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
| `--no-ignore` | Report everything: ignore comments and ignore files are not applied. |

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

Ignored findings still appear as a count in the summary, so they are never
hidden completely. Use `--no-ignore` to review all of them.

## Running the tests

```bash
pytest
```

## License

MIT
