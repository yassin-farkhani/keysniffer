# Keysniffer

![built with AI assistance](https://img.shields.io/badge/built%20with-AI%20assistance-b8de3f?labelColor=1c2a26)

**English** | [Español](README.es.md)

Keysniffer is a command-line tool that detects secrets committed to source
code: API keys, access tokens, private keys and passwords. It scans the files
in a directory, the full Git history of a repository, or only the changes
staged for the next commit, so it can be used both to audit an existing
project and to stop new leaks before they are committed.

Detection combines two approaches. Rules for known formats (AWS, GitHub,
GitLab, Stripe, Slack, npm, PyPI and others) identify a secret by its
structure. A generic rule covers credentials without a recognisable format by
looking for high-entropy values assigned to variables such as `password`,
`secret`, `token` or `api_key`, and filters out placeholders and references
to environment variables.

Each finding comes with remediation guidance: how to revoke or rotate that
type of secret, and what else to do depending on whether it is only in a file,
staged, or already part of the Git history. Results are available as a text
report, JSON or SARIF for GitHub code scanning. Secrets are always masked in
the output and never stored in plain text.

![Keysniffer finding a Stripe key, blocking a commit with a Slack token and scanning the Git history](docs/demo.gif)

## Installation

Keysniffer needs Python 3.11 or later, and Git to scan the history or staged
changes. It is tested on Windows and Linux.

```bash
pip install git+https://github.com/yassin-farkhani/keysniffer@v0.1.0
```

With [pipx](https://pipx.pypa.io), replace `pip` with `pipx` to install it as a
standalone command, isolated from other projects.

## Usage

```bash
keysniffer scan path/to/project             # files in a folder
keysniffer scan path/to/project --history   # every commit
keysniffer scan path/to/project --staged    # changes about to be committed
```

Exit codes: `0` no secrets found, `1` secrets found, `2` error.

Options for `keysniffer scan [PATH]`:

| Option | Description |
|---|---|
| `--rules FILE` | Use a custom TOML rules file instead of the built-in rules. |
| `--history` | Scan every commit in the Git history instead of the files on disk. |
| `--staged` | Scan only the changes staged for the next commit. |
| `--ignore-file FILE` | Read paths to skip from `FILE` instead of `.keysnifferignore`. |
| `--baseline FILE` | Read known findings from `FILE` instead of `.keysniffer-baseline.json`. |
| `--no-ignore` | Report everything: ignore comments, ignore file and baseline are not applied. |
| `--format json\|sarif` | Print the report as JSON or SARIF instead of text. |
| `-o FILE`, `--output FILE` | Write the report to `FILE` in UTF-8 instead of the console. |

## Detected secrets

| Rule | Detects | Severity |
|---|---|---|
| `aws-access-key-id` | AWS access key IDs (`AKIA…`, `ASIA…`) | high |
| `github-token` | GitHub personal access, OAuth and app tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`) | high |
| `github-fine-grained-token` | GitHub fine-grained personal access tokens (`github_pat_`) | high |
| `private-key` | Private keys in PEM format (RSA, EC, OpenSSH, PGP…) | critical |
| `slack-token` | Slack bot, user and app tokens (`xox…`) | high |
| `stripe-live-key` | Stripe live secret and restricted keys (`sk_live_`, `rk_live_`) | critical |
| `google-api-key` | Google API keys (`AIza…`) | medium |
| `gitlab-token` | GitLab personal access tokens (`glpat-`) | high |
| `npm-token` | npm access tokens (`npm_`) | high |
| `pypi-token` | PyPI upload tokens (`pypi-`) | high |
| `jwt` | JSON Web Tokens (`eyJ…`) | medium |
| `generic-secret` | High-entropy values assigned to variables named like a credential | medium |

Rules are defined in [`default_rules.toml`](src/keysniffer/default_rules.toml).
Use `--rules FILE` to scan with your own rules file in the same format.

## Demo

`demo/make_demo.py` creates a small Git repository with fake secrets that
trigger every built-in rule. It must be run from a clone of this repository:

```bash
python demo/make_demo.py ../keysniffer-demo
keysniffer scan ../keysniffer-demo             # 8 findings, 1 ignored
keysniffer scan ../keysniffer-demo --history   # 11 findings, 1 ignored
keysniffer scan ../keysniffer-demo --staged    # 1 finding
```

Four of the secrets were deleted in the last commit, so they only appear with
`--history`. One more is staged but not committed. The repository also
contains placeholders and test tokens that are not reported, and
`--no-ignore` shows the ones silenced by an ignore comment or by
`.keysnifferignore`. The secrets are built when the script runs, so no
complete token is stored in this repository.

## Scanning Git history

Removing a secret in a new commit does not remove it from the repository:
earlier commits still contain it and can be read by anyone with a clone.
`--history` scans the lines added by every commit reachable from `HEAD`, and
each finding shows the commit, date and author that introduced it:

```text
[HIGH]      github-token  deploy.yml:4:15
            GitHub personal access, OAuth or app token
            ghp_********************************0000
            commit 98a9e6a3 on 2026-12-15 by Jane Doe <jane@example.com>
```

A secret is reported once, in the commit that added it. Renaming the file or
deleting the line later does not report it again. Scanning a subdirectory
limits the history to that directory. Ignore comments, `.keysnifferignore`
and the baseline apply in the same way as when scanning files.

`--staged` scans what `git commit` would record at that moment: the lines
added in the index, not the files on disk. A secret that was staged and then
removed from the file without running `git add` again is still reported,
because it would still be committed. The command exits with `1` when it finds
a secret, so it can block a commit from a pre-commit hook.

## Pre-commit hook

To check every commit automatically, install the Git hook:

```bash
keysniffer install-hook
```

This writes a `pre-commit` hook that runs `keysniffer scan --staged` before
each commit and rejects the commit if a secret is found. The hook calls the
Python interpreter that installed it by its full path, so it also works from
editors and terminals where the virtual environment is not active. It honours
`core.hooksPath` and does not replace an existing hook installed by another
tool unless `--force` is given. `keysniffer install-hook --uninstall` removes
it, and `git commit --no-verify` skips the check for a single commit.

Projects that use the [pre-commit](https://pre-commit.com) framework can add
Keysniffer to `.pre-commit-config.yaml` instead:

```yaml
repos:
  - repo: https://github.com/yassin-farkhani/keysniffer
    rev: v0.1.0
    hooks:
      - id: keysniffer
```

## GitHub Actions

Keysniffer can run in CI and publish its results as code scanning alerts in
the repository's **Security and quality** tab. This workflow scans the full Git history
on every push and pull request:

```yaml
name: Secret scan

on:
  push:
  pull_request:

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: actions/setup-python@v7
        with:
          python-version: "3.x"
      - run: python -m pip install git+https://github.com/yassin-farkhani/keysniffer@v0.1.0
      - run: keysniffer scan . --history --format sarif -o keysniffer.sarif
      - if: always() && hashFiles('keysniffer.sarif') != ''
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: keysniffer.sarif
          category: keysniffer
```

`fetch-depth: 0` downloads the whole history; without it, `--history` only
sees the last commit. The job fails when secrets are found, and the upload
step still runs (`always()`) so the alerts are published. Uploading requires
the `security-events: write` permission, which GitHub does not grant to pull
requests from forks. This repository runs the same workflow on itself, in
[`.github/workflows/secret-scan.yml`](.github/workflows/secret-scan.yml).

## Remediation guidance

After the findings, the report lists the steps to resolve them, grouped by
rule so each set of steps appears once. Rule-specific steps explain where to
revoke or rotate the secret (for example, the IAM console for AWS keys or
`npm token revoke` for npm tokens) and what to review afterwards. General
steps follow, adapted to what was scanned:

- **Files:** move the value to an environment variable or a secret manager,
  and check with `--history` whether it was ever committed.
- **Staged changes:** the secret has not been committed yet, so removing it
  and staging the file again is enough unless it was shared elsewhere.
- **Git history:** revoke the secret first, since rewriting history does not
  undo the exposure, and then optionally remove it from the history with
  `git filter-repo`.

The same guidance is included in the JSON report (`remediation` on each
finding and `next_steps`) and in the rule help that GitHub shows with each
code scanning alert. Custom rules can define their own steps with a
`remediation` list in the rules file.

## Output formats

### JSON

`--format json` produces a structured report for scripts and CI pipelines.
Secrets are masked as in the text report, and each finding includes a SHA-256
`fingerprint` to identify it without exposing the value.

```json
{
  "tool": { "name": "keysniffer", "version": "0.1.0" },
  "scan": { "mode": "files", "root": ".", "files_scanned": 8, "files_skipped": 0, "commits_scanned": null },
  "summary": { "findings": 1, "by_severity": { "critical": 0, "high": 1, "medium": 0, "low": 0 }, "ignored": 0, "baselined": 0 },
  "findings": [
    {
      "rule_id": "github-token",
      "description": "GitHub personal access, OAuth or app token",
      "severity": "high",
      "path": "deploy.yml",
      "line": 4,
      "column": 15,
      "secret": "ghp_********************************0000",
      "fingerprint": "b4169d08...",
      "commit": null,
      "remediation": ["Delete the token at https://github.com/settings/tokens. ..."]
    }
  ],
  "next_steps": ["Move the value out of the code: ..."]
}
```

`commit` contains `sha`, `author`, `email` and `date` when scanning with
`--history`. Counters that do not apply to the scan mode are `null`.

In Windows PowerShell 5.1, redirecting with `>` saves the file as UTF-16. Use
`-o report.json` to write UTF-8 instead.

### SARIF

`--format sarif` produces [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html),
the format used by GitHub code scanning to display alerts in the
**Security and quality** tab.

```bash
keysniffer scan . --format sarif -o keysniffer.sarif
```

Each alert points to the file, line and columns of the secret, with the
masked value in the message. Severities map to SARIF levels (`critical` and
`high` to `error`, `medium` to `warning`, `low` to `note`) and to GitHub's
`security-severity` score. Fingerprints do not depend on line numbers, so
moving code does not create new alerts for the same secret. With `--history`,
each alert also identifies the commit that introduced the secret.

## Managing false positives

**Single lines.** Add `keysniffer:ignore` anywhere on the line, usually in a
comment. To ignore only specific rules, list their IDs:

```python
TEST_TOKEN = "..."  # keysniffer:ignore
API_KEY = "..."     # keysniffer:ignore[generic-secret]
```

**Files and directories.** Create a `.keysnifferignore` file in the scanned
directory. It uses `.gitignore` syntax: `*`, `**`, `?`, `[abc]`, a trailing
`/` for directories, a leading `/` to anchor a pattern to the root and `!` to
re-include a path.

```gitignore
# Test fixtures with fake credentials, except one file
tests/fixtures/*
!tests/fixtures/real-config.yml
*.min.js
```

As in Git, a file cannot be re-included if its parent directory is excluded.
Use `tests/fixtures/*` instead of `tests/fixtures/` when a `!` pattern is
needed.

**Known findings.** When adopting Keysniffer in an existing project, record
the current findings in a baseline and resolve them over time. `scan` then
reports only new findings:

```bash
keysniffer baseline path/to/project   # writes .keysniffer-baseline.json
keysniffer scan path/to/project       # 0 findings, 5 in baseline
```

The baseline stores the rule, the file and a SHA-256 hash of each secret,
never the secret itself. The hash of a long random token cannot be reversed,
but a short or common password could be guessed from it, so those should be
rotated rather than added to the baseline. Line numbers are stored for
reference only, and a known secret that moves to another line is still
recognised. Run `keysniffer baseline` again to update it after resolving
findings. The command accepts `--rules`, `--ignore-file`, `--no-ignore` and
`--output FILE`.

Ignored and baselined findings are still counted in the summary, so they are
never hidden entirely. Use `--no-ignore` to review all of them.

## How it works

- **Rules are data.** Each rule in the TOML file has a regular expression,
  a severity, remediation steps and a few keywords. A line is only tested
  against a rule if it contains one of its keywords, which avoids running
  every expression on every line.
- **One scanner for every source.** The same function scans text from files,
  commits and staged changes. For Git, it receives only the added lines,
  extracted from the output of `git log -p` or `git diff --cached`.
- **Entropy is never used alone.** Shannon entropy measures how random a value
  looks, but a normal identifier can score as high as a real key. The generic
  rule therefore also requires a suspicious variable name and at least
  12 characters, and discards placeholders and references to code.
- **Specific rules take precedence.** When two rules match the same text, only
  the first one is reported, and the generic rule is always last.
- **No network access.** Keysniffer does not send data anywhere. Its only
  dependency is [Rich](https://github.com/Textualize/rich), for the console
  output.

## Limitations

A scan without findings does not guarantee that a project has no secrets.

**Detection**

- Keysniffer does not check whether a credential is still active.
- The generic rule misses passwords shorter than 12 characters or without
  digits, and values assigned to variables with an unrelated name.
- Text is scanned line by line. Secrets that are encoded, encrypted or built
  from several pieces are not detected.
- Binary files, including images and compressed files, are skipped, as are
  files over 1 MB on disk. Dependency and build folders such as
  `node_modules`, `.venv`, `dist` and `build` are not scanned.

**Git history**

- Only commits reachable from `HEAD` are scanned. Other branches must be
  checked out and scanned separately, and stashes are not covered.
- Changes made while resolving a merge are not scanned, because `git log`
  does not show them.
- A shallow clone only contains part of the history. Run
  `git fetch --unshallow` first.
- Git treats UTF-16 files as binary, so they are only scanned on disk.

## Development

```bash
git clone https://github.com/yassin-farkhani/keysniffer
cd keysniffer
python -m pip install -e ".[dev]"
python -m pytest
```

GitHub Actions runs the test suite on every push and pull request, on Linux
and Windows, with Python 3.11 (the oldest supported version) and the latest
Python release. A second workflow scans the repository's own history with
Keysniffer and uploads the results to code scanning.

To report a vulnerability in Keysniffer itself, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
