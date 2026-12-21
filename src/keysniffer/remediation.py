from __future__ import annotations

from keysniffer.models import Finding, ScanResult

GITHUB_GUIDE = (
    "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/"
    "removing-sensitive-data-from-a-repository"
)

_TITLES = {
    "files": "Then, in the code",
    "staged": "Then, before committing",
    "history": "Then, in the Git history",
}

# What to do after revoking depends on how far the secret got: a staged
# secret never reached a commit, one in the history is already in every clone.
_NEXT_STEPS = {
    "files": (
        "Move the value out of the code: read it from an environment variable "
        "or a secret manager.",
        "If the file was ever committed, the secret is also in the Git history. "
        "Run `keysniffer scan --history` to check.",
        "Revoke the secret as above if it was ever committed, pushed or shared, "
        "even after deleting it.",
    ),
    "staged": (
        "The secret is not committed yet. Remove it from the file and stage it "
        "again, or unstage the file with `git restore --staged <file>`.",
        "Read the value from an environment variable or a secret manager instead.",
        "Revoking it is only needed if the secret was also shared somewhere else.",
    ),
    "history": (
        "Revoke the secret first. Removing it from the history does not undo the "
        "leak: existing clones and forks keep their copy.",
        "Remove it from the current code and read it from an environment variable "
        "or a secret manager.",
        "To purge it from the history, list each secret in a file as "
        "`SECRET==>REMOVED` and run `git filter-repo --sensitive-data-removal "
        "--replace-text <file>` (git-filter-repo 2.47 or later), then force-push. "
        "Every later commit gets a new SHA, so warn collaborators first.",
        f"On GitHub, old commits stay reachable by SHA after the push. See {GITHUB_GUIDE}",
    ),
}


def next_steps_title(result: ScanResult) -> str:
    return _TITLES[result.mode]


def next_steps(result: ScanResult) -> tuple[str, ...]:
    return _NEXT_STEPS[result.mode]


def steps_by_rule(findings: list[Finding]) -> dict[str, tuple[int, tuple[str, ...]]]:
    # Rule ID -> (number of findings, steps), in the order rules first appear.
    grouped: dict[str, tuple[int, tuple[str, ...]]] = {}
    for finding in findings:
        count, steps = grouped.get(finding.rule_id, (0, finding.remediation))
        grouped[finding.rule_id] = (count + 1, steps)
    return grouped
