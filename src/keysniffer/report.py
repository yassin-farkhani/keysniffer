from __future__ import annotations

from collections import Counter

from rich.console import Console
from rich.text import Text

from keysniffer.models import Finding, ScanResult, Severity
from keysniffer.remediation import next_steps, next_steps_title, steps_by_rule

SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}

_SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "bold cyan",
}

_INDENT = " " * 12


def _plural(count: int, word: str) -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER[f.severity], str(f.path), f.line, f.column),
    )


def _print_steps(console: Console, steps: tuple[str, ...]) -> None:
    for number, step in enumerate(steps, start=1):
        console.print(Text(f"  {number}. {step}"), soft_wrap=True)


def _print_remediation(console: Console, result: ScanResult, findings: list[Finding]) -> None:
    console.print(Text("How to fix", style="bold underline"))
    console.print()
    for rule_id, (count, steps) in steps_by_rule(findings).items():
        if not steps:
            continue
        console.print(Text.assemble((rule_id, "bold"), (f" ({_plural(count, 'finding')})", "dim")))
        _print_steps(console, steps)
        console.print()
    console.print(Text(next_steps_title(result), style="bold"))
    _print_steps(console, next_steps(result))
    console.print()


def print_report(result: ScanResult, console: Console | None = None) -> None:
    # Created per call so it follows output redirection.
    console = console or Console(highlight=False)

    findings = sort_findings(result.findings)

    for finding in findings:
        location = f"{result.display_path(finding.path)}:{finding.line}:{finding.column}"
        label = f"[{finding.severity.upper()}]"
        # Text is never parsed as Rich markup, so file names print as is.
        console.print(
            Text.assemble(
                (f"{label:<11}", _SEVERITY_STYLE[finding.severity]),
                " ",
                (finding.rule_id, "bold"),
                "  ",
                (location, "cyan"),
            ),
            soft_wrap=True,
        )
        console.print(Text(_INDENT + finding.description, style="dim"), soft_wrap=True)
        console.print(Text(_INDENT + finding.masked), soft_wrap=True)
        if finding.commit is not None:
            commit = finding.commit
            console.print(
                Text(
                    f"{_INDENT}commit {commit.sha[:8]} on {commit.date[:10]}"
                    f" by {commit.author} <{commit.email}>",
                    style="dim",
                ),
                soft_wrap=True,
            )
        console.print()

    if findings:
        _print_remediation(console, result, findings)

    summary = Text.assemble((
        _plural(len(findings), "finding"),
        "bold red" if findings else "bold green",
    ))
    counts = Counter(f.severity for f in findings)
    breakdown = [
        Text(f"{counts[severity]} {severity}", _SEVERITY_STYLE[severity])
        for severity in SEVERITY_ORDER
        if counts[severity]
    ]
    if breakdown:
        summary.append(" (")
        summary.append(Text(", ").join(breakdown))
        summary.append(")")
    if result.ignored:
        summary.append(f", {len(result.ignored)} ignored", "dim")
    if result.baselined:
        summary.append(f", {len(result.baselined)} in baseline", "dim")
    if result.commits_scanned is not None:
        summary.append(f" - {_plural(result.commits_scanned, 'commit')} scanned")
    elif result.staged:
        summary.append(f" - {_plural(result.files_scanned, 'staged file')} scanned")
    else:
        summary.append(
            f" - {_plural(result.files_scanned, 'file')} scanned, "
            f"{result.files_skipped} skipped"
        )
    console.print(summary, soft_wrap=True)