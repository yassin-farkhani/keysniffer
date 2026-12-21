from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

from keysniffer.entropy import shannon_entropy
from keysniffer.models import Severity


class RuleError(ValueError):
    pass


@dataclass(frozen=True)
class Rule:
    id: str
    description: str
    severity: Severity
    pattern: re.Pattern[str]
    secret_group: int = 0
    keywords: tuple[str, ...] = ()
    entropy: float = 0.0
    allowlist: tuple[re.Pattern[str], ...] = ()
    remediation: tuple[str, ...] = ()

    def may_match(self, lowered_line: str) -> bool:
        # Cheap filter so the regex only runs on lines that could match.
        if not self.keywords:
            return True
        return any(keyword in lowered_line for keyword in self.keywords)

    def accepts(self, secret: str) -> bool:
        if self.entropy and shannon_entropy(secret) < self.entropy:
            return False
        return not any(pattern.search(secret) for pattern in self.allowlist)


def _parse_rule(raw: dict, index: int) -> Rule:
    missing = {"id", "description", "severity", "regex"} - raw.keys()
    if missing:
        raise RuleError(f"rule #{index} is missing: {', '.join(sorted(missing))}")

    rule_id = raw["id"]
    try:
        severity = Severity(raw["severity"].lower())
    except ValueError:
        valid = ", ".join(s.value for s in Severity)
        raise RuleError(f"rule '{rule_id}': severity must be one of {valid}") from None

    try:
        pattern = re.compile(raw["regex"])
    except re.error as exc:
        raise RuleError(f"rule '{rule_id}': invalid regex ({exc})") from None

    secret_group = int(raw.get("secret_group", 0))
    if secret_group > pattern.groups:
        raise RuleError(
            f"rule '{rule_id}': secret_group {secret_group} but regex has "
            f"only {pattern.groups} group(s)"
        )

    entropy = float(raw.get("entropy", 0))
    if entropy < 0:
        raise RuleError(f"rule '{rule_id}': entropy cannot be negative")

    allowlist = raw.get("allowlist", [])
    if not isinstance(allowlist, list):
        raise RuleError(f"rule '{rule_id}': allowlist must be a list of regexes")
    try:
        allowlist = tuple(re.compile(regex) for regex in allowlist)
    except re.error as exc:
        raise RuleError(f"rule '{rule_id}': invalid allowlist regex ({exc})") from None

    remediation = raw.get("remediation", [])
    if not isinstance(remediation, list) or not all(isinstance(s, str) for s in remediation):
        raise RuleError(f"rule '{rule_id}': remediation must be a list of strings")

    return Rule(
        id=rule_id,
        description=raw["description"],
        severity=severity,
        pattern=pattern,
        secret_group=secret_group,
        keywords=tuple(k.lower() for k in raw.get("keywords", [])),
        entropy=entropy,
        allowlist=allowlist,
        remediation=tuple(remediation),
    )


def parse_rules(text: str) -> list[Rule]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise RuleError(f"invalid TOML: {exc}") from None

    rules = [_parse_rule(raw, i) for i, raw in enumerate(data.get("rules", []), start=1)]

    seen: set[str] = set()
    for rule in rules:
        if rule.id in seen:
            raise RuleError(f"duplicate rule id '{rule.id}'")
        seen.add(rule.id)
    return rules


def load_rules(path: Path | None = None) -> list[Rule]:
    if path is None:
        text = resources.files("keysniffer").joinpath("default_rules.toml").read_text("utf-8")
    else:
        text = Path(path).read_text("utf-8")
    return parse_rules(text)
