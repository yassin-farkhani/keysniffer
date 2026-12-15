from __future__ import annotations

import re
from dataclasses import dataclass

IGNORE_FILE_NAME = ".keysnifferignore"

# keysniffer:ignore silences every rule on the line,
# keysniffer:ignore[rule-a, rule-b] only the listed ones.
_INLINE_MARKER = re.compile(r"keysniffer:ignore(?:\[([^\]]*)\])?")


class IgnoreFileError(ValueError):
    pass


def inline_ignored_rules(lowered_line: str) -> frozenset[str] | None:
    # None: no marker. Empty set: every rule is ignored.
    match = _INLINE_MARKER.search(lowered_line)
    if match is None:
        return None
    if match.group(1) is None:
        return frozenset()
    return frozenset(r.strip() for r in match.group(1).split(",") if r.strip())


def is_ignored_inline(ignored_rules: frozenset[str] | None, rule_id: str) -> bool:
    if ignored_rules is None:
        return False
    return not ignored_rules or rule_id.lower() in ignored_rules


@dataclass(frozen=True)
class _Pattern:
    regex: re.Pattern[str]
    negate: bool
    dir_only: bool


def _glob_to_regex(glob: str) -> str:
    out = []
    i = 0
    while i < len(glob):
        if glob.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif glob.startswith("**", i):
            out.append(".*")
            i += 2
        elif glob[i] == "*":
            out.append("[^/]*")
            i += 1
        elif glob[i] == "?":
            out.append("[^/]")
            i += 1
        elif glob[i] == "[" and "]" in glob[i + 2:]:
            end = glob.index("]", i + 2)
            body = glob[i + 1:end]
            if body.startswith("!"):
                body = "^" + body[1:]
            out.append("[" + body.replace("\\", "\\\\") + "]")
            i = end + 1
        else:
            out.append(re.escape(glob[i]))
            i += 1
    return "".join(out)


# Subset of .gitignore syntax: *, **, ?, [abc], trailing /, leading / and !.
class PathIgnore:

    def __init__(self, patterns: list[_Pattern]):
        self._patterns = patterns

    @classmethod
    def parse(cls, text: str) -> PathIgnore:
        patterns = []
        for number, raw in enumerate(text.splitlines(), start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            negate = line.startswith("!")
            if negate:
                line = line[1:]
            dir_only = line.endswith("/")
            line = line.rstrip("/")
            if not line:
                continue
            # As in Git, a pattern with a slash is relative to the root;
            # without one it matches the name at any depth.
            anchored = "/" in line
            body = _glob_to_regex(line.lstrip("/"))
            if not anchored:
                body = "(?:.*/)?" + body
            try:
                regex = re.compile(body)
            except re.error as exc:
                message = f"line {number}: invalid pattern '{raw.strip()}' ({exc})"
                raise IgnoreFileError(message) from None
            patterns.append(_Pattern(regex, negate, dir_only))
        return cls(patterns)

    def matches(self, relative_path: str, is_dir: bool = False) -> bool:
        ignored = False
        for pattern in self._patterns:
            if pattern.dir_only and not is_dir:
                continue
            if pattern.regex.fullmatch(relative_path):
                ignored = not pattern.negate
        return ignored

    def matches_file(self, relative_path: str) -> bool:
        # For paths that do not come from walking the disk, such as Git diffs.
        # As in Git, a file inside an ignored directory is always ignored.
        parts = relative_path.split("/")
        for depth in range(1, len(parts)):
            if self.matches("/".join(parts[:depth]), is_dir=True):
                return True
        return self.matches(relative_path)
