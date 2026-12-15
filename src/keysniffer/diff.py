from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

_HUNK_HEADER = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass
class DiffFile:
    path: str
    # (line number in the new file, line content)
    added: list[tuple[int, str]] = field(default_factory=list)


def _parse_path(raw: str) -> str | None:
    if raw == "/dev/null":
        return None
    # Git quotes paths with unusual characters and escapes bytes in octal.
    if raw.startswith('"') and raw.endswith('"'):
        escaped = raw[1:-1].encode("utf-8").decode("unicode_escape")
        raw = escaped.encode("latin-1").decode("utf-8", errors="replace")
    return raw.removeprefix("b/")


def parse_diff(text: str) -> Iterator[DiffFile]:
    current: DiffFile | None = None
    line_number = old_left = new_left = 0

    # Not splitlines(): it also splits on form feeds and other characters
    # that can appear inside a line, which would break the hunk counts.
    for line in text.split("\n"):
        line = line.removesuffix("\r")
        if old_left or new_left:
            if line.startswith("+"):
                if current is not None:
                    current.added.append((line_number, line[1:]))
                line_number += 1
                new_left -= 1
            elif line.startswith("-"):
                old_left -= 1
            elif line.startswith(" ") or line == "":
                line_number += 1
                old_left -= 1
                new_left -= 1
            continue

        if line.startswith("diff --git "):
            if current is not None and current.added:
                yield current
            current = None
        elif line.startswith("+++ "):
            path = _parse_path(line[4:].rstrip("\t"))
            current = DiffFile(path) if path else None
        elif match := _HUNK_HEADER.match(line):
            # A missing count means one line.
            old_left = int(match.group(1) or 1)
            line_number = int(match.group(2))
            new_left = int(match.group(3) or 1)

    if current is not None and current.added:
        yield current
