import pytest

from keysniffer.ignore import (
    IgnoreFileError,
    PathIgnore,
    inline_ignored_rules,
    is_ignored_inline,
)


@pytest.mark.parametrize("line, expected", [
    ("x = 1", None),
    ("x = 1  # keysniffer:ignore", frozenset()),
    ("x = 1  // keysniffer:ignore[generic-secret]", {"generic-secret"}),
    ("<!-- keysniffer:ignore[aws-access-key-id, npm-token] -->",
     {"aws-access-key-id", "npm-token"}),
])
def test_inline_marker_is_parsed(line, expected):
    assert inline_ignored_rules(line) == expected


def test_inline_marker_without_rules_ignores_everything():
    assert is_ignored_inline(frozenset(), "any-rule")
    assert not is_ignored_inline(None, "any-rule")


def test_inline_marker_with_rules_ignores_only_those():
    ignored = inline_ignored_rules("# keysniffer:ignore[generic-secret]")
    assert is_ignored_inline(ignored, "generic-secret")
    assert not is_ignored_inline(ignored, "aws-access-key-id")


IGNORE_FILE = """
# test data
fixtures/
*.min.js
/local.env
docs/**/*.md
!docs/keep/README.md
secret?.txt
"""


@pytest.mark.parametrize("path, is_dir, expected", [
    ("fixtures", True, True),
    ("src/fixtures", True, True),
    ("fixtures", False, False),
    ("app.min.js", False, True),
    ("static/js/app.min.js", False, True),
    ("app.js", False, False),
    ("local.env", False, True),
    ("config/local.env", False, False),
    ("docs/guide.md", False, True),
    ("docs/api/v1/index.md", False, True),
    ("docs/keep/README.md", False, False),
    ("secret1.txt", False, True),
    ("secret10.txt", False, False),
])
def test_ignore_file_patterns(path, is_dir, expected):
    assert PathIgnore.parse(IGNORE_FILE).matches(path, is_dir) is expected


def test_character_classes():
    ignore = PathIgnore.parse("key[0-9].pem\nbackup[!a].sql\n")
    assert ignore.matches("key7.pem")
    assert not ignore.matches("keyX.pem")
    assert ignore.matches("backup1.sql")
    assert not ignore.matches("backupa.sql")


def test_invalid_pattern_reports_its_line():
    with pytest.raises(IgnoreFileError, match="line 2"):
        PathIgnore.parse("ok.txt\nbad[z-a].txt\n")
