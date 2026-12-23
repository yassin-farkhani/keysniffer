from pathlib import Path

import pytest

from keysniffer.ignore import PathIgnore
from keysniffer.rules import load_rules
from keysniffer.scanner import scan_path, scan_text
from tests import fakes

RULES = load_rules()


def rule_ids(text: str) -> list[str]:
    return [f.rule_id for f in scan_text(text, Path("x"), RULES)]


@pytest.mark.parametrize("secret, rule_id", [
    (fakes.AWS_KEY, "aws-access-key-id"),
    (fakes.GITHUB_TOKEN, "github-token"),
    (fakes.SLACK_TOKEN, "slack-token"),
    (fakes.STRIPE_KEY, "stripe-live-key"),
    (fakes.GOOGLE_KEY, "google-api-key"),
    (fakes.PRIVATE_KEY_HEADER, "private-key"),
    (fakes.GITLAB_TOKEN, "gitlab-token"),
    (fakes.NPM_TOKEN, "npm-token"),
    (fakes.PYPI_TOKEN, "pypi-token"),
])
def test_each_default_rule_detects_its_secret(secret, rule_id):
    assert rule_ids(f'value = "{secret}"') == [rule_id]


@pytest.mark.parametrize("template", [
    'db_password = "{}"',
    "API_TOKEN={}",
    '"clientSecret": "{}",',
    "  auth_key: '{}'",
    'api_key: str = "{}"',
    "apiKey := `{}`",
    "connect(password={})",
    "https://example.com/v1?access_key={}&page=2",
])
def test_generic_rule_detects_assignments(template):
    [finding] = scan_text(template.format(fakes.RANDOM_VALUE), Path("x"), RULES)
    assert finding.rule_id == "generic-secret"
    assert finding.secret == fakes.RANDOM_VALUE


@pytest.mark.parametrize("line", [
    f'username = "{fakes.RANDOM_VALUE}"',
    f'password = "{fakes.RANDOM_VALUE[:11]}"',
    f'password = "{"ab" * 10}"',
    'api_key = os.getenv("API_KEY")',
    'token = os.environ["DEPLOY_TOKEN"]',
    "token: ${DEPLOY_TOKEN}",
    'api_key = "<your-api-key-here>"',
    "password: {{ vault_db_password }}",
])
def test_generic_rule_ignores_non_secrets(line):
    assert rule_ids(line) == []


@pytest.mark.parametrize("value", [
    "password_reset_link",
    "settings.STRIPE_API_KEY",
    "self.secret_key_v2",
    "your-api-key-here",
    "changeme123456",
    "example-token-12345",
    "1234567890123456",
    "sk-xxxxxxxx-12345678",
])
def test_generic_rule_skips_placeholder_values(value):
    assert rule_ids(f'api_key = "{value}"') == []


@pytest.mark.parametrize("line, rule_id", [
    (f"stripe_secret_key = '{fakes.STRIPE_KEY}'", "stripe-live-key"),
    (f"password = {fakes.PYPI_TOKEN}", "pypi-token"),
])
def test_known_token_is_not_reported_again_as_generic(line, rule_id):
    assert rule_ids(line) == [rule_id]


def test_clean_text_has_no_findings():
    assert rule_ids("print('hello world')\nAKIA is just a prefix\n") == []


def test_finding_reports_line_column_and_exact_secret():
    text = "first line\n    key = " + fakes.AWS_KEY + "\n"
    [finding] = scan_text(text, Path("config.py"), RULES)
    assert finding.line == 2
    assert finding.column == 11
    assert finding.secret == fakes.AWS_KEY
    assert fakes.AWS_KEY not in finding.masked


def test_scan_path_walks_tree_and_skips_noise(tmp_path):
    (tmp_path / "app.py").write_text(f"KEY = '{fakes.AWS_KEY}'\n")
    (tmp_path / "clean.py").write_text("x = 1\n")
    (tmp_path / "image.bin").write_bytes(b"\x89PNG\0\0" + fakes.AWS_KEY.encode())
    ignored = tmp_path / "node_modules" / "lib"
    ignored.mkdir(parents=True)
    (ignored / "index.js").write_text(f"const k = '{fakes.AWS_KEY}'\n")

    result = scan_path(tmp_path, RULES)

    assert [f.path.name for f in result.findings] == ["app.py"]
    assert result.files_scanned == 2
    assert result.files_skipped == 1


def test_scan_path_accepts_a_single_file(tmp_path):
    target = tmp_path / "settings.env"
    target.write_text(f"STRIPE={fakes.STRIPE_KEY}\n")
    result = scan_path(target, RULES)
    assert len(result.findings) == 1


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-be", "utf-8-sig", "utf-32"])
def test_text_with_byte_order_mark_is_scanned(tmp_path, encoding):
    # "utf-16-be" has no BOM of its own, so add it like Windows tools do.
    content = f'AWS_KEY = "{fakes.AWS_KEY}"\n'
    data = content.encode(encoding)
    if encoding == "utf-16-be":
        data = b"\xfe\xff" + data
    (tmp_path / "config.py").write_bytes(data)

    result = scan_path(tmp_path, RULES)

    assert result.files_skipped == 0
    assert [f.rule_id for f in result.findings] == ["aws-access-key-id"]


def test_inline_ignore_marks_findings_on_that_line_only():
    text = f"a = '{fakes.AWS_KEY}'  # keysniffer:ignore\nb = '{fakes.AWS_KEY}'\n"
    findings = list(scan_text(text, Path("x"), RULES))
    assert [(f.line, f.ignored) for f in findings] == [(1, True), (2, False)]


def test_inline_ignore_can_target_one_rule():
    marker = "# keysniffer:ignore[npm-token]"
    text = f"a = '{fakes.AWS_KEY}' b = '{fakes.NPM_TOKEN}'  {marker}\n"
    findings = {f.rule_id: f.ignored for f in scan_text(text, Path("x"), RULES)}
    assert findings == {"aws-access-key-id": False, "npm-token": True}


def test_ignored_known_token_is_not_reported_as_generic():
    text = f"password = {fakes.PYPI_TOKEN}  # keysniffer:ignore[pypi-token]\n"
    [finding] = scan_text(text, Path("x"), RULES)
    assert finding.rule_id == "pypi-token"
    assert finding.ignored


def test_inline_ignores_can_be_disabled():
    text = f"a = '{fakes.AWS_KEY}'  # keysniffer:ignore\n"
    [finding] = scan_text(text, Path("x"), RULES, inline_ignores=False)
    assert not finding.ignored


def test_scan_path_separates_ignored_findings(tmp_path):
    (tmp_path / "a.py").write_text(
        f"k1 = '{fakes.AWS_KEY}'\nk2 = '{fakes.AWS_KEY}'  # keysniffer:ignore\n"
    )
    result = scan_path(tmp_path, RULES)
    assert [f.line for f in result.findings] == [1]
    assert [f.line for f in result.ignored] == [2]


def test_scan_path_skips_ignored_paths(tmp_path):
    (tmp_path / "app.py").write_text(f"KEY = '{fakes.AWS_KEY}'\n")
    fixtures = tmp_path / "tests" / "fixtures"
    fixtures.mkdir(parents=True)
    (fixtures / "creds.env").write_text(f"KEY={fakes.AWS_KEY}\n")
    (tmp_path / "bundle.min.js").write_text(f"var k='{fakes.AWS_KEY}'\n")

    ignore = PathIgnore.parse("fixtures/\n*.min.js\n")
    result = scan_path(tmp_path, RULES, ignore)

    assert [f.path.name for f in result.findings] == ["app.py"]
    assert result.files_scanned == 1


def test_negated_pattern_re_includes_a_file(tmp_path):
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    (fixtures / "fake.env").write_text(f"KEY={fakes.AWS_KEY}\n")
    (fixtures / "real.env").write_text(f"KEY={fakes.AWS_KEY}\n")

    ignore = PathIgnore.parse("fixtures/*\n!fixtures/real.env\n")
    result = scan_path(tmp_path, RULES, ignore)

    assert [f.path.name for f in result.findings] == ["real.env"]


@pytest.mark.parametrize("template", [
    'const tmdb = "{}"',
    'curl -H "Authorization: Bearer {}"',
    "https://example.com/callback?id_token={}&state=1",
    "ACCESS_TOKEN={}",
])
def test_jwt_is_found_whatever_the_variable_is_called(template):
    [finding] = scan_text(template.format(fakes.JWT), Path("x"), RULES)
    assert finding.rule_id == "jwt"
    assert finding.secret == fakes.JWT


@pytest.mark.parametrize("text", [
    fakes.JWT.rsplit(".", 1)[0],
    fakes.JWT.split(".")[0],
    "eyJ.eyJ.signature",
])
def test_incomplete_jwt_is_ignored(text):
    assert rule_ids(f'value = "{text}"') == []


def test_generic_rule_detects_tokens_with_dots():
    # Same shape as attribute access, but the parts are too long for names.
    token = ".".join([fakes.RANDOM_VALUE + "abcdef", "a1B2c3", fakes.RANDOM_VALUE + "ghijkl"])
    assert rule_ids(f'BOT_TOKEN = "{token}"') == ["generic-secret"]
