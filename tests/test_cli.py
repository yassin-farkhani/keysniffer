import json

import pytest

from keysniffer.cli import EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS, main
from tests import fakes
from tests.gitrepo import Repo, requires_git


def test_exit_code_is_clean_when_nothing_found(tmp_path, capsys):
    (tmp_path / "ok.py").write_text("x = 1\n")
    assert main(["scan", str(tmp_path)]) == EXIT_CLEAN
    assert "0 findings" in capsys.readouterr().out


def test_exit_code_signals_findings(tmp_path, capsys):
    (tmp_path / "leak.py").write_text(f"token = '{fakes.GITHUB_TOKEN}'\n")
    assert main(["scan", str(tmp_path)]) == EXIT_FINDINGS
    output = capsys.readouterr().out
    assert "github-token" in output
    assert "leak.py:1:" in output
    assert fakes.GITHUB_TOKEN not in output


def test_missing_path_is_an_error(tmp_path, capsys):
    assert main(["scan", str(tmp_path / "nope")]) == EXIT_ERROR
    assert "path not found" in capsys.readouterr().err


def test_custom_rules_file(tmp_path, capsys):
    rules = tmp_path / "rules.toml"
    rules.write_text(
        '[[rules]]\nid = "demo"\ndescription = "Demo"\nseverity = "low"\n'
        "regex = 'demo_[0-9]{4}'\n"
    )
    (tmp_path / "a.txt").write_text("demo_1234\n")
    assert main(["scan", str(tmp_path), "--rules", str(rules)]) == EXIT_FINDINGS
    assert "[LOW]" in capsys.readouterr().out


def test_file_names_are_not_parsed_as_markup(tmp_path, capsys):
    (tmp_path / "[red]leak.py").write_text(f"k = '{fakes.AWS_KEY}'\n")
    main(["scan", str(tmp_path)])
    assert "[red]leak.py:1:" in capsys.readouterr().out


def test_summary_breaks_down_findings_by_severity(tmp_path, capsys):
    (tmp_path / "a.py").write_text(
        f"k1 = '{fakes.AWS_KEY}'\nk2 = '{fakes.GITHUB_TOKEN}'\n{fakes.PRIVATE_KEY_HEADER}\n"
    )
    main(["scan", str(tmp_path)])
    assert "3 findings (1 critical, 2 high) - 1 file scanned" in capsys.readouterr().out


def test_summary_counts_ignored_findings(tmp_path, capsys):
    (tmp_path / "a.py").write_text(
        f"k1 = '{fakes.AWS_KEY}'\nk2 = '{fakes.AWS_KEY}'  # keysniffer:ignore\n"
    )
    assert main(["scan", str(tmp_path)]) == EXIT_FINDINGS
    assert "1 finding (1 high), 1 ignored - 1 file scanned" in capsys.readouterr().out


def test_only_ignored_findings_exit_clean(tmp_path):
    (tmp_path / "a.py").write_text(f"k = '{fakes.AWS_KEY}'  # keysniffer:ignore\n")
    assert main(["scan", str(tmp_path)]) == EXIT_CLEAN


def test_ignore_file_in_scanned_directory_is_used(tmp_path):
    (tmp_path / "fixtures").mkdir()
    (tmp_path / "fixtures" / "keys.txt").write_text(f"{fakes.AWS_KEY}\n")
    (tmp_path / ".keysnifferignore").write_text("fixtures/\n")
    assert main(["scan", str(tmp_path)]) == EXIT_CLEAN


def test_ignore_file_written_by_powershell_is_read(tmp_path):
    # Out-File in PowerShell 5.1 writes UTF-16 with a BOM by default.
    (tmp_path / "keys.txt").write_text(f"{fakes.AWS_KEY}\n")
    (tmp_path / ".keysnifferignore").write_bytes("keys.txt\r\n".encode("utf-16"))
    assert main(["scan", str(tmp_path)]) == EXIT_CLEAN


def test_custom_ignore_file(tmp_path):
    (tmp_path / "keys.txt").write_text(f"{fakes.AWS_KEY}\n")
    ignore_file = tmp_path.parent / f"{tmp_path.name}.ignore"
    ignore_file.write_text("keys.txt\n")
    assert main(["scan", str(tmp_path), "--ignore-file", str(ignore_file)]) == EXIT_CLEAN


def test_missing_ignore_file_is_an_error(tmp_path, capsys):
    assert main(["scan", str(tmp_path), "--ignore-file", str(tmp_path / "nope")]) == EXIT_ERROR
    assert "could not load ignore file" in capsys.readouterr().err


def test_no_ignore_reports_everything(tmp_path, capsys):
    (tmp_path / "fixtures").mkdir()
    (tmp_path / "fixtures" / "keys.txt").write_text(f"{fakes.AWS_KEY}\n")
    (tmp_path / ".keysnifferignore").write_text("fixtures/\n")
    (tmp_path / "a.py").write_text(f"k = '{fakes.AWS_KEY}'  # keysniffer:ignore\n")
    assert main(["scan", str(tmp_path), "--no-ignore"]) == EXIT_FINDINGS
    assert "2 findings (2 high) - 3 files scanned" in capsys.readouterr().out


def test_baseline_command_writes_hashes_to_the_scanned_directory(tmp_path, capsys):
    (tmp_path / "a.py").write_text(f"k = '{fakes.AWS_KEY}'\n")
    assert main(["baseline", str(tmp_path)]) == EXIT_CLEAN
    assert "Baseline with 1 finding written to" in capsys.readouterr().out

    text = (tmp_path / ".keysniffer-baseline.json").read_text("utf-8")
    assert fakes.AWS_KEY not in text
    assert json.loads(text)["findings"][0]["path"] == "a.py"


def test_scan_leaves_out_baselined_findings(tmp_path, capsys):
    (tmp_path / "a.py").write_text(f"k = '{fakes.AWS_KEY}'\n")
    main(["baseline", str(tmp_path)])
    capsys.readouterr()

    assert main(["scan", str(tmp_path)]) == EXIT_CLEAN
    assert "0 findings, 1 in baseline - 2 files scanned" in capsys.readouterr().out


def test_new_secret_is_reported_despite_baseline(tmp_path, capsys):
    (tmp_path / "a.py").write_text(f"k = '{fakes.AWS_KEY}'\n")
    main(["baseline", str(tmp_path)])
    (tmp_path / "b.py").write_text(f"t = '{fakes.NPM_TOKEN}'\n")
    capsys.readouterr()

    assert main(["scan", str(tmp_path)]) == EXIT_FINDINGS
    output = capsys.readouterr().out
    assert "npm-token" in output
    assert "aws-access-key-id" not in output


def test_baseline_leaves_out_ignored_findings(tmp_path):
    (tmp_path / "a.py").write_text(f"k = '{fakes.AWS_KEY}'  # keysniffer:ignore\n")
    main(["baseline", str(tmp_path)])
    data = json.loads((tmp_path / ".keysniffer-baseline.json").read_text("utf-8"))
    assert data["findings"] == []


def test_baseline_in_custom_location(tmp_path):
    (tmp_path / "a.py").write_text(f"k = '{fakes.AWS_KEY}'\n")
    baseline = tmp_path.parent / f"{tmp_path.name}-baseline.json"
    main(["baseline", str(tmp_path), "--output", str(baseline)])
    assert main(["scan", str(tmp_path), "--baseline", str(baseline)]) == EXIT_CLEAN


def test_no_ignore_also_skips_the_baseline(tmp_path):
    (tmp_path / "a.py").write_text(f"k = '{fakes.AWS_KEY}'\n")
    main(["baseline", str(tmp_path)])
    assert main(["scan", str(tmp_path), "--no-ignore"]) == EXIT_FINDINGS


def test_baseline_and_no_ignore_together_is_an_error(tmp_path, capsys):
    args = ["scan", str(tmp_path), "--no-ignore", "--baseline", str(tmp_path / "b.json")]
    assert main(args) == EXIT_ERROR
    assert "cannot be used with --no-ignore" in capsys.readouterr().err


def test_broken_baseline_is_an_error(tmp_path, capsys):
    (tmp_path / ".keysniffer-baseline.json").write_text("{")
    assert main(["scan", str(tmp_path)]) == EXIT_ERROR
    assert "could not load baseline" in capsys.readouterr().err


@requires_git
def test_history_report_shows_the_commit(tmp_path, capsys):
    repo = Repo(tmp_path)
    sha = repo.commit({"a.py": f"k = '{fakes.AWS_KEY}'\n"})
    repo.commit(remove=["a.py"])

    assert main(["scan", str(tmp_path), "--history"]) == EXIT_FINDINGS
    output = capsys.readouterr().out
    assert f"commit {sha[:8]} on 2026-01-02 by Test Author <author@example.com>" in output
    assert "1 finding (1 high) - 2 commits scanned" in output


@requires_git
def test_history_baseline_has_one_entry_per_secret(tmp_path, capsys):
    repo = Repo(tmp_path)
    repo.commit({"a.py": f"k = '{fakes.AWS_KEY}'\n"})
    repo.commit({"a.py": f"k = '{fakes.AWS_KEY}'\nx = 1\nk2 = '{fakes.AWS_KEY}'\n"})

    assert main(["baseline", str(tmp_path), "--history"]) == EXIT_CLEAN
    data = json.loads((tmp_path / ".keysniffer-baseline.json").read_text("utf-8"))
    assert len(data["findings"]) == 1
    assert main(["scan", str(tmp_path), "--history"]) == EXIT_CLEAN


def test_history_needs_a_directory(tmp_path, capsys):
    (tmp_path / "a.py").write_text("x = 1\n")
    assert main(["scan", str(tmp_path / "a.py"), "--history"]) == EXIT_ERROR
    assert "--history needs a directory" in capsys.readouterr().err


@requires_git
def test_history_outside_a_repository_is_an_error(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    assert main(["scan", str(tmp_path), "--history"]) == EXIT_ERROR
    assert "could not read Git history: not a Git repository" in capsys.readouterr().err


@requires_git
def test_staged_blocks_a_commit_with_a_secret(tmp_path, capsys):
    repo = Repo(tmp_path)
    repo.commit({"a.py": "x = 1\n"})
    repo.stage({"b.py": f"k = '{fakes.AWS_KEY}'\n"})

    assert main(["scan", str(tmp_path), "--staged"]) == EXIT_FINDINGS
    assert "1 finding (1 high) - 1 staged file scanned" in capsys.readouterr().out

    repo.git("rm", "--cached", "--quiet", "b.py")
    assert main(["scan", str(tmp_path), "--staged"]) == EXIT_CLEAN


def test_staged_and_history_cannot_be_combined(tmp_path):
    with pytest.raises(SystemExit):
        main(["scan", str(tmp_path), "--staged", "--history"])


def test_json_format_prints_only_json(tmp_path, capsys):
    (tmp_path / "a.py").write_text(f"k = '{fakes.AWS_KEY}'\n")
    assert main(["scan", str(tmp_path), "--format", "json"]) == EXIT_FINDINGS
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["findings"] == 1
    assert data["findings"][0]["path"] == "a.py"


def test_report_is_written_to_a_utf8_file(tmp_path, capsys):
    (tmp_path / "café.py").write_text(f"k = '{fakes.AWS_KEY}'\n", encoding="utf-8")
    report = tmp_path.parent / f"{tmp_path.name}-report.json"

    assert main(["scan", str(tmp_path), "--format", "json", "-o", str(report)]) == EXIT_FINDINGS
    assert capsys.readouterr().out == ""
    raw = report.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf")
    assert json.loads(raw.decode("utf-8"))["findings"][0]["path"] == "café.py"


def test_text_report_can_be_written_to_a_file(tmp_path):
    (tmp_path / "a.py").write_text(f"k = '{fakes.AWS_KEY}'\n")
    report = tmp_path.parent / f"{tmp_path.name}-report.txt"
    main(["scan", str(tmp_path), "-o", str(report)])
    text = report.read_text("utf-8")
    assert "aws-access-key-id" in text
    assert "\x1b[" not in text


def test_unwritable_report_is_an_error(tmp_path, capsys):
    report = tmp_path / "missing-folder" / "report.json"
    assert main(["scan", str(tmp_path), "-o", str(report)]) == EXIT_ERROR
    assert "could not write report" in capsys.readouterr().err


def test_sarif_format(tmp_path, capsys):
    (tmp_path / "a.py").write_text(f"k = '{fakes.AWS_KEY}'\n")
    assert main(["scan", str(tmp_path), "--format", "sarif"]) == EXIT_FINDINGS
    [run] = json.loads(capsys.readouterr().out)["runs"]
    assert run["results"][0]["ruleId"] == "aws-access-key-id"


def test_report_explains_how_to_fix_each_rule_once(tmp_path, capsys):
    (tmp_path / "a.py").write_text(f"k1 = '{fakes.AWS_KEY}'\nk2 = '{fakes.AWS_KEY}'\n")
    main(["scan", str(tmp_path)])
    output = capsys.readouterr().out

    assert "How to fix" in output
    assert "aws-access-key-id (2 findings)" in output
    assert output.count("CloudTrail") == 1
    assert "Then, in the code" in output
    assert output.rstrip().splitlines()[-1].startswith("2 findings (2 high)")


def test_clean_report_has_no_remediation(tmp_path, capsys):
    (tmp_path / "a.py").write_text("x = 1\n")
    main(["scan", str(tmp_path)])
    assert "How to fix" not in capsys.readouterr().out


def test_custom_rule_without_remediation_still_gets_next_steps(tmp_path, capsys):
    rules = tmp_path.parent / f"{tmp_path.name}-rules.toml"
    rules.write_text(
        '[[rules]]\nid = "internal-id"\ndescription = "Internal ID"\n'
        'severity = "low"\nregex = "INT-[0-9]{6}"\n'
    )
    (tmp_path / "a.txt").write_text("ref INT-123456\n")
    main(["scan", str(tmp_path), "--rules", str(rules)])
    output = capsys.readouterr().out
    assert "internal-id (1 finding)" not in output
    assert "Then, in the code" in output


def test_json_includes_remediation_and_next_steps(tmp_path, capsys):
    (tmp_path / "a.py").write_text(f"k = '{fakes.AWS_KEY}'\n")
    main(["scan", str(tmp_path), "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert any("CloudTrail" in step for step in data["findings"][0]["remediation"])
    assert any("--history" in step for step in data["next_steps"])


def test_json_without_findings_has_no_next_steps(tmp_path, capsys):
    main(["scan", str(tmp_path), "--format", "json"])
    assert json.loads(capsys.readouterr().out)["next_steps"] == []


@requires_git
def test_sarif_rule_help_matches_the_scan_mode(tmp_path, capsys):
    repo = Repo(tmp_path)
    repo.commit({"a.py": f"k = '{fakes.AWS_KEY}'\n"})
    main(["scan", str(tmp_path), "--history", "--format", "sarif"])
    [rule] = json.loads(capsys.readouterr().out)["runs"][0]["tool"]["driver"]["rules"]
    assert "**How to fix**" in rule["help"]["markdown"]
    assert "CloudTrail" in rule["help"]["text"]
    assert "**Then, in the Git history**" in rule["help"]["markdown"]

