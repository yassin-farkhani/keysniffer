from keysniffer.cli import EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS, main
from tests import fakes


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