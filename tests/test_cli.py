from pathlib import Path

from llm_cost_guard.cli import main


def test_cli_scan_examples_fails_on_high(capsys) -> None:
    examples_dir = Path(__file__).resolve().parent.parent / "examples"
    code = main(["scan", str(examples_dir), "--fail-on", "high", "--format", "json"])
    out = capsys.readouterr().out
    assert code == 1
    assert '"LCG001"' in out
    assert '"LCG002"' in out


def test_cli_scan_clean_dir_returns_zero(tmp_path: Path, capsys) -> None:
    clean_file = tmp_path / "clean.py"
    clean_file.write_text(
        "from openai import OpenAI\n"
        "client = OpenAI(timeout=15.0)\n"
        'client.chat.completions.create(model="gpt-4o-mini", max_tokens=100, messages=[])\n',
        encoding="utf-8",
    )
    code = main(["scan", str(tmp_path), "--fail-on", "medium"])
    out = capsys.readouterr().out
    assert code == 0
    assert "OK: 0 issues found" in out


def test_cli_init_creates_config(tmp_path: Path) -> None:
    code = main(["init", str(tmp_path)])
    assert code == 0
    assert (tmp_path / ".llm-cost-guard.json").is_file()


def test_cli_models_prints_catalog(capsys) -> None:
    code = main(["models"])
    out = capsys.readouterr().out
    assert code == 0
    assert "gpt-4o-mini" in out
    assert "gemini-2.5-flash" in out
