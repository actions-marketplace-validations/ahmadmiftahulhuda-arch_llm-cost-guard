import builtins
import subprocess
from pathlib import Path

import pytest

from llm_cost_guard.cli import _interactive_shell, build_parser, main
from llm_cost_guard.diff_analyzer import detect_default_base_ref
from llm_cost_guard.models import MODEL_CATALOG
from llm_cost_guard.rules import Finding, Severity
from llm_cost_guard.ui import (
    render_banner,
    render_findings_text,
    render_models_table,
    supports_color,
)


def test_supports_color_respects_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    assert supports_color() is False

    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("FORCE_COLOR", "1")
    assert supports_color() is True


def test_render_banner_and_models_table() -> None:
    banner = render_banner("0.1.2", color=False)
    assert "LLM Cost Guard v0.1.2" in banner
    assert "╭" in banner and "╰" in banner

    table = render_models_table(list(MODEL_CATALOG.values())[:3], color=False)
    assert "╭" in table and "│" in table and "╰" in table
    assert "Model" in table


def test_render_findings_text_redacts_secrets_and_shows_snippet() -> None:
    secret = "sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    findings = [
        Finding(
            rule_id="LCG001",
            severity=Severity.CRITICAL,
            file_path="app.py",
            line=5,
            message=f"Leaked key {secret}",
            snippet=f'API_KEY = "{secret}"',
            suggestion="Use env vars",
        )
    ]
    out = render_findings_text(findings, 1, version="0.1.2", color=False)
    assert secret not in out
    assert "sk-pro...Q7r8" in out
    assert "Fix: Use env vars" in out

    clean = render_findings_text([], 3, version="0.1.2", color=False)
    assert "OK: 0 issues found across 3 file(s)." in clean


def test_cli_no_args_non_tty_returns_two(capsys) -> None:
    code = main([])
    err = capsys.readouterr().err
    assert code == 2
    assert "usage: llm-cost-guard" in err


def test_interactive_shell_runs_models_and_exits(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    answers = iter(["4", "exit"])
    monkeypatch.setattr(builtins, "input", lambda _prompt="": next(answers))
    code = _interactive_shell(build_parser())
    out = capsys.readouterr().out
    assert code == 0
    assert "LLM Cost Guard" in out
    assert "gpt-4o-mini" in out


def test_interactive_shell_slash_commands_and_typo_hint(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    answers = iter(["/scna", "/models", "/clear", "/exit"])
    monkeypatch.setattr(builtins, "input", lambda _prompt="": next(answers))
    code = _interactive_shell(build_parser())
    captured = capsys.readouterr()
    assert code == 0
    assert "Did you mean: /scan?" in captured.err
    assert "gpt-4o-mini" in captured.out


def test_cli_doctor_and_setup_scaffolds_files(tmp_path: Path, capsys) -> None:
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    code = main(["doctor", str(tmp_path)])
    out = capsys.readouterr().out
    assert code == 0
    assert "Scannable files : 1 file(s)" in out
    assert not (tmp_path / ".llm-cost-guard.json").exists()

    code_setup = main(["doctor", str(tmp_path), "--setup"])
    assert code_setup == 0
    assert (tmp_path / ".llm-cost-guard.json").is_file()
    wf = tmp_path / ".github" / "workflows" / "llm-cost-guard.yml"
    assert wf.is_file()
    assert "ahmadmiftahulhuda-arch/llm-cost-guard@v1" in wf.read_text(encoding="utf-8")


def test_detect_default_base_ref_picks_existing_candidate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_run(cmd, **_kwargs):
        ref = cmd[-1]
        rc = 0 if ref == "main" else 1
        return subprocess.CompletedProcess(cmd, rc, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert detect_default_base_ref(tmp_path) == "main"
