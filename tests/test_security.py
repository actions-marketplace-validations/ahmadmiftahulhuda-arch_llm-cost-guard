import json
import os
import re
import subprocess
import time
from pathlib import Path

import pytest

from llm_cost_guard.cli import main
from llm_cost_guard.config import GuardConfig, iter_target_files
from llm_cost_guard.diff_analyzer import _validate_ref, parse_unified_diff, run_git_diff
from llm_cost_guard.reporters import render_report
from llm_cost_guard.scanners.jsts_scanner import scan_jsts_source
from llm_cost_guard.scanners.secrets import scan_secrets

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_secret_redacted_in_snippet_and_all_reports() -> None:
    secret = "sk-proj-Z9x8C7v6B5n4M3k2J1h0G9f8D7s6A5p4O3i2U1y0"
    code = f'OPENAI_API_KEY = "{secret}"\n'
    findings = scan_secrets("app.py", code, GuardConfig())
    assert len(findings) == 1
    finding = findings[0]
    assert secret not in finding.message
    assert secret not in finding.snippet
    assert "sk-pro...U1y0" in finding.snippet

    for fmt in ("text", "json", "markdown", "sarif"):
        rendered = render_report(findings, 1, fmt)
        assert secret not in rendered
        if fmt == "json":
            payload = json.loads(rendered)
            assert "sk-pro...U1y0" in payload["findings"][0]["snippet"]


def test_diff_redacts_secret_in_snippet_and_reports() -> None:
    secret = "sk-proj-Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6J7k8L9z0"
    diff = (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,3 @@\n"
        '-MODEL = "gpt-4o-mini"\n'
        f'+MODEL = "claude-opus-4"; KEY = "{secret}"\n'
    )
    findings = parse_unified_diff(diff, GuardConfig())
    assert len(findings) == 2
    for finding in findings:
        assert secret not in finding.snippet
        assert secret not in finding.message
    for fmt in ("text", "json", "markdown", "sarif"):
        assert secret not in render_report(findings, 1, fmt)


def test_large_file_skipped_by_iter_target_files(tmp_path: Path) -> None:
    small = tmp_path / "small.py"
    small.write_text("x = 1\n", encoding="utf-8")
    large = tmp_path / "large.py"
    large.write_text("x = 1\n" * 50, encoding="utf-8")

    cfg = GuardConfig(max_file_bytes=100)
    found = iter_target_files(tmp_path, cfg)
    assert found == [small]
    assert iter_target_files(large, cfg) == []


def test_long_line_redos_guard() -> None:
    cfg = GuardConfig()
    huge_line = 'OPENAI_API_KEY = "' + ("A" * 200_000) + '"\n'
    start = time.monotonic()
    sec_findings = scan_secrets("huge.py", huge_line, cfg)
    js_findings = scan_jsts_source("huge.ts", huge_line, cfg)
    elapsed = time.monotonic() - start
    assert elapsed < 2.0
    assert sec_findings == []
    assert js_findings == []


def test_symlink_traversal_excluded(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_secret = outside / "secret.py"
    outside_secret.write_text('API_KEY = "sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"\n')

    proj = tmp_path / "proj"
    proj.mkdir()
    safe_file = proj / "safe.py"
    safe_file.write_text("x = 1\n", encoding="utf-8")

    link_dir = proj / "link_dir"
    link_file = proj / "link_file.py"
    try:
        os.symlink(outside, link_dir, target_is_directory=True)
        os.symlink(outside_secret, link_file, target_is_directory=False)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation requires elevated privileges on this OS")

    found = iter_target_files(proj, GuardConfig())
    assert found == [safe_file]
    assert iter_target_files(link_file, GuardConfig()) == []


@pytest.mark.parametrize(
    "bad_ref",
    ["--output=/tmp/x", "-p", "a b", "main\x00", "", "main..HEAD", ":0:file.py"],
)
def test_validate_ref_rejects_dangerous_inputs(bad_ref: str) -> None:
    with pytest.raises(ValueError):
        _validate_ref(bad_ref)


@pytest.mark.parametrize(
    "good_ref",
    ["origin/main", "HEAD~1", "v0.1.1", "abc1234", "feature/cost-guard_1"],
)
def test_validate_ref_accepts_valid_refs(good_ref: str) -> None:
    assert _validate_ref(good_ref) == good_ref


def test_run_git_diff_blocks_flag_injection_without_subprocess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail_if_called(*args, **kwargs):
        raise AssertionError("subprocess.run must not be called for invalid refs")

    monkeypatch.setattr(subprocess, "run", fail_if_called)
    with pytest.raises(ValueError):
        run_git_diff(tmp_path, "--output=pwn")


def test_cli_diff_rejects_flag_injection(tmp_path: Path, capsys) -> None:
    pwn_file = tmp_path / "pwn"
    code = main(["diff", "--repo", str(tmp_path), f"--base=--output={pwn_file}"])
    err = capsys.readouterr().err
    assert code == 2
    assert "Invalid git ref" in err
    assert not pwn_file.exists()


def test_cli_scan_supports_double_dash_separator(tmp_path: Path) -> None:
    (tmp_path / "ok.py").write_text("x = 1\n", encoding="utf-8")
    code = main(["scan", "--fail-on", "medium", "--", str(tmp_path)])
    assert code == 0


def test_github_actions_and_workflows_hardened() -> None:
    action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    run_section = action_text.split("run: |", 1)[1]
    assert "${{" not in run_section

    sha_re = re.compile(r"uses:\s+[^\s@]+@[0-9a-f]{40}\b")
    yaml_files = [
        REPO_ROOT / "action.yml",
        REPO_ROOT / ".github" / "workflows" / "ci.yml",
        REPO_ROOT / ".github" / "workflows" / "release.yml",
    ]
    for path in yaml_files:
        text = path.read_text(encoding="utf-8")
        uses_lines = [line.strip() for line in text.splitlines() if "uses:" in line]
        assert uses_lines, f"Expected uses: lines in {path}"
        for line in uses_lines:
            assert sha_re.search(line), f"Action not pinned to 40-char SHA in {path}: {line}"
        if path.parent.name == "workflows":
            assert "permissions:" in text
