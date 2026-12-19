"""Git diff analyzer for detecting model cost upgrades and newly added secrets in PRs."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from .config import GuardConfig
from .models import lookup_model
from .rules import Finding, Severity
from .scanners.secrets import redact_secrets_in_text, scan_secrets

MAX_DIFF_BYTES = 20_000_000
GIT_REF_RE = re.compile(r"^[A-Za-z0-9._/@{}~^+-]{1,255}$")
DIFF_FILE_RE = re.compile(r"^\+\+\+\s+b/(.+)$")
DIFF_HUNK_RE = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@")
MODEL_LITERAL_RE = re.compile(r"""["'`]([a-zA-Z0-9._-]{1,128})["'`]""")


def _validate_ref(ref: str) -> str:
    """Validate a git ref to prevent flag injection and malformed refspecs."""
    if not ref or ref.startswith("-") or ref.startswith(":"):
        raise ValueError(f"Invalid git ref: {ref!r}")
    if ".." in ref or "\x00" in ref or not GIT_REF_RE.fullmatch(ref):
        raise ValueError(f"Invalid git ref: {ref!r}")
    return ref


def parse_unified_diff(diff_text: str, cfg: GuardConfig) -> list[Finding]:
    """Inspect unified git diff text for cost jumps (model upgrades) and new secrets."""
    findings: list[Finding] = []
    current_file = "<diff>"
    current_line = 1
    removed_models: list[str] = []
    added_models: list[tuple[int, str, str]] = []

    def _flush_hunk_models() -> None:
        if "LCG006" in cfg.disabled_rules:
            return
        if not removed_models or not added_models:
            return
        old_pricings = [(m, lookup_model(m)) for m in removed_models]
        old_pricings = [(m, p) for m, p in old_pricings if p is not None]
        if not old_pricings:
            return
        cheapest_old_name, cheapest_old = min(old_pricings, key=lambda item: item[1].blended_per_1m)

        for line_no, new_name, snippet in added_models:
            new_pricing = lookup_model(new_name)
            if not new_pricing:
                continue
            if new_pricing.blended_per_1m > cheapest_old.blended_per_1m * 1.5:
                multiplier = round(
                    new_pricing.blended_per_1m / max(cheapest_old.blended_per_1m, 0.001), 1
                )
                findings.append(
                    Finding(
                        rule_id="LCG006",
                        severity=Severity.HIGH,
                        file_path=current_file,
                        line=line_no,
                        message=(
                            f"Model cost upgrade in diff: `{cheapest_old_name}` -> `{new_name}` "
                            f"(~{multiplier}x blended token cost increase)."
                        ),
                        snippet=snippet,
                        suggestion="Verify accuracy gain justifies the token cost multiplier.",
                        metadata={
                            "old_model": cheapest_old_name,
                            "new_model": new_name,
                            "multiplier": multiplier,
                        },
                    )
                )

    for raw_line in diff_text.splitlines():
        raw_line = raw_line[: cfg.max_line_length]
        file_match = DIFF_FILE_RE.match(raw_line)
        if file_match:
            _flush_hunk_models()
            removed_models.clear()
            added_models.clear()
            current_file = file_match.group(1)
            continue

        hunk_match = DIFF_HUNK_RE.match(raw_line)
        if hunk_match:
            _flush_hunk_models()
            removed_models.clear()
            added_models.clear()
            current_line = int(hunk_match.group(1))
            continue

        if raw_line.startswith("-") and not raw_line.startswith("---"):
            for m in MODEL_LITERAL_RE.finditer(raw_line[1:]):
                if lookup_model(m.group(1)):
                    removed_models.append(m.group(1))
        elif raw_line.startswith("+") and not raw_line.startswith("+++"):
            added_text = raw_line[1:]
            for secret_finding in scan_secrets(current_file, added_text, cfg):
                findings.append(
                    Finding(
                        rule_id=secret_finding.rule_id,
                        severity=secret_finding.severity,
                        file_path=current_file,
                        line=current_line,
                        message=secret_finding.message,
                        snippet=secret_finding.snippet,
                        suggestion=secret_finding.suggestion,
                    )
                )
            for m in MODEL_LITERAL_RE.finditer(added_text):
                if lookup_model(m.group(1)):
                    safe_snippet = redact_secrets_in_text(added_text.strip())[:120]
                    added_models.append((current_line, m.group(1), safe_snippet))
            current_line += 1
        elif not raw_line.startswith("\\"):
            current_line += 1

    _flush_hunk_models()
    return findings


DEFAULT_BASE_CANDIDATES: tuple[str, ...] = (
    "origin/main",
    "origin/master",
    "main",
    "master",
    "HEAD~1",
)


def detect_default_base_ref(repo_path: Path) -> str:
    """Return the first existing git ref from common base branch candidates."""
    for candidate in DEFAULT_BASE_CANDIDATES:
        try:
            proc = subprocess.run(
                ["git", "-C", str(repo_path), "rev-parse", "--verify", "--quiet", candidate],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            if proc.returncode == 0:
                return candidate
        except (OSError, subprocess.TimeoutExpired):
            continue
    return "origin/main"


def run_git_diff(repo_path: Path, base: str, head: str = "HEAD") -> str:
    """Execute `git diff --unified=3 <base>..<head>` safely."""
    safe_base = _validate_ref(base)
    safe_head = _validate_ref(head)
    cmd = [
        "git",
        "-C",
        str(repo_path),
        "diff",
        "--no-ext-diff",
        "--no-textconv",
        "--unified=3",
        f"{safe_base}..{safe_head}",
        "--",
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=60)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("git diff timed out after 60s") from exc
    if proc.returncode != 0:
        raise RuntimeError(
            proc.stderr.strip() or f"git diff failed with exit code {proc.returncode}"
        )
    if len(proc.stdout.encode("utf-8", errors="ignore")) > MAX_DIFF_BYTES:
        raise RuntimeError(f"git diff output exceeds {MAX_DIFF_BYTES} bytes limit")
    return proc.stdout
