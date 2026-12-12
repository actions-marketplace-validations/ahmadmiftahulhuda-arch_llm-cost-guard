"""Git diff analyzer for detecting model cost upgrades and newly added secrets in PRs."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from .config import GuardConfig
from .models import lookup_model
from .rules import Finding, Severity
from .scanners.secrets import scan_secrets

DIFF_FILE_RE = re.compile(r"^\+\+\+\s+b/(.+)$")
DIFF_HUNK_RE = re.compile(r"^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@")
MODEL_LITERAL_RE = re.compile(r"""["'`]([a-zA-Z0-9._-]+)["'`]""")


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
                    added_models.append((current_line, m.group(1), added_text.strip()[:120]))
            current_line += 1
        elif not raw_line.startswith("\\"):
            current_line += 1

    _flush_hunk_models()
    return findings


def run_git_diff(repo_path: Path, base: str, head: str = "HEAD") -> str:
    """Execute `git diff --unified=3 <base>..<head>` safely."""
    cmd = ["git", "-C", str(repo_path), "diff", "--unified=3", f"{base}..{head}"]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            proc.stderr.strip() or f"git diff failed with exit code {proc.returncode}"
        )
    return proc.stdout
