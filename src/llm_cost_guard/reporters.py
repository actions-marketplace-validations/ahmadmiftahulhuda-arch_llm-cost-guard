"""Output formatters: terminal text, JSON, GitHub PR Markdown, and SARIF v2.1.0."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from . import __version__
from .rules import RULES, Finding, Severity
from .scanners.secrets import redact_secrets_in_text


def _safe_snippet(finding: Finding) -> str:
    """Defense-in-depth redaction so raw secrets never reach report outputs."""
    return redact_secrets_in_text(finding.snippet)


def _safe_message(finding: Finding) -> str:
    """Defense-in-depth redaction for finding messages across all formats."""
    return redact_secrets_in_text(finding.message)


def _sarif_level(severity: Severity) -> str:
    if severity in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def format_text(findings: list[Finding], scanned_files: int) -> str:
    """Format findings as a readable CLI summary."""
    if not findings:
        return f"OK: 0 issues found across {scanned_files} file(s)."

    lines: list[str] = []
    for f in findings:
        loc = f"{f.file_path}:{f.line}"
        lines.append(f"[{f.severity.value.upper():8}] {f.rule_id} {loc} - {_safe_message(f)}")
        if f.suggestion:
            lines.append(f"           Fix: {f.suggestion}")

    counts = Counter(f.severity.value for f in findings)
    summary = ", ".join(
        f"{k}={counts[k]}" for k in ("critical", "high", "medium", "low") if counts[k]
    )
    lines.append("")
    lines.append(f"Scanned {scanned_files} file(s): {len(findings)} finding(s) ({summary}).")
    return "\n".join(lines)


def format_json(findings: list[Finding], scanned_files: int) -> str:
    """Format findings as structured JSON."""
    counts = Counter(f.severity.value for f in findings)
    payload: dict[str, Any] = {
        "tool": "llm-cost-guard",
        "version": __version__,
        "scanned_files": scanned_files,
        "total_findings": len(findings),
        "counts_by_severity": {k: counts.get(k, 0) for k in ("critical", "high", "medium", "low")},
        "findings": [
            {
                **f.to_dict(),
                "message": _safe_message(f),
                "snippet": _safe_snippet(f),
            }
            for f in findings
        ],
    }
    return json.dumps(payload, indent=2)


def format_markdown(findings: list[Finding], scanned_files: int) -> str:
    """Format findings as a clean GitHub PR / Job Summary Markdown report."""
    if not findings:
        return f"## LLM Cost Guard\n\nNo issues found across **{scanned_files}** file(s)."

    counts = Counter(f.severity.value for f in findings)
    header = (
        f"## LLM Cost Guard Report\n\n"
        f"Scanned **{scanned_files}** file(s) and found **{len(findings)}** issue(s): "
        f"`critical: {counts.get('critical', 0)}`, "
        f"`high: {counts.get('high', 0)}`, "
        f"`medium: {counts.get('medium', 0)}`, "
        f"`low: {counts.get('low', 0)}`.\n\n"
        "| Severity | Rule | Location | Message |\n"
        "|---|---|---|---|\n"
    )
    rows: list[str] = []
    for f in findings:
        safe_msg = _safe_message(f).replace("|", "\\|")
        rows.append(
            f"| **{f.severity.value.upper()}** | `{f.rule_id}` "
            f"| `{f.file_path}:{f.line}` | {safe_msg} |"
        )
    return header + "\n".join(rows)


def format_sarif(findings: list[Finding]) -> str:
    """Format findings as SARIF v2.1.0 for GitHub Code Scanning."""
    rules_payload = [
        {
            "id": spec.rule_id,
            "name": spec.title,
            "shortDescription": {"text": spec.title},
            "fullDescription": {"text": spec.description},
            "help": {"text": spec.remediation},
        }
        for spec in RULES.values()
    ]
    results_payload = [
        {
            "ruleId": f.rule_id,
            "level": _sarif_level(f.severity),
            "message": {"text": f"{_safe_message(f)} {f.suggestion}".strip()},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file_path.replace("\\", "/")},
                        "region": {"startLine": max(1, f.line)},
                    }
                }
            ],
        }
        for f in findings
    ]
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "llm-cost-guard",
                        "version": __version__,
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def render_report(findings: list[Finding], scanned_files: int, fmt: str) -> str:
    """Dispatch output rendering by format name."""
    if fmt == "json":
        return format_json(findings, scanned_files)
    if fmt == "markdown":
        return format_markdown(findings, scanned_files)
    if fmt == "sarif":
        return format_sarif(findings)
    return format_text(findings, scanned_files)
