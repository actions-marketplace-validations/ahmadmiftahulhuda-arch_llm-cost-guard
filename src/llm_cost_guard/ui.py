"""Terminal UI helpers inspired by modern CLI tools (zero runtime dependencies)."""

from __future__ import annotations

import os
import sys
from typing import TextIO

from .models import ModelPricing
from .rules import Finding, Severity
from .scanners.secrets import redact_secrets_in_text

RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"
ORANGE = "\x1b[38;5;208m"
CYAN = "\x1b[36m"
GREEN = "\x1b[32m"
YELLOW = "\x1b[33m"
RED = "\x1b[31m"
MAGENTA = "\x1b[35m"
WHITE = "\x1b[97m"
BG_RED = "\x1b[41m"
BG_ORANGE = "\x1b[48;5;208m"
BG_YELLOW = "\x1b[43m"
BG_BLUE = "\x1b[44m"
BLACK = "\x1b[30m"


def _enable_windows_vt100() -> None:
    """Best-effort enable ANSI escape processing on Windows consoles."""
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass


def supports_color(stream: TextIO | None = None) -> bool:
    """Return True when ANSI colors should be emitted to `stream`."""
    if "NO_COLOR" in os.environ:
        return False
    if "FORCE_COLOR" in os.environ:
        _enable_windows_vt100()
        return True
    if os.environ.get("TERM") == "dumb":
        return False
    target = stream or sys.stdout
    try:
        is_tty = bool(target.isatty())
    except Exception:
        return False
    if is_tty:
        _enable_windows_vt100()
    return is_tty


def paint(text: str, *codes: str, color: bool = True) -> str:
    """Wrap `text` in ANSI codes when `color` is enabled."""
    if not color or not codes:
        return text
    return f"{''.join(codes)}{text}{RESET}"


def _severity_badge(severity: Severity, color: bool) -> str:
    label = f" {severity.value.upper():8} "
    if not color:
        return f"[{severity.value.upper():8}]"
    if severity == Severity.CRITICAL:
        return paint(label, BOLD, WHITE, BG_RED, color=True)
    if severity == Severity.HIGH:
        return paint(label, BOLD, BLACK, BG_ORANGE, color=True)
    if severity == Severity.MEDIUM:
        return paint(label, BOLD, BLACK, BG_YELLOW, color=True)
    return paint(label, BOLD, WHITE, BG_BLUE, color=True)


def render_banner(version: str, subtitle: str = "", color: bool = True) -> str:
    """Render a clean rounded-box header inspired by Gemini CLI."""
    title = f"LLM Cost Guard v{version}"
    sub = subtitle or "Zero-dependency AI secret & LLM cost guardrail"
    inner_width = max(len(title) + 4, len(sub) + 2, 54)
    top = f"╭{'─' * (inner_width + 2)}╮"
    bot = f"╰{'─' * (inner_width + 2)}╯"
    line1_raw = f"◆ {title}".ljust(inner_width)
    line2_raw = sub.ljust(inner_width)
    if color:
        icon = paint("◆", BOLD, ORANGE, color=True)
        styled_title = paint(title, BOLD, WHITE, color=True)
        pad1 = " " * max(0, inner_width - len(f"◆ {title}"))
        line1 = f"│ {icon} {styled_title}{pad1} │"
        line2 = f"│ {paint(line2_raw, DIM, color=True)} │"
        return "\n".join(
            [
                paint(top, ORANGE, color=True),
                line1,
                line2,
                paint(bot, ORANGE, color=True),
            ]
        )
    return "\n".join([top, f"│ {line1_raw} │", f"│ {line2_raw} │", bot])


def render_findings_text(
    findings: list[Finding],
    scanned_files: int,
    version: str = "",
    color: bool = False,
) -> str:
    """Render findings as clean terminal output (with optional ANSI styling)."""
    if not findings:
        msg = f"OK: 0 issues found across {scanned_files} file(s)."
        if color:
            return f"{paint('✔', BOLD, GREEN, color=True)} {paint(msg, GREEN, color=True)}"
        return msg

    blocks: list[str] = []
    if color and version:
        blocks.append(render_banner(version, color=True))
        blocks.append("")

    for finding in findings:
        badge = _severity_badge(finding.severity, color)
        rule = paint(finding.rule_id, BOLD, ORANGE, color=color)
        loc = paint(f"{finding.file_path}:{finding.line}", CYAN, color=color)
        safe_msg = redact_secrets_in_text(finding.message)
        blocks.append(f"{badge} {rule}  {loc}")
        blocks.append(f"  {safe_msg}")
        safe_snippet = redact_secrets_in_text(finding.snippet)
        if safe_snippet:
            gutter = paint("│", DIM, color=color)
            code_line = paint(safe_snippet, DIM, color=color)
            blocks.append(f"  {gutter} {code_line}")
        if finding.suggestion:
            fix_lbl = paint("Fix:", BOLD, GREEN, color=color)
            blocks.append(f"  {fix_lbl} {finding.suggestion}")
        blocks.append("")

    counts = {k: 0 for k in ("critical", "high", "medium", "low")}
    for f in findings:
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
    summary = ", ".join(
        f"{k}={counts[k]}" for k in ("critical", "high", "medium", "low") if counts[k]
    )
    footer = f"Scanned {scanned_files} file(s): {len(findings)} finding(s) ({summary})."
    if color:
        blocks.append(paint("─" * min(72, max(len(footer), 40)), DIM, color=True))
        blocks.append(paint(footer, BOLD, color=True))
    else:
        blocks.append(footer)
    return "\n".join(blocks)


def render_models_table(models: list[ModelPricing], color: bool = True) -> str:
    """Render built-in LLM model pricing tiers as a clean Unicode table."""
    headers = ("Model", "Provider", "Tier", "Input/1M", "Output/1M", "Blended/1M")
    rows = [
        (
            m.name,
            m.provider,
            m.tier,
            f"${m.input_per_1m:.3f}",
            f"${m.output_per_1m:.3f}",
            f"${m.blended_per_1m:.4f}",
        )
        for m in models
    ]
    widths = [
        max(len(headers[i]), *(len(r[i]) for r in rows)) if rows else len(headers[i])
        for i in range(6)
    ]

    def _border(left: str, mid: str, right: str) -> str:
        return left + mid.join("─" * (w + 2) for w in widths) + right

    def _fmt_row(cols: tuple[str, ...], is_header: bool = False) -> str:
        cells: list[str] = []
        for i, val in enumerate(cols):
            padded = val.rjust(widths[i]) if i >= 3 else val.ljust(widths[i])
            if is_header:
                padded = paint(padded, BOLD, WHITE, color=color)
            elif i == 2:
                tier_color = RED if val == "flagship" else (YELLOW if val == "standard" else GREEN)
                padded = paint(padded, BOLD, tier_color, color=color)
            elif i == 0:
                padded = paint(padded, CYAN, color=color)
            cells.append(f" {padded} ")
        sep = paint("│", DIM, color=color)
        return f"{sep}{sep.join(cells)}{sep}"

    lines = [
        paint(_border("╭", "┬", "╮"), DIM, color=color),
        _fmt_row(headers, is_header=True),
        paint(_border("├", "┼", "┤"), DIM, color=color),
    ]
    for row in rows:
        lines.append(_fmt_row(row))
    lines.append(paint(_border("╰", "┴", "╯"), DIM, color=color))
    return "\n".join(lines)
