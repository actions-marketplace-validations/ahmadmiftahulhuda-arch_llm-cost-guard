"""JavaScript and TypeScript static scanner for LLM loops, token limits, timeouts, and models."""

from __future__ import annotations

import re

from ..config import GuardConfig, is_line_suppressed
from ..models import lookup_model
from ..rules import Finding, Severity

JS_LLM_CALL_RE = re.compile(
    r"""(?:\bchat\.completions\.create|\bresponses\.create|\bmessages\.create|\bgenerateContent|\bgenerateText|\bstreamText|\bgenerateObject)\s{0,16}\("""
)

JS_CLIENT_INIT_RE = re.compile(
    r"""\bnew\s{1,16}(?:OpenAI|Anthropic|GoogleGenAI|GoogleGenerativeAI)\s{0,16}\("""
)

JS_LOOP_START_RE = re.compile(r"""\b(?:for|while)\s{0,16}\(|\.(?:map|forEach|flatMap)\s{0,16}\(""")

JS_MODEL_PROP_RE = re.compile(r"""\bmodel\s{0,16}:\s{0,16}["'`]([A-Za-z0-9._-]{1,128})["'`]""")

JS_MAX_TOKENS_RE = re.compile(
    r"""\b(?:max_tokens|max_completion_tokens|max_output_tokens|maxTokens|maxOutputTokens)\b"""
)

JS_TIMEOUT_RE = re.compile(r"""\b(?:timeout|abortSignal|signal)\b""")


def _extract_call_window(lines: list[str], start_idx: int, max_lines: int = 18) -> str:
    """Collect a small lookahead window covering a multi-line JS/TS options object."""
    end_idx = min(len(lines), start_idx + max_lines)
    chunk: list[str] = []
    paren_balance = 0
    started = False
    for idx in range(start_idx, end_idx):
        line = lines[idx]
        chunk.append(line)
        for ch in line:
            if ch == "(":
                paren_balance += 1
                started = True
            elif ch == ")":
                paren_balance -= 1
        if started and paren_balance <= 0:
            break
    return "\n".join(chunk)


def scan_jsts_source(file_path: str, content: str, cfg: GuardConfig) -> list[Finding]:
    """Scan JS/TS source for LLM loop/cost/timeout/model issues."""
    findings: list[Finding] = []
    lines = [line[: cfg.max_line_length] for line in content.splitlines()]

    brace_depth = 0
    loop_depths: list[int] = []

    for idx, line in enumerate(lines):
        line_no = idx + 1
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            continue

        if JS_LOOP_START_RE.search(line):
            loop_depths.append(brace_depth)

        if JS_CLIENT_INIT_RE.search(line):
            window = _extract_call_window(lines, idx, max_lines=10)
            if (
                "LCG004" not in cfg.disabled_rules
                and not is_line_suppressed(lines, line_no, "LCG004")
                and not JS_TIMEOUT_RE.search(window)
            ):
                findings.append(
                    Finding(
                        rule_id="LCG004",
                        severity=Severity.MEDIUM,
                        file_path=file_path,
                        line=line_no,
                        message="JS/TS LLM client initialized without timeout.",
                        snippet=stripped[:120],
                        suggestion="Pass timeout (ms) in client options to prevent hung requests.",
                    )
                )

        if JS_LLM_CALL_RE.search(line):
            window = _extract_call_window(lines, idx)

            if (
                loop_depths
                and "LCG002" not in cfg.disabled_rules
                and not is_line_suppressed(lines, line_no, "LCG002")
            ):
                findings.append(
                    Finding(
                        rule_id="LCG002",
                        severity=Severity.HIGH,
                        file_path=file_path,
                        line=line_no,
                        message="LLM API call inside JS/TS loop or array iteration.",
                        snippet=stripped[:120],
                        suggestion="Batch items, enforce concurrency limits, or cap iterations.",
                    )
                )

            if (
                "LCG003" not in cfg.disabled_rules
                and not is_line_suppressed(lines, line_no, "LCG003")
                and not JS_MAX_TOKENS_RE.search(window)
            ):
                findings.append(
                    Finding(
                        rule_id="LCG003",
                        severity=Severity.MEDIUM,
                        file_path=file_path,
                        line=line_no,
                        message="LLM call omits maxTokens / max_tokens / maxOutputTokens.",
                        snippet=stripped[:120],
                        suggestion="Set maxTokens / max_tokens / maxOutputTokens on every call.",
                    )
                )

            if (
                cfg.flag_flagship_models
                and "LCG006" not in cfg.disabled_rules
                and not is_line_suppressed(lines, line_no, "LCG006")
            ):
                m = JS_MODEL_PROP_RE.search(window)
                if m:
                    model_name = m.group(1)
                    pricing = lookup_model(model_name)
                    if pricing and pricing.tier == "flagship":
                        findings.append(
                            Finding(
                                rule_id="LCG006",
                                severity=Severity.HIGH,
                                file_path=file_path,
                                line=line_no,
                                message=(
                                    f"Flagship model `{model_name}` detected (~$"
                                    f"{pricing.input_per_1m}/1M in, "
                                    f"${pricing.output_per_1m}/1M out)."
                                ),
                                snippet=stripped[:120],
                                suggestion=(
                                    "Confirm flagship reasoning is needed; "
                                    "otherwise use a mini/flash tier."
                                ),
                            )
                        )

        brace_depth += line.count("{") - line.count("}")
        while loop_depths and brace_depth <= loop_depths[-1]:
            loop_depths.pop()

    return findings
