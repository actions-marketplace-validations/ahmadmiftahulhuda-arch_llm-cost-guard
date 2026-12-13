"""High-precision AI/LLM API key and developer secret scanner."""

from __future__ import annotations

import math
import re
from collections.abc import Iterable
from dataclasses import dataclass

from ..config import GuardConfig, is_line_suppressed
from ..rules import Finding, Severity


@dataclass(frozen=True)
class SecretPattern:
    """Definition of a provider secret pattern."""

    provider: str
    regex: re.Pattern[str]
    min_entropy: float = 3.0


SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern("OpenAI Project Key", re.compile(r"\bsk-proj-[A-Za-z0-9_-]{20,512}\b")),
    SecretPattern("OpenAI Service Key", re.compile(r"\bsk-svcacct-[A-Za-z0-9_-]{20,512}\b")),
    SecretPattern(
        "OpenAI Legacy Key",
        re.compile(r"\bsk-(?!ant-|or-v1-|proj-|svcacct-)[A-Za-z0-9]{20,512}\b"),
    ),
    SecretPattern("Anthropic Key", re.compile(r"\bsk-ant-(?:api03-)?[A-Za-z0-9_-]{20,512}\b")),
    SecretPattern("Google / Gemini API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    SecretPattern("Groq API Key", re.compile(r"\bgsk_[A-Za-z0-9]{20,512}\b")),
    SecretPattern("OpenRouter API Key", re.compile(r"\bsk-or-v1-[A-Za-z0-9]{20,512}\b")),
    SecretPattern("HuggingFace Token", re.compile(r"\bhf_[A-Za-z0-9]{20,512}\b")),
    SecretPattern("Replicate API Token", re.compile(r"\br8_[A-Za-z0-9]{20,512}\b")),
    SecretPattern("xAI API Key", re.compile(r"\bxai-[A-Za-z0-9]{20,512}\b")),
    SecretPattern("Perplexity API Key", re.compile(r"\bpplx-[A-Za-z0-9]{20,512}\b")),
    SecretPattern(
        "GitHub Personal Token", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{30,512}\b")
    ),
    SecretPattern("GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,512}\b")),
)

PLACEHOLDER_SUBSTRINGS: tuple[str, ...] = (
    "example",
    "placeholder",
    "your_api_key",
    "your-api-key",
    "insert_key",
    "replace_me",
    "changeme",
    "dummy",
    "fake_key",
    "test_key",
    "xxxxxxxx",
    "00000000",
    "1234567890",
)

GENERIC_ASSIGNMENT_RE = re.compile(
    r"""(?i)\b(?:OPENAI|ANTHROPIC|GEMINI|GOOGLE|GROQ|OPENROUTER|PERPLEXITY|XAI|ELEVENLABS|HUGGINGFACE)[_A-Z0-9]{0,64}KEY\b\s{0,16}[:=]\s{0,16}["']([A-Za-z0-9_.-]{20,512})["']"""
)


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy (bits per character) for secret likelihood checks."""
    if not value:
        return 0.0
    length = len(value)
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def is_likely_placeholder(token: str, line: str) -> bool:
    """Filter out obvious documentation examples and low-entropy test strings."""
    lowered_token = token.lower()
    lowered_line = line.lower()
    if any(marker in lowered_token for marker in PLACEHOLDER_SUBSTRINGS):
        return True
    if any(marker in lowered_line for marker in ("example:", "e.g.", "<your", "${", "{{")):
        return True
    if len(set(token)) <= 4:
        return True
    return False


def redact_secret(token: str) -> str:
    """Mask middle characters so reports never re-expose full credentials."""
    if len(token) <= 10:
        return "***"
    return f"{token[:6]}...{token[-4:]}"


def redact_line(line: str, tokens: Iterable[str]) -> str:
    """Redact all given secret tokens in a line and bound snippet length."""
    masked = line
    for token in sorted({t for t in tokens if t}, key=len, reverse=True):
        masked = masked.replace(token, redact_secret(token))
    return masked.strip()[:120]


def redact_secrets_in_text(text: str) -> str:
    """Mask any secret-like tokens matching known patterns or key assignments."""
    if not text:
        return text
    tokens: list[str] = []
    for spec in SECRET_PATTERNS:
        for match in spec.regex.finditer(text):
            token = match.group(0)
            if (
                not is_likely_placeholder(token, text)
                and shannon_entropy(token) >= spec.min_entropy
            ):
                tokens.append(token)
    for match in GENERIC_ASSIGNMENT_RE.finditer(text):
        token = match.group(1)
        if not is_likely_placeholder(token, text) and shannon_entropy(token) >= 3.4:
            tokens.append(token)
    masked = text
    for token in sorted(set(tokens), key=len, reverse=True):
        masked = masked.replace(token, redact_secret(token))
    return masked


def scan_secrets(file_path: str, content: str, cfg: GuardConfig) -> list[Finding]:
    """Scan text content for hardcoded AI/cloud secrets."""
    if "LCG001" in cfg.disabled_rules:
        return []

    findings: list[Finding] = []
    lines = [line[: cfg.max_line_length] for line in content.splitlines()]
    seen_positions: set[tuple[int, str]] = set()

    for idx, line in enumerate(lines, start=1):
        if is_line_suppressed(lines, idx, "LCG001"):
            continue

        line_matches: list[tuple[str, str, str]] = []
        line_tokens: list[str] = []

        for spec in SECRET_PATTERNS:
            for match in spec.regex.finditer(line):
                token = match.group(0)
                if is_likely_placeholder(token, line):
                    continue
                if shannon_entropy(token) < spec.min_entropy:
                    continue
                key = (idx, token)
                if key in seen_positions:
                    continue
                seen_positions.add(key)
                line_tokens.append(token)
                line_matches.append(
                    (
                        token,
                        f"Potential hardcoded {spec.provider} detected ({redact_secret(token)}).",
                        "Load via os.environ / process.env and rotate the exposed key.",
                    )
                )

        # Fallback generic assignment check for non-prefixed AI keys
        for match in GENERIC_ASSIGNMENT_RE.finditer(line):
            token = match.group(1)
            if is_likely_placeholder(token, line):
                continue
            if shannon_entropy(token) < 3.4:
                continue
            key = (idx, token)
            if key in seen_positions:
                continue
            seen_positions.add(key)
            line_tokens.append(token)
            line_matches.append(
                (
                    token,
                    f"Hardcoded AI API key assignment detected ({redact_secret(token)}).",
                    "Move credential to environment variables or secret manager.",
                )
            )

        if line_matches:
            safe_snippet = redact_line(line, line_tokens)
            for _token, message, suggestion in line_matches:
                findings.append(
                    Finding(
                        rule_id="LCG001",
                        severity=Severity.CRITICAL,
                        file_path=file_path,
                        line=idx,
                        message=message,
                        snippet=safe_snippet,
                        suggestion=suggestion,
                    )
                )

    return findings
