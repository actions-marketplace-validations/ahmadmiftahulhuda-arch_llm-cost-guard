"""Rule definitions, severity levels, and Finding data model."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Severity levels ordered from lowest to highest impact."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    def meets_threshold(self, threshold: Severity | None) -> bool:
        if threshold is None:
            return False
        return self.rank >= threshold.rank


@dataclass(frozen=True)
class RuleSpec:
    """Metadata describing a static analysis rule."""

    rule_id: str
    title: str
    default_severity: Severity
    description: str
    remediation: str


RULES: dict[str, RuleSpec] = {
    "LCG001": RuleSpec(
        rule_id="LCG001",
        title="Hardcoded AI or Cloud API Key",
        default_severity=Severity.CRITICAL,
        description="Detects hardcoded AI provider or developer tokens committed in source/config.",
        remediation="Move the key to environment variables or a secret manager and rotate it.",
    ),
    "LCG002": RuleSpec(
        rule_id="LCG002",
        title="LLM Call Inside Unbounded Loop",
        default_severity=Severity.HIGH,
        description=(
            "Detects LLM inference calls inside loops without explicit break or budget caps."
        ),
        remediation="Batch inputs, enforce a max iteration cap, or add a per-run token budget.",
    ),
    "LCG003": RuleSpec(
        rule_id="LCG003",
        title="Missing Output Token Limit (max_tokens)",
        default_severity=Severity.MEDIUM,
        description="LLM call omits max_tokens / max_output_tokens, risking runaway output costs.",
        remediation="Set an explicit max_tokens / max_output_tokens / maxTokens cap.",
    ),
    "LCG004": RuleSpec(
        rule_id="LCG004",
        title="Missing Request Timeout",
        default_severity=Severity.MEDIUM,
        description="LLM client or call omits timeout, risking hung workers and duplicate retries.",
        remediation="Configure timeout / request_timeout / AbortSignal on every LLM call.",
    ),
    "LCG005": RuleSpec(
        rule_id="LCG005",
        title="Uncapped Retries or Agent Steps",
        default_severity=Severity.HIGH,
        description=(
            "Detects high retry counts (>5), infinite retry decorators, or missing maxSteps."
        ),
        remediation="Cap retries (<=3) with exponential backoff and bound agent max_steps.",
    ),
    "LCG006": RuleSpec(
        rule_id="LCG006",
        title="Expensive Flagship Model or Cost Upgrade",
        default_severity=Severity.HIGH,
        description="Detects high-cost flagship/reasoning models or PR upgrades from budget tiers.",
        remediation="Verify flagship reasoning is required; otherwise use a mini/flash tier.",
    ),
}


@dataclass(frozen=True)
class Finding:
    """Single security or cost guardrail finding."""

    rule_id: str
    severity: Severity
    file_path: str
    line: int
    message: str
    snippet: str = ""
    suggestion: str = ""
    metadata: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["severity"] = self.severity.value
        if payload["metadata"] is None:
            payload.pop("metadata")
        return payload
