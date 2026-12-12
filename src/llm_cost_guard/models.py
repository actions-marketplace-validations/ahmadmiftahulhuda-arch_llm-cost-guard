"""Built-in LLM model pricing registry (USD per 1M tokens) and tier helpers."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ModelPricing:
    """Reference per-1M-token USD pricing for a known LLM model."""

    name: str
    provider: str
    tier: str  # "budget", "standard", "flagship"
    input_per_1m: float
    output_per_1m: float

    @property
    def blended_per_1m(self) -> float:
        """Weighted estimate assuming 3:1 input-to-output token ratio."""
        return round((self.input_per_1m * 0.75) + (self.output_per_1m * 0.25), 4)


# Indicative reference rates (USD per 1M tokens) for cost-multiplier alerts.
MODEL_CATALOG: dict[str, ModelPricing] = {
    # OpenAI
    "gpt-4o-mini": ModelPricing("gpt-4o-mini", "openai", "budget", 0.15, 0.60),
    "gpt-4.1-nano": ModelPricing("gpt-4.1-nano", "openai", "budget", 0.10, 0.40),
    "gpt-4.1-mini": ModelPricing("gpt-4.1-mini", "openai", "budget", 0.40, 1.60),
    "gpt-5-nano": ModelPricing("gpt-5-nano", "openai", "budget", 0.05, 0.40),
    "gpt-5-mini": ModelPricing("gpt-5-mini", "openai", "budget", 0.25, 2.00),
    "gpt-4o": ModelPricing("gpt-4o", "openai", "standard", 2.50, 10.00),
    "gpt-4.1": ModelPricing("gpt-4.1", "openai", "standard", 2.00, 8.00),
    "gpt-5": ModelPricing("gpt-5", "openai", "flagship", 1.25, 10.00),
    "gpt-6.1-terra": ModelPricing("gpt-6.1-terra", "openai", "flagship", 1.00, 5.00),
    "gpt-6.2-sol": ModelPricing("gpt-6.2-sol", "openai", "flagship", 2.00, 10.00),
    "o3-mini": ModelPricing("o3-mini", "openai", "standard", 1.10, 4.40),
    "o3": ModelPricing("o3", "openai", "flagship", 2.00, 8.00),
    "o3-pro": ModelPricing("o3-pro", "openai", "flagship", 20.00, 80.00),
    "o1": ModelPricing("o1", "openai", "flagship", 15.00, 60.00),
    # Anthropic
    "claude-3-5-haiku": ModelPricing("claude-3-5-haiku", "anthropic", "budget", 0.80, 4.00),
    "claude-haiku-4-5": ModelPricing("claude-haiku-4-5", "anthropic", "budget", 1.00, 5.00),
    "claude-sonnet-4": ModelPricing("claude-sonnet-4", "anthropic", "standard", 3.00, 15.00),
    "claude-sonnet-4-5": ModelPricing("claude-sonnet-4-5", "anthropic", "standard", 3.00, 15.00),
    "claude-opus-4": ModelPricing("claude-opus-4", "anthropic", "flagship", 15.00, 75.00),
    "claude-opus-4-1": ModelPricing("claude-opus-4-1", "anthropic", "flagship", 15.00, 75.00),
    # Google Gemini
    "gemini-2.0-flash-lite": ModelPricing("gemini-2.0-flash-lite", "google", "budget", 0.075, 0.30),
    "gemini-2.5-flash-lite": ModelPricing("gemini-2.5-flash-lite", "google", "budget", 0.10, 0.40),
    "gemini-2.5-flash": ModelPricing("gemini-2.5-flash", "google", "budget", 0.30, 2.50),
    "gemini-2.5-pro": ModelPricing("gemini-2.5-pro", "google", "flagship", 1.25, 10.00),
    # DeepSeek / Groq / Open-weight reference
    "deepseek-chat": ModelPricing("deepseek-chat", "deepseek", "budget", 0.27, 1.10),
    "deepseek-reasoner": ModelPricing("deepseek-reasoner", "deepseek", "standard", 0.55, 2.19),
}


def lookup_model(raw_name: str) -> ModelPricing | None:
    """Resolve exact or dated model identifiers (e.g. gpt-4o-2024-08-06) to catalog pricing."""
    normalized = raw_name.strip().lower()
    if normalized in MODEL_CATALOG:
        return MODEL_CATALOG[normalized]
    # Match longest prefix so gpt-4o-mini beats gpt-4o
    for key in sorted(MODEL_CATALOG, key=len, reverse=True):
        if normalized.startswith(key):
            return MODEL_CATALOG[key]
    return None
