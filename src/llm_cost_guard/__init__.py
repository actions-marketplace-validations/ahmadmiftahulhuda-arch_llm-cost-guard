"""llm-cost-guard: Static analyzer for AI API key leaks and LLM cost/loop risks."""

from .rules import RULES, Finding, Severity

__all__ = ["Finding", "Severity", "RULES", "__version__"]
__version__ = "0.1.1"
