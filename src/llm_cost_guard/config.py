"""Configuration loading, ignore rules, and inline suppression helpers."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_IGNORE_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        ".next",
        ".nuxt",
        "coverage",
    }
)

DEFAULT_SCANNABLE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".env",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".sh",
    }
)

SUPPRESSION_MARKER = "lcg: ignore"


@dataclass
class GuardConfig:
    """Runtime configuration for llm-cost-guard."""

    ignore_dirs: set[str] = field(default_factory=lambda: set(DEFAULT_IGNORE_DIRS))
    ignore_files: set[str] = field(default_factory=set)
    disabled_rules: set[str] = field(default_factory=set)
    flag_flagship_models: bool = True
    max_allowed_retries: int = 5

    @classmethod
    def load(cls, root: Path) -> GuardConfig:
        """Load optional `.llm-cost-guard.json` from target root or current directory."""
        cfg = cls()
        candidates = [root / ".llm-cost-guard.json", Path.cwd() / ".llm-cost-guard.json"]
        for candidate in candidates:
            if candidate.is_file():
                try:
                    raw = json.loads(candidate.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    break
                if isinstance(raw, dict):
                    cfg.ignore_dirs.update(raw.get("ignore_dirs", []))
                    cfg.ignore_files.update(raw.get("ignore_files", []))
                    cfg.disabled_rules.update(str(r).upper() for r in raw.get("disabled_rules", []))
                    if "flag_flagship_models" in raw:
                        cfg.flag_flagship_models = bool(raw["flag_flagship_models"])
                    if "max_allowed_retries" in raw:
                        cfg.max_allowed_retries = int(raw["max_allowed_retries"])
                break
        return cfg


def is_line_suppressed(lines: list[str], line_no: int, rule_id: str) -> bool:
    """Return True if the target line or preceding line carries `# lcg: ignore`."""
    for idx in (line_no - 1, line_no - 2):
        if 0 <= idx < len(lines):
            text = lines[idx].lower()
            if SUPPRESSION_MARKER in text:
                # Allow either bare `lcg: ignore` or scoped `lcg: ignore LCG003`
                after = text.split(SUPPRESSION_MARKER, 1)[1].strip()
                if not after or rule_id.lower() in after:
                    return True
    return False


def iter_target_files(target: Path, cfg: GuardConfig) -> list[Path]:
    """Collect scannable files under `target` while pruning ignored directories."""
    if target.is_file():
        return [target]
    if not target.exists():
        return []

    files: list[Path] = []
    for path in target.rglob("*"):
        if not path.is_file():
            continue
        if any(part in cfg.ignore_dirs for part in path.parts):
            continue
        if path.name in cfg.ignore_files:
            continue
        if path.name.startswith(".env") or path.suffix.lower() in DEFAULT_SCANNABLE_EXTENSIONS:
            files.append(path)
    return sorted(files)
