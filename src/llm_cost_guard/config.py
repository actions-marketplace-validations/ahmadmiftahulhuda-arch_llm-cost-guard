"""Configuration loading, ignore rules, and inline suppression helpers."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

MAX_FILE_BYTES = 1_000_000
MAX_LINE_LENGTH = 10_000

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
    max_file_bytes: int = MAX_FILE_BYTES
    max_line_length: int = MAX_LINE_LENGTH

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
                    if "max_file_bytes" in raw:
                        cfg.max_file_bytes = max(1, int(raw["max_file_bytes"]))
                    if "max_line_length" in raw:
                        cfg.max_line_length = max(1, int(raw["max_line_length"]))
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
    """Collect scannable files under `target` safely without following symlinks."""
    if target.is_symlink() or not target.exists():
        return []

    if target.is_file():
        if target.name in cfg.ignore_files:
            return []
        try:
            if target.lstat().st_size > cfg.max_file_bytes:
                return []
        except OSError:
            return []
        return [target]

    if not target.is_dir():
        return []

    resolved_root = target.resolve()
    files: list[Path] = []
    for root_str, dirnames, filenames in os.walk(target, followlinks=False):
        root_path = Path(root_str)
        pruned_dirs: list[str] = []
        for dirname in dirnames:
            if dirname in cfg.ignore_dirs:
                continue
            dir_path = root_path / dirname
            if dir_path.is_symlink():
                continue
            pruned_dirs.append(dirname)
        dirnames[:] = pruned_dirs

        for name in filenames:
            if name in cfg.ignore_files:
                continue
            file_path = root_path / name
            if file_path.is_symlink():
                continue
            if not (
                name.startswith(".env") or file_path.suffix.lower() in DEFAULT_SCANNABLE_EXTENSIONS
            ):
                continue
            try:
                if not file_path.resolve().is_relative_to(resolved_root):
                    continue
                if file_path.lstat().st_size > cfg.max_file_bytes:
                    continue
            except OSError:
                continue
            files.append(file_path)
    return sorted(files)
