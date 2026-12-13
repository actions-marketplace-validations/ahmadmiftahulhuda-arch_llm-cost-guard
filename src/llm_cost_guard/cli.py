"""Command-line interface for llm-cost-guard."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .config import GuardConfig, iter_target_files
from .diff_analyzer import parse_unified_diff, run_git_diff
from .models import MODEL_CATALOG
from .reporters import render_report
from .rules import Finding, Severity
from .scanners import scan_jsts_source, scan_python_source, scan_secrets

JSTS_SUFFIXES: frozenset[str] = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})


def _parse_fail_on(raw: str) -> Severity | None:
    val = raw.strip().lower()
    if val == "none":
        return None
    return Severity(val)


def scan_path(target: Path, cfg: GuardConfig) -> tuple[list[Finding], int]:
    """Scan a file or directory and return sorted findings + scanned file count."""
    files = iter_target_files(target, cfg)
    findings: list[Finding] = []
    base = target if target.is_dir() else target.parent

    for file_path in files:
        try:
            if file_path.is_symlink() or file_path.lstat().st_size > cfg.max_file_bytes:
                continue
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        try:
            rel = str(file_path.relative_to(base))
        except ValueError:
            rel = str(file_path)

        bounded_content = "\n".join(line[: cfg.max_line_length] for line in content.splitlines())
        findings.extend(scan_secrets(rel, bounded_content, cfg))
        suffix = file_path.suffix.lower()
        if suffix == ".py":
            findings.extend(scan_python_source(rel, content, cfg))
        elif suffix in JSTS_SUFFIXES:
            findings.extend(scan_jsts_source(rel, bounded_content, cfg))

    findings.sort(key=lambda f: (-f.severity.rank, f.file_path, f.line, f.rule_id))
    return findings, len(files)


def _write_github_output(findings_count: int, exit_code: int) -> None:
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if not gh_out:
        return
    try:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write(f"findings_count={findings_count}\n")
            fh.write(f"exit_code={exit_code}\n")
    except OSError:
        pass


def _cmd_scan(args: argparse.Namespace) -> int:
    target = Path(args.path).resolve()
    if not target.exists():
        print(f"Error: path not found: {args.path}", file=sys.stderr)
        return 2

    cfg = GuardConfig.load(target if target.is_dir() else target.parent)
    findings, count = scan_path(target, cfg)
    output = render_report(findings, count, args.format)

    if args.output:
        Path(args.output).write_text(output + "\n", encoding="utf-8")
    else:
        print(output)

    threshold = _parse_fail_on(args.fail_on)
    should_fail = any(f.severity.meets_threshold(threshold) for f in findings)
    exit_code = 1 if should_fail else 0
    _write_github_output(len(findings), exit_code)
    return exit_code


def _cmd_diff(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    cfg = GuardConfig.load(repo)
    try:
        diff_text = run_git_diff(repo, args.base, args.head)
    except (RuntimeError, ValueError) as exc:
        print(f"Error running git diff: {exc}", file=sys.stderr)
        return 2

    findings = parse_unified_diff(diff_text, cfg)
    output = render_report(
        findings, scanned_files=len({f.file_path for f in findings}), fmt=args.format
    )
    if args.output:
        Path(args.output).write_text(output + "\n", encoding="utf-8")
    else:
        print(output)

    threshold = _parse_fail_on(args.fail_on)
    return 1 if any(f.severity.meets_threshold(threshold) for f in findings) else 0


def _cmd_models() -> int:
    print("Model                     Provider    Tier       Input/1M   Output/1M  Blended/1M")
    print("-" * 82)
    for m in sorted(MODEL_CATALOG.values(), key=lambda x: (x.provider, x.blended_per_1m)):
        print(
            f"{m.name:<25} {m.provider:<11} {m.tier:<10} "
            f"${m.input_per_1m:<9.3f} ${m.output_per_1m:<9.3f} ${m.blended_per_1m:.4f}"
        )
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    dest = Path(args.path).resolve() / ".llm-cost-guard.json"
    if dest.exists() and not args.force:
        print(f"Config already exists: {dest} (use --force to overwrite)", file=sys.stderr)
        return 1
    template = {
        "ignore_dirs": [".git", "node_modules", ".venv", "dist", "build"],
        "ignore_files": [],
        "disabled_rules": [],
        "flag_flagship_models": True,
        "max_allowed_retries": 5,
    }
    dest.write_text(json.dumps(template, indent=2) + "\n", encoding="utf-8")
    print(f"Created {dest}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llm-cost-guard",
        description="Static analyzer for AI API key leaks and LLM cost/loop guardrails.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser(
        "scan", help="Scan a file or repository for secrets and LLM cost risks."
    )
    scan_p.add_argument(
        "path", nargs="?", default=".", help="Target file or directory (default: .)"
    )
    scan_p.add_argument(
        "--format",
        choices=("text", "json", "markdown", "sarif"),
        default="text",
        help="Output report format",
    )
    scan_p.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Minimum severity that returns exit code 1",
    )
    scan_p.add_argument("--output", "-o", help="Write report output to a file path")

    diff_p = sub.add_parser(
        "diff", help="Analyze git diff for model cost upgrades and new secrets."
    )
    diff_p.add_argument("--repo", default=".", help="Git repository path (default: .)")
    diff_p.add_argument("--base", default="origin/main", help="Base git ref (default: origin/main)")
    diff_p.add_argument("--head", default="HEAD", help="Head git ref (default: HEAD)")
    diff_p.add_argument(
        "--format",
        choices=("text", "json", "markdown", "sarif"),
        default="text",
        help="Output report format",
    )
    diff_p.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Minimum severity that returns exit code 1",
    )
    diff_p.add_argument("--output", "-o", help="Write report output to a file path")

    sub.add_parser("models", help="List built-in LLM model pricing tiers.")

    init_p = sub.add_parser("init", help="Create a .llm-cost-guard.json config file.")
    init_p.add_argument("path", nargs="?", default=".", help="Target directory")
    init_p.add_argument("--force", action="store_true", help="Overwrite existing config")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "diff":
        return _cmd_diff(args)
    if args.command == "models":
        return _cmd_models()
    if args.command == "init":
        return _cmd_init(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
