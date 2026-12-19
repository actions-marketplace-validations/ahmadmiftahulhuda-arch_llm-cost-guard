"""Command-line interface for llm-cost-guard."""

from __future__ import annotations

import argparse
import difflib
import json
import os
import shlex
import sys
from pathlib import Path

from . import __version__
from .config import GuardConfig, iter_target_files
from .diff_analyzer import detect_default_base_ref, parse_unified_diff, run_git_diff
from .models import MODEL_CATALOG
from .reporters import render_report
from .rules import Finding, Severity
from .scanners import scan_jsts_source, scan_python_source, scan_secrets
from .ui import (
    BOLD,
    CYAN,
    DIM,
    GREEN,
    ORANGE,
    YELLOW,
    paint,
    render_banner,
    render_models_table,
    supports_color,
)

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
    use_color = False if args.output else supports_color()
    output = render_report(findings, count, args.format, color=use_color)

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
    base = args.base if args.base is not None else detect_default_base_ref(repo)
    try:
        diff_text = run_git_diff(repo, base, args.head)
    except (RuntimeError, ValueError) as exc:
        print(f"Error running git diff: {exc}", file=sys.stderr)
        return 2

    findings = parse_unified_diff(diff_text, cfg)
    use_color = False if args.output else supports_color()
    output = render_report(
        findings,
        scanned_files=len({f.file_path for f in findings}),
        fmt=args.format,
        color=use_color,
    )
    if args.output:
        Path(args.output).write_text(output + "\n", encoding="utf-8")
    else:
        print(output)

    threshold = _parse_fail_on(args.fail_on)
    return 1 if any(f.severity.meets_threshold(threshold) for f in findings) else 0


def _cmd_models() -> int:
    models = sorted(MODEL_CATALOG.values(), key=lambda x: (x.provider, x.blended_per_1m))
    print(render_models_table(models, color=supports_color()))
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


_WORKFLOW_TEMPLATE = """name: LLM Cost Guard

on:
  pull_request:
    branches: [main]
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v7.0.1
        with:
          persist-credentials: false
          fetch-depth: 0
      - uses: ahmadmiftahulhuda-arch/llm-cost-guard@v1
        with:
          path: "."
          fail-on: "high"
          format: "markdown"
"""


def _cmd_doctor(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    if not root.exists():
        print(f"Error: path not found: {args.path}", file=sys.stderr)
        return 2

    color = supports_color()
    ok_mark = paint("[OK]", BOLD, GREEN, color=color)
    warn_mark = paint("[--]", BOLD, YELLOW, color=color)

    cfg = GuardConfig.load(root)
    files = iter_target_files(root, cfg)
    cfg_file = root / ".llm-cost-guard.json"
    is_git = (root / ".git").exists()
    workflows_dir = root / ".github" / "workflows"
    has_ci = workflows_dir.is_dir() and any(
        "llm-cost-guard" in p.read_text(encoding="utf-8", errors="ignore")
        for p in workflows_dir.glob("*.y*ml")
    )

    print(render_banner(__version__, f"Doctor: {root}", color=color))
    print(f"  {ok_mark} Scannable files : {len(files)} file(s)")
    if is_git:
        base_ref = detect_default_base_ref(root)
        print(f"  {ok_mark} Git repository  : detected (default diff base: {base_ref})")
    else:
        print(f"  {warn_mark} Git repository  : not detected")

    if cfg_file.is_file():
        print(f"  {ok_mark} Config file     : {cfg_file.name}")
    else:
        print(f"  {warn_mark} Config file     : missing (run 'lcg init' or 'lcg doctor --setup')")

    if has_ci:
        print(f"  {ok_mark} GitHub Action   : configured in .github/workflows/")
    else:
        print(f"  {warn_mark} GitHub Action   : not found (use 'lcg doctor --setup' to add)")

    if args.setup:
        if not cfg_file.exists():
            _cmd_init(argparse.Namespace(path=str(root), force=False))
        if not has_ci:
            workflows_dir.mkdir(parents=True, exist_ok=True)
            wf_path = workflows_dir / "llm-cost-guard.yml"
            wf_path.write_text(_WORKFLOW_TEMPLATE, encoding="utf-8")
            print(f"Created {wf_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="llm-cost-guard",
        description="Static analyzer for AI API key leaks and LLM cost/loop guardrails.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=False)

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
    diff_p.add_argument(
        "--base",
        default=None,
        help="Base git ref (auto-detects origin/main, origin/master, main, master, HEAD~1)",
    )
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

    doc_p = sub.add_parser(
        "doctor", help="Check repository setup and optionally scaffold config/CI."
    )
    doc_p.add_argument("path", nargs="?", default=".", help="Target directory (default: .)")
    doc_p.add_argument(
        "--setup",
        action="store_true",
        help="Create missing .llm-cost-guard.json and .github/workflows/llm-cost-guard.yml",
    )

    return parser


def _dispatch(args: argparse.Namespace) -> int:
    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "diff":
        return _cmd_diff(args)
    if args.command == "models":
        return _cmd_models()
    if args.command == "init":
        return _cmd_init(args)
    if args.command == "doctor":
        return _cmd_doctor(args)
    return 2


def _print_interactive_menu(color: bool) -> None:
    items = [
        ("1", "/scan .", "Scan current directory"),
        ("2", "/scan <path>", "Scan a specific file or directory"),
        ("3", "/diff", "Analyze git diff (auto-detect base)"),
        ("4", "/models", "View LLM model pricing table"),
        ("5", "/init", "Create .llm-cost-guard.json config"),
        ("6", "/doctor", "Check repo & CI workflow readiness"),
    ]
    print()
    for key, cmd, desc in items:
        k = paint(f"[{key}]", BOLD, ORANGE, color=color)
        c = paint(f"{cmd:<14}", CYAN, color=color)
        d = paint(desc, DIM, color=color)
        print(f"  {k} {c} {d}")
    hint = 'Type 1-6, /command (e.g. "/scan examples"), "/clear", "/help", or "/exit".'
    print(f"\n  {paint(hint, DIM, color=color)}\n")


_KNOWN_COMMANDS = ("scan", "diff", "models", "init", "doctor", "clear", "help", "exit")


def _interactive_shell(parser: argparse.ArgumentParser) -> int:
    color = supports_color()
    print(render_banner(__version__, f"Workspace: {Path.cwd()}", color=color))
    _print_interactive_menu(color)
    prompt = f"{paint('lcg', BOLD, ORANGE, color=color)} {paint('>', DIM, color=color)} "

    while True:
        try:
            raw = input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if not raw:
            continue
        lowered = raw.lower()
        if lowered in {"exit", "quit", "q", "/exit", "/quit", "/q"}:
            return 0
        if lowered in {"help", "?", "/help"}:
            _print_interactive_menu(color)
            continue
        if lowered in {"clear", "cls", "/clear"}:
            if color:
                print("\x1b[2J\x1b[H", end="")
            print(render_banner(__version__, f"Workspace: {Path.cwd()}", color=color))
            continue

        tokens: list[str]
        if raw == "1":
            tokens = ["scan", "."]
        elif raw == "2":
            try:
                target = input("  Path to scan [.]: ").strip() or "."
            except (EOFError, KeyboardInterrupt):
                print()
                return 0
            tokens = ["scan", target]
        elif raw == "3":
            try:
                base = input("  Base git ref [auto]: ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                return 0
            tokens = ["diff", "--base", base] if base else ["diff"]
        elif raw == "4":
            tokens = ["models"]
        elif raw == "5":
            tokens = ["init"]
        elif raw == "6":
            tokens = ["doctor"]
        else:
            try:
                tokens = shlex.split(raw)
            except ValueError as exc:
                print(f"Parse error: {exc}", file=sys.stderr)
                continue
            if tokens and tokens[0].startswith("/"):
                tokens[0] = tokens[0][1:]
            if tokens and tokens[0] not in _KNOWN_COMMANDS and not tokens[0].startswith("-"):
                matches = difflib.get_close_matches(tokens[0], _KNOWN_COMMANDS, n=2)
                hint = f" Did you mean: {', '.join('/' + m for m in matches)}?" if matches else ""
                print(f"Unknown command: {tokens[0]}.{hint}", file=sys.stderr)
                continue

        try:
            args = parser.parse_args(tokens)
        except SystemExit:
            continue
        if args.command is None:
            _print_interactive_menu(color)
            continue
        _dispatch(args)
        print()


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        if argv is None and sys.stdin.isatty() and sys.stdout.isatty():
            return _interactive_shell(parser)
        parser.print_help(sys.stderr)
        return 2
    return _dispatch(args)


if __name__ == "__main__":
    raise SystemExit(main())
