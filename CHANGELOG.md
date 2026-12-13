# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-13

### Changed
- Published package on PyPI under `llm-cost-guard-cli` (`pip install llm-cost-guard-cli`), keeping CLI command `llm-cost-guard`.
- Added PyPI badge and updated installation instructions in `README.md`.

## [0.1.0] - 2026-12-13

### Added
- Zero-dependency static analyzer CLI (`scan`, `diff`, `models`, `init`) in Python 3.10+.
- `LCG001`: Hardcoded AI/LLM & developer key detector with Shannon entropy, placeholder filtering, and redaction.
- `LCG002`-`LCG006`: Python AST & JS/TS scanners for unbounded LLM loops, missing `max_tokens`/`timeout`, uncapped retries, and flagship model usage.
- Git diff analyzer (`llm-cost-guard diff`) to detect PR model-tier cost upgrades and newly added secrets.
- Output formatters: terminal text, JSON, GitHub PR Markdown, and SARIF v2.1.0.
- Composite GitHub Action (`action.yml`) and pre-commit hook (`.pre-commit-hooks.yaml`).
