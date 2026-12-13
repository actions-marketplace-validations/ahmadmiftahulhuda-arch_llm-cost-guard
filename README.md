<p align="center">
  <img src="./assets/logo/logo.svg" alt="LLM Cost Guard" width="96" />
</p>

# LLM Cost Guard

[![CI](https://github.com/ahmadmiftahulhuda-arch/llm-cost-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/ahmadmiftahulhuda-arch/llm-cost-guard/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/llm-cost-guard-cli)](https://pypi.org/project/llm-cost-guard-cli/)
[![Release](https://img.shields.io/github/v/release/ahmadmiftahulhuda-arch/llm-cost-guard)](https://github.com/ahmadmiftahulhuda-arch/llm-cost-guard/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

**Zero-dependency static analyzer, CLI, and GitHub Action to catch leaked AI API keys, runaway LLM loops, missing token/timeout caps, and unexpected model cost spikes before they hit production.**

![LLM Cost Guard Terminal Demo](./assets/demo-terminal.svg)

## Why This Exists

AI coding tools make it easy to ship LLM features fast, which also makes it easy to accidentally ship:
- Hardcoded AI keys (`sk-proj-...`, `sk-ant-...`, `AIza...`, `gsk_...`, `hf_...`)
- LLM calls inside unbounded `for` / `while` loops or `.map()` iterations
- Completion calls without `max_tokens` / `max_output_tokens` or request `timeout`
- Silent PR changes that swap a budget model (`gpt-4o-mini`, `gemini-2.5-flash`) for a flagship model (`claude-opus-4`, `o3-pro`) at 10x-50x the token cost

`llm-cost-guard` runs offline in milliseconds with **zero external runtime dependencies**, using Python's built-in `ast` for Python code and structured scanning for JavaScript/TypeScript and config files.

---

## Quickstart

### 1. Install or Run Instantly

```bash
# Run zero-install with uvx from PyPI
uvx --from llm-cost-guard-cli llm-cost-guard scan .

# Or install globally with pipx / pip
pipx install llm-cost-guard-cli
pip install llm-cost-guard-cli

# Or directly from GitHub source:
pip install -e .
```

### 2. Scan a Repository or File

```bash
llm-cost-guard scan .
llm-cost-guard scan examples/ --format markdown --fail-on high
llm-cost-guard scan . --format sarif --output results.sarif
```

### 3. Check a PR Git Diff for Model Cost Upgrades

```bash
llm-cost-guard diff --base origin/main --head HEAD --fail-on high
```

### 4. View Built-In Model Pricing Tiers

```bash
llm-cost-guard models
```

### 5. Generate a Config File

```bash
llm-cost-guard init
```

---

## Rules

| Rule ID | Severity | Description | Languages / Files |
|---|---|---|---|
| `LCG001` | `CRITICAL` | Hardcoded AI/LLM or developer API key (with entropy & placeholder filtering) | All text/code/config |
| `LCG002` | `HIGH` | LLM inference call inside an unbounded loop or array iteration | Python, JS/TS |
| `LCG003` | `MEDIUM` | Missing `max_tokens` / `max_output_tokens` / `maxTokens` limit | Python, JS/TS |
| `LCG004` | `MEDIUM` | LLM client initialized without explicit `timeout` / `AbortSignal` | Python, JS/TS |
| `LCG005` | `HIGH` | Uncapped `@retry` decorator or `max_retries > 5` | Python |
| `LCG006` | `HIGH` | Flagship model usage or PR diff upgrade from a budget tier | Python, JS/TS, Git Diff |

### Inline Suppression

Suppress a specific rule on a single line (or the next line) when intentional:

```python
MODEL = "claude-opus-4"  # lcg: ignore LCG006
```

---

## GitHub Action Usage

Add `.github/workflows/llm-cost-guard.yml` to any repository:

```yaml
name: LLM Cost Guard
on: [pull_request]

jobs:
  guard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: ahmadmiftahulhuda-arch/llm-cost-guard@v1
        with:
          path: "."
          fail-on: "high"
          format: "markdown"
          diff-base: "origin/main"
```

---

## Pre-commit Hook Usage

Add this to `.pre-commit-config.yaml` in any project:

```yaml
repos:
  - repo: https://github.com/ahmadmiftahulhuda-arch/llm-cost-guard
    rev: v1
    hooks:
      - id: llm-cost-guard
```

---

## Development & Testing

```bash
pip install -e ".[dev]"
ruff check src tests
pytest -v
```

## License

MIT
