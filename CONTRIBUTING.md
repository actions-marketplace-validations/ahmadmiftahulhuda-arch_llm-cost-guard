# Contributing to LLM Cost Guard

Contributions are welcome. Keep runtime dependencies at zero (Python standard library only).

## Local Setup

```bash
git clone https://github.com/ahmadmiftahulhuda-arch/llm-cost-guard.git
cd llm-cost-guard
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Checks Before Opening a PR

```bash
ruff check src tests
pytest -v
llm-cost-guard scan src --fail-on medium
```

## Adding a Rule or Model Pricing Entry

1. Add model pricing entries in `src/llm_cost_guard/models.py`.
2. Add rule specs in `src/llm_cost_guard/rules.py` and scanner logic under `src/llm_cost_guard/scanners/`.
3. Add unit tests in `tests/` covering both positive detections and false-positive guards.
