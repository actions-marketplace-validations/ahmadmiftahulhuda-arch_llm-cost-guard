from llm_cost_guard.config import GuardConfig
from llm_cost_guard.scanners.python_ast import scan_python_source


def test_detects_loop_missing_max_tokens_timeout_and_flagship_model() -> None:
    code = """
from openai import OpenAI
client = OpenAI(max_retries=10)

def run(items):
    for item in items:
        client.chat.completions.create(
            model="claude-opus-4",
            messages=[{"role": "user", "content": item}],
        )
"""
    findings = scan_python_source("worker.py", code, GuardConfig())
    rule_ids = {f.rule_id for f in findings}
    assert {"LCG002", "LCG003", "LCG004", "LCG005", "LCG006"}.issubset(rule_ids)


def test_safe_bounded_python_call_passes() -> None:
    code = """
from openai import OpenAI
client = OpenAI(timeout=30.0, max_retries=2)

def summarize(text: str):
    return client.chat.completions.create(
        model="gpt-4o-mini",
        max_tokens=300,
        messages=[{"role": "user", "content": text}],
    )
"""
    findings = scan_python_source("safe.py", code, GuardConfig())
    assert findings == []


def test_detects_uncapped_retry_decorator() -> None:
    code = """
from tenacity import retry

@retry()
def call_ai(client, prompt):
    return client.chat.completions.create(model="gpt-4o-mini", max_tokens=100, messages=[])
"""
    findings = scan_python_source("retry.py", code, GuardConfig())
    assert any(f.rule_id == "LCG005" for f in findings)
