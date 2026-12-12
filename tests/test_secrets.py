from llm_cost_guard.config import GuardConfig
from llm_cost_guard.scanners.secrets import redact_secret, scan_secrets


def test_detects_synthetic_openai_and_gemini_keys() -> None:
    cfg = GuardConfig()
    code = (
        'OPENAI_KEY = "sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"\n'
        'GEMINI_KEY = "AIzaSyD4k9LmN2pQ8rT1vW6xZ0bC3eF7gH5jK9m"\n'
    )
    findings = scan_secrets("app.py", code, cfg)
    assert len(findings) == 2
    assert all(f.rule_id == "LCG001" for f in findings)
    # Secrets must be masked in messages
    assert "M3n4O5p6Q7r8" not in findings[0].message


def test_ignores_placeholders_and_low_entropy_tokens() -> None:
    cfg = GuardConfig()
    code = (
        'OPENAI_API_KEY = "sk-proj-your_api_key_placeholder_here_12345"\n'
        'DUMMY_KEY = "sk-0000000000000000000000000000000000"\n'
        'TEST_KEY = "sk-proj-test_key_abcdefghijklmnopqrst"\n'
    )
    findings = scan_secrets(".env.example", code, cfg)
    assert findings == []


def test_respects_inline_suppression_comment() -> None:
    cfg = GuardConfig()
    code = 'API_KEY = "sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"  # lcg: ignore LCG001\n'
    findings = scan_secrets("fixture.py", code, cfg)
    assert findings == []


def test_redact_secret_masks_middle() -> None:
    assert redact_secret("sk-proj-1234567890abcdef") == "sk-pro...cdef"
    assert redact_secret("short") == "***"
