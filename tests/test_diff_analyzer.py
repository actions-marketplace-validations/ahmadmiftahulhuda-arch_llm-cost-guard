from llm_cost_guard.config import GuardConfig
from llm_cost_guard.diff_analyzer import parse_unified_diff


def test_diff_detects_model_cost_upgrade_and_new_secret() -> None:
    diff = """diff --git a/app.py b/app.py
index 1111111..2222222 100644
--- a/app.py
+++ b/app.py
@@ -10,4 +10,5 @@
-MODEL = "gpt-4o-mini"
+MODEL = "claude-opus-4"
+API_KEY = "sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
"""
    findings = parse_unified_diff(diff, GuardConfig())
    rule_ids = {f.rule_id for f in findings}
    assert "LCG001" in rule_ids
    assert "LCG006" in rule_ids
    upgrade = next(f for f in findings if f.rule_id == "LCG006")
    assert upgrade.metadata is not None
    assert upgrade.metadata["multiplier"] > 50


def test_diff_ignores_downgrade_to_cheaper_model() -> None:
    diff = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1,2 +1,2 @@
-MODEL = "gpt-4o"
+MODEL = "gpt-4o-mini"
"""
    findings = parse_unified_diff(diff, GuardConfig())
    assert findings == []
