import json

from llm_cost_guard.reporters import render_report
from llm_cost_guard.rules import Finding, Severity


def test_reporters_render_valid_json_markdown_and_sarif() -> None:
    sample = [
        Finding(
            rule_id="LCG001",
            severity=Severity.CRITICAL,
            file_path="src\\app.py",
            line=12,
            message="Hardcoded key",
            suggestion="Use env vars",
        )
    ]

    parsed_json = json.loads(render_report(sample, 3, "json"))
    assert parsed_json["total_findings"] == 1
    assert parsed_json["counts_by_severity"]["critical"] == 1

    md = render_report(sample, 3, "markdown")
    assert "## LLM Cost Guard Report" in md
    assert "`LCG001`" in md

    sarif = json.loads(render_report(sample, 3, "sarif"))
    assert sarif["version"] == "2.1.0"
    loc = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "src/app.py"
