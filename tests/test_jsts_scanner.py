from llm_cost_guard.config import GuardConfig
from llm_cost_guard.scanners.jsts_scanner import scan_jsts_source


def test_jsts_detects_loop_missing_max_tokens_and_flagship() -> None:
    code = """
import OpenAI from "openai";
const client = new OpenAI({});

export async function run(items: string[]) {
  for (const item of items) {
    await client.chat.completions.create({
      model: "o3-pro",
      messages: [{ role: "user", content: item }],
    });
  }
}
"""
    findings = scan_jsts_source("agent.ts", code, GuardConfig())
    rule_ids = {f.rule_id for f in findings}
    assert {"LCG002", "LCG003", "LCG004", "LCG006"}.issubset(rule_ids)


def test_jsts_safe_call_has_zero_findings() -> None:
    code = """
import OpenAI from "openai";
const client = new OpenAI({ timeout: 20000 });

export async function ask(prompt: string) {
  return client.chat.completions.create({
    model: "gpt-4o-mini",
    max_tokens: 256,
    messages: [{ role: "user", content: prompt }],
  });
}
"""
    findings = scan_jsts_source("safe.ts", code, GuardConfig())
    assert findings == []
