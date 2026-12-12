"""Intentional vulnerable example for demonstrating llm-cost-guard detections."""

from openai import OpenAI

# LCG001: Hardcoded API key (synthetic example pattern)
OPENAI_API_KEY = "sk-proj-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"

# LCG004 & LCG005: Missing timeout and excessive max_retries
client = OpenAI(api_key=OPENAI_API_KEY, max_retries=12)


def process_documents(docs: list[str]) -> list[str]:
    outputs: list[str] = []
    for doc in docs:
        # LCG002 (loop), LCG003 (missing max_tokens), LCG006 (flagship model)
        resp = client.chat.completions.create(
            model="claude-opus-4",
            messages=[{"role": "user", "content": doc}],
        )
        outputs.append(resp.choices[0].message.content or "")
    return outputs
