// Intentional vulnerable example for demonstrating llm-cost-guard detections.
import OpenAI from "openai";

// LCG004: Missing timeout
const client = new OpenAI({
  apiKey: process.env.OPENAI_API_KEY,
});

export async function summarizeItems(items: string[]) {
  const results = [];
  for (const item of items) {
    // LCG002 (loop), LCG003 (missing max_tokens), LCG006 (flagship model)
    const res = await client.chat.completions.create({
      model: "o3-pro",
      messages: [{ role: "user", content: item }],
    });
    results.push(res.choices[0]?.message?.content ?? "");
  }
  return results;
}
