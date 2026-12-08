// Synthetic: an Anthropic client routed through a local proxy in development.
import Anthropic from "@anthropic-ai/sdk";

// Production goes to https://api.mistral.ai through the gateway.
const client = new Anthropic({ baseURL: "https://api.anthropic.com" });
const local = "http://localhost:11434/api/chat";
const other = "https://status.example.com/api.openai.com";

export async function ask(q: string) {
  return client.messages.create({ model: "claude-sonnet-4-5", max_tokens: 256, messages: [{ role: "user", content: q }] });
}
