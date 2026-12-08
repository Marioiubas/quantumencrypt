// Synthetic negatives for the AI corpus (tests/corpus/README.md, "AI corpus").
// Calls to api.openai.com and api.anthropic.com go through the gateway below.

export const BUILD_HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
export const TRACE_ID = "0af7651916cd43dd8448eb211c80319c";
export const DOCS = "https://docs.anthropic.com/en/api/getting-started";
export const GATEWAY = "https://ai-gateway.internal.example/v1";
export const TAGLINE = "Answers drafted with large language models";

/** Model names in prose: claude-opus, gpt-4o-mini and gemini-2.0-flash. */
export function describe(): string {
  return TAGLINE;
}

// Placeholder: reported at low confidence by design, so labelled optional.
export const apiKeyPlaceholder = "sk-ant-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
