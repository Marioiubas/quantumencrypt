# Post-quantum migration progress: ai-service

Comparison of the AegisQ scan of **ai-service** (2026-01-01T00:00:00Z) with the scan of **ai-service** (2026-01-01T00:00:00Z).

## Estate

| | Before | After | Change |
|---|---:|---:|---:|
| Need action | 0 | 0 | +0 |
| critical | 0 | 0 | +0 |
| high | 0 | 0 | +0 |
| medium | 0 | 0 | +0 |
| low | 0 | 0 | +0 |
| Post-quantum or hybrid | 0 | 0 | +0 |
| Suppressed | 0 | 0 | +0 |

## AI assets (experimental, UNREVIEWED)

AI assets are compared by path, rule, kind, provider and name, apart from the cryptographic findings, and never count towards `--fail-on-new`. *Resolved* means not detected by static analysis in the newer scan, not that the AI use is gone. Approval against a policy's approved lists is not recorded in a report, so it is not compared here.

| Change | Count |
|---|---:|
| new | 2 |
| changed | 2 |
| unsuppressed | 1 |
| suppressed | 1 |
| resolved | 1 |
| unchanged | 2 |

| Change | Asset | Location | Detail |
|---|---|---|---|
| new | AI credential ANTHROPIC\_API\_KEY | `.env:2` |  |
| new | agent framework langchain | `requirements.txt:8` |  |
| changed | MCP server github | `.mcp.json:3` | pinned |
| changed | AI SDK OpenAI | `app/client.py:12` | route gateway → default-provider, endpoint |
| unsuppressed | AI model name gpt-4o | `app/models.py:5` |  |
| suppressed | AI endpoint api.anthropic.com | `config/app.yaml:2` | suppressed: approved by the AI review board |
| resolved | vector database pinecone | `requirements.txt:4` |  |

## How to read this

- Findings are matched by path, detector, asset, algorithm and usage, not by line number, so moved code is not reported as changed. A renamed file appears as one resolved and one new finding.
- *Unchanged* means that the file still has as many uses of the algorithm for the same purpose. Where one weak use was replaced by another one, the finding is unchanged as well, and `--fail-on-new` does not fail.
- *Resolved* means not detected by static analysis in the newer scan. It is evidence of progress, not proof that the cryptography is gone from production.
- Priorities are as assessed by each scan's own policy; `before → after` is shown where a priority or a status changed.
