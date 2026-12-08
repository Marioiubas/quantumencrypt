# AI configuration fixture

Synthetic files for the credential, endpoint, model and MCP rules of AI
discovery (`aegisq scan --ai`, experimental, UNREVIEWED; docs/design/aibom.md
AI-03, AI-04 and AI-05).

Nothing here is real: no key, token or account appears in these files. Every
credential-shaped value is an obvious placeholder (`your-...-here`,
`xxxx...`), so the credential rules report it at low confidence; the tests
that need key-shaped values build them at run time in a temporary directory
and check that no part of them reaches any output format.

| File | Exercises |
|---|---|
| `.env` | `.env` parsing: a placeholder AI key, a reference, a base URL |
| `.mcp.json` | MCP servers over `npx -y` (unpinned), `uvx` (pinned), `docker run` and remote HTTP; an inline placeholder token in `env`; a header given by reference |
| `.vscode/mcp.json` | VS Code's JSON with comments and trailing commas |
| `config/settings.yaml` | Endpoints and a model identifier in configuration; a commented-out endpoint (negative) |
| `src/app.py` | An SDK client with a base URL and a model in string literals; a URL in a comment (negative); a placeholder key |
| `src/server.ts` | The same for TypeScript; an unknown host (negative) |
