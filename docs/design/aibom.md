# Design: AI and shadow-AI discovery (AIBOM) in aegisq-discovery

Status: **UNREVIEWED design proposal (P0a)**. Nothing here is built. Date: 2026-12-08. This document changes no code, schema or existing document. It is written for the owner and for the independent human reviewers of the P0a threat-model and architecture review. Every cryptographic construction is marked **G-CRYPTO (proposal, not approved)**; every security-sensitive parser or enforcement path is marked **G-SEC** ([REVIEW_GATES.md](../REVIEW_GATES.md)).

Related designs in the same round: [privacy-architecture.md](privacy-architecture.md) (the one-spine map), [data-policy.md](data-policy.md) (destinations, flows, `policy test`), [pseudonymization-dlp.md](pseudonymization-dlp.md) and [vault-and-ledger.md](vault-and-ledger.md).

## 1. Purpose, scope and limits

AegisQ 1.0 inventories cryptography. This design adds an inventory of AI use to the same scan: which AI SDKs, agent frameworks, vector databases, MCP servers, AI endpoints, model names and AI provider credentials a codebase contains. The result is an AIBOM, and with the CBOM it forms one asset graph.

It serves three goals of the wider programme:

1. **Visibility.** Find AI use that nobody approved ("shadow AI").
2. **Bypass detection.** Find code that would talk to an AI provider directly instead of through the gateway (lead note 1).
3. **Credential hygiene.** Find provider keys held by workloads or committed to repositories, which the credential-brokering model forbids (lead note 2).

It is the part of the programme that can be built soonest. It needs no cryptography and no network access. Its gates are G0 (rules that only find names) and G-SEC (new parsers of untrusted input).

### 1.1 Invariants carried over unchanged

| Invariant | Source | How AIBOM keeps it |
|---|---|---|
| `scan` makes no network access | STABILITY.md, T8 | No endpoint is contacted, no registry or MCP server manifest is fetched, no host is resolved |
| The scanner never executes project code | T7 | An MCP `command` is recorded, never run; `npx`/`uvx` package names are never resolved |
| No secret values in output | T1, T2 | Credential findings record provider, pattern ID and location only; never the value, a prefix, a suffix, a length or a hash (section 3.4) |
| Suppressed findings stay visible | T11 | Applies to AI assets too |
| Output files are 0600, never through a symlink | T20 | Same writer for every new output |

### 1.2 What AIBOM cannot do

- **It cannot show the absence of AI use.** A clean AIBOM means "none of these rules matched these files". URLs built at run time, keys in a secret store, binaries without source, browser use of AI products and AI features inside SaaS tools are invisible to it. Reports MUST say so, as they do for cryptography today (T9).
- **It cannot prevent bypass.** It is static detection. Prevention needs network controls outside AegisQ: egress NetworkPolicy or an egress gateway, cloud egress firewalls, DNS policy, and no provider credentials on workloads (privacy-architecture.md). AIBOM is one detection layer next to flow logs and gateway metrics.
- **It cannot verify anything about a provider.** It attributes a host to a provider by name only. It never records or implies zero data retention, region or training terms (lead note 5).
- **Findings are heuristic.** Precision and recall are measured (section 8). A policy gate on AIBOM findings is a CI hygiene control, never the only bypass control (lead note 4).

## 2. What to detect

Seven asset kinds. Every rule is data in a table with a stable rule ID, a source link where the name comes from, and a positive, negative and fixture test (PLAN_1.0 "Tests first").

| Kind | Where | Examples (names to confirm against each registry when the table is written) | Default confidence |
|---|---|---|---|
| `ai-sdk` | Manifests; call sites | PyPI `openai`, `anthropic`, `google-genai`, `mistralai`, `cohere`, `litellm`, `ollama`; npm `openai`, `@anthropic-ai/sdk`, `@google/genai`; Go `github.com/openai/openai-go`, `github.com/anthropics/anthropic-sdk-go`, `github.com/sashabaranov/go-openai`; Maven `com.openai:openai-java`; NuGet `OpenAI`, `Azure.AI.OpenAI`; crates `async-openai`. Cloud model SDKs and clients that call a cloud-hosted model service with the workload's cloud identity and no API key (for example the AWS Bedrock runtime client, the Google Vertex AI SDK, Azure AI inference clients; package and client names to confirm). These are the static signal for cloud-IAM bypass (threat rows P2, G1) | High (manifest), Medium (call site) |
| `agent-framework` | Manifests; imports | `langchain` and `@langchain/*`, `langgraph`, `llama-index`, `crewai`, AutoGen packages, `semantic-kernel` / `Microsoft.SemanticKernel`, `dev.langchain4j:*`, `org.springframework.ai:*`, `github.com/tmc/langchaingo`; npm `ai` (Vercel AI SDK; the bare name `ai` is ambiguous, so Medium) | High / Medium |
| `vector-db` | Manifests; call sites; config | Pinecone, Weaviate, Qdrant, Chroma, Milvus, LanceDB clients; `pgvector`; FAISS (local library) | High (manifest) |
| `mcp-server` | MCP configuration files | `.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `claude_desktop_config.json`, other IDE files listed in the rule table (file names and key layouts to confirm per client) | High |
| `ai-endpoint` | String literals in source; config files | `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `*.openai.azure.com`, `bedrock-runtime.<region>.amazonaws.com`, `api.mistral.ai`, local `localhost:11434` (Ollama default, to confirm) | High for exact hosts |
| `ai-model` | String literals; config | Model identifiers such as `gpt-4o`, `claude-…`, `gemini-…`, `mistral-…` by family prefix | Low by default; Medium next to an SDK call |
| `ai-credential` | Source, config, `.env` files | Provider key patterns and AI key variable names (section 2.4) | Per pattern |

Model artefact files (`*.gguf`, `*.safetensors`, `*.onnx`, pickled `*.pt`) are deferred to Wave 2 (section 10).

### 2.1 Manifests

`deps.rs` already reads `Cargo.toml`, `package.json`, `pyproject.toml`, `requirements*.txt`, `go.mod`, `pom.xml` and Gradle files. AI rules reuse these parsers with a second table of known packages. For `package.json`, the AI table places each dependency at its key inside its dependency section (W1-08e): the shared parser places it at the first line that holds the quoted name anywhere, which may be a `keywords` entry, the package's own `name` or a script. A package named only in `keywords` is not a dependency. The crypto table keeps the shared parser's line, so 1.x output does not change. Today `deps.rs` reads no NuGet manifest (`*.csproj`, `packages.lock.json`, `Directory.Packages.props`). Adding one is a new parser of untrusted input: **G-SEC**, fuzz target, threat-model row. It is not needed for the MVP.

AI SDK packages MUST NOT become `AssetKind::Library` findings (section 3.1).

### 2.2 Call sites through the existing syntax analysis

The tree-sitter layer (`ast/`) gives multi-line calls as one logical line, intra-file constant propagation, one level of wrappers, and the string/comment map. AI call-site rules reuse it for Python, Java, Go, TypeScript/TSX/JavaScript, C# and Rust:

- **Client construction**, for example `OpenAI(...)`, `Anthropic(...)`, `new OpenAIClient(...)`, `openai.NewClient(...)`. The rule records the provider and whether a base URL argument is present. A configuration value is not a client: async-openai's `OpenAIConfig::new()` and `AzureConfig::new()` give nothing, and `Client::new()` and `Client::with_config(..)` are the constructions, with the base URL read from an inline configuration's `.with_api_base(...)` (a configuration passed by name is `unresolved`). W1-08e added the clients of Gemini and Vertex AI (Python `genai.Client`, the Vertex AI `GenerativeModel` and `PredictionServiceClient`; JavaScript `GoogleGenAI`, `GoogleGenerativeAI`, `VertexAI`; Go `genai.NewClient`; Java `com.google.genai` `Client` and `VertexAI`; C# `Google.GenAI` `Client` and `PredictionServiceClient`), Ollama (Python `Client`/`AsyncClient`, JavaScript `Ollama`, Go `api.ClientFromEnvironment`/`api.NewClient`, C# `OllamaApiClient`, Rust `ollama_rs::Ollama`) and Cohere (Python `Client`/`ClientV2`, JavaScript `CohereClient`/`CohereClientV2`, Go `client.NewClient`, Java `Cohere.builder()`). A callee whose name alone is too common (`Client(`, `new Client(`, `client.NewClient(`, a bare Rust `Client::new`) counts only in a file that imports that SDK: for Python, the called name itself must be imported from the SDK's module (`from ollama import Client`); elsewhere the import must appear in the file (`use async_openai::{..., Client}`, `"github.com/ollama/ollama/api"`, `using Google.GenAI;`). In Rust a path through another crate (`reqwest::Client::new`) is never a match.
- **Base URL override.** When the constructor carries `base_url=`, `baseURL:`, `option.WithBaseURL(...)` or an equivalent, the resolved literal (through constant propagation) is classified as: the gateway (if it matches a host listed in policy, section 6), a known provider host, or other. As built (W1-08c): `gateway` when the host equals one of the exact hosts given with `scan --ai --ai-gateway-host HOST` or in the `[discovery.ai] approved_hosts` of the org or effective data policy named with `scan --ai --data-policy FILE`; `provider` when the host is a provider row of the endpoint table (section 2.3, loopback excluded), even when that host is also listed as approved, because code that names a provider host calls it directly; `other-host` otherwise. A host that only shares a suffix with an approved one is `other-host`, and an unresolved base URL is never `gateway`. A client with no override uses the SDK default, which is a direct provider call unless an environment variable redirects it. This is the main static bypass signal for drop-in gateway compatibility (lead note 8): "point BASE_URL at AegisQ" is checkable only where the base URL is visible in code or config.
- **Environment variable reads** of known names (`OPENAI_BASE_URL`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, and others in the table). The name is recorded; the variable is not read (the scanner never reads its own environment for this).

One change to the shared layer is needed. Today a rule match that starts inside a string literal or comment is discarded. Endpoint and model rules need the opposite: matches only inside string literals, never in comments. The `Analysis` must therefore tell strings from comments. That is an edit to `ast/mod.rs` and to each grammar's node lists, all gated paths: **G-SEC**, lead-owned scaffold (section 9, AI-00).

### 2.3 Endpoints and model names

Endpoint rules match URLs and bare hosts in string literals, in YAML/TOML/JSON/properties configuration, and in `.env` files. The recorded value is normalised before anything is stored (section 3.3). Matching is on an exact host list plus a few documented host patterns with a fixed suffix (for example `<name>.openai.azure.com`). Unknown hosts are not reported: AIBOM does not guess that an arbitrary URL is an AI service.

Model-name rules are noisy (`gpt-4` appears in prose, tests and changelogs). They report at Low confidence unless the literal is an argument of a recognised SDK call or sits under a `model` key in configuration. They are excluded from default policy gates.

### 2.4 AI provider credentials

Two kinds of signal:

1. **Value patterns**, recognised by a provider prefix and a length/alphabet shape. Candidate prefixes (each pattern to confirm against the provider's documentation before it ships): OpenAI `sk-` and `sk-proj-`, Anthropic `sk-ant-`, Hugging Face `hf_`, Groq `gsk_`, Replicate `r8_`. Google `AIza…` keys are generic Google API keys, not AI-specific, and are reported as `google-api-key` with Low confidence.
2. **Assignments to known variable names** (`OPENAI_API_KEY = "…"`) where the right-hand side is a non-empty literal that is not an obvious placeholder. A value that is only an environment variable name (upper-case letters and digits in `_`-separated parts, such as `OPENAI_API_KEY = "OPENAI_API_KEY"` or `AZURE_OPENAI_KEY = "AZURE_OPENAI_KEY"`) names where the key is read from and is not a credential (W1-08e). The placeholder test runs first, so a placeholder written as a name (`YOUR_OPENAI_KEY`) keeps its Low-confidence report.

What is recorded: provider, pattern ID, path, line, confidence, and whether the match looks like a placeholder (`sk-xxxx…`, `your-key-here`, all one repeated character). Nothing else. Section 3.4 gives the full rule.

Placeholder and test-fixture matches stay in the report at Low confidence. They are not dropped, because "it looks fake" is exactly what an attacker would write next to a real key.

### 2.5 MCP server configuration

MCP clients keep server lists in JSON. AIBOM recognises a file by name and by shape (a top-level `mcpServers` or `servers` object whose members have `command` or `url`). For each server it records:

| Field | Recorded | Never recorded |
|---|---|---|
| Server name (the object key) | Yes, after control-character stripping, at most 64 characters | |
| Transport | `stdio`, `http`, `sse` or `unknown` | |
| `command` | The program's base name only (`npx`, `uvx`, `docker`, `node`, a path's last segment), and only when it is a plain program name (`[A-Za-z0-9._+-]`, at most 64; W1-18a, PR-ai-discovery-1) | Full path beyond the base name; a command with embedded arguments or spaces entirely (a fixed note says so) |
| `args` | Only, for `npx`/`uvx`/`docker run`/`podman run`, the package or image name and whether a version or digest pin is present, when every flag before it is in that launcher's flag table and it matches no credential pattern (W1-18a, PR-ai-discovery-2, PR-outputs-3) | Every other argument: arguments often carry tokens, paths and connection strings. After a flag the table does not know (`podman run --creds user:pass`, `npx --//host/:_authToken …`), no package at all, with a fixed note: the flag may have taken a value |
| `env` | Variable **names** only, and a flag if a name matches a credential name in the table | Every value |
| `url` | Normalised as in section 3.3 | Query, fragment, userinfo, path |
| `headers` | Header **names** only, and a flag for `Authorization` or a credential-like name | Every value |

Derived notes: remote server over plain `http`; `npx -y` or `uvx` with an unpinned package (supply-chain exposure); a credential passed inline in `env` or `headers` (reported as an `ai-credential` finding at that location, value never read beyond the pattern test).

`.idea` is in `DEFAULT_EXCLUDED_DIRS`, so JetBrains MCP settings are read only with `--include-default-excluded`. Desktop-client files such as `claude_desktop_config.json` normally live in a user's home directory, not a repository. Scanning home directories is an endpoint-management use with its own privacy questions; see "Decisions for the owner". The owner decided (PLAN_2.0 W1-09) to read them on request only: `scan --ai --ai-user-configs` reads a fixed table of known per-user locations per system through this allow-list, reports them as `~/...`, does not follow symbolic links, and reads Claude Code's `~/.claude.json` for its MCP keys only (`ai/user_configs.rs`; threat row T44). Because no text rule reads those files, the parser itself reports the credentials in their `env` and `headers`.

## 3. Representation and compatibility

### 3.1 Options considered

| Option | Effect on 1.x consumers | Verdict |
|---|---|---|
| A. New `AssetKind` variant (`ai-sdk`, …) in `findings` | `AssetKind` is a closed `oneOf` in `aegisq-report.v1.schema.json`; a 1.0 validator rejects a 1.1 report, and a 1.0 `aegisq diff` or `policy check` cannot parse it (serde enum with an unknown tag). Not additive | Rejected for 1.x |
| B. Reuse `AssetKind::Library` / `Algorithm` | Validates, but pollutes the crypto inventory: AI SDKs would appear as cryptographic `library` components in the CBOM, count in summaries and priorities, match `asset = "library"` policy rules, and map to SARIF `AQ004` "unclassified-cryptography". Wrong meaning | Rejected |
| C. A separate optional top-level array `ai_assets` with its own type | The report schema allows unknown top-level properties; `findings`, summaries, priorities, CBOM, SARIF and every pinned fp1 stay byte-identical | **Chosen** |

Before AI-01 lands, a compatibility test MUST confirm that the 1.0.0 binary's `diff` and `policy check` accept a report with an extra top-level `ai_assets` key (no `deny_unknown_fields` on the report types was found when this was written; the test is what binds).

### 3.2 The `AiAsset` record

| Field | Type | Notes |
|---|---|---|
| `kind` | enum | The seven kinds of section 2. New kinds are added within 1.x; consumers MUST treat an unknown kind as opaque, and the schema documents that |
| `provider` | string, optional | From the rule table (`openai`, `anthropic`, …). A name, never a verified fact |
| `name` | string | Package, server, host or model identifier |
| `ecosystem`, `version`, `purl` | optional | For packages, as `LibraryInfo` does |
| `endpoint` | optional object | `scheme`, `host`, `port` only (section 3.3) |
| `route` | optional enum | For SDK clients: `default-provider`, `gateway`, `provider`, `other-host`, `unresolved` (`provider` added by W1-08c; a consumer MUST treat an unknown route as opaque) |
| `transport`, `pinned` | optional | MCP only |
| `location`, `detector`, `confidence`, `notes`, `suppressed` | as `Finding` | `notes` are fixed strings from the rule table, never text copied from the file |
| `evidence` | string | A fixed string per rule ID for **every** AI rule, never a source excerpt (for example `OpenAI SDK client constructed` or `AI endpoint host in string literal`). The host, package and model fields carry what a reviewer needs. Reason: a line such as `OpenAI(api_key="sk-...", base_url="https://...")` matches the SDK and endpoint rules as well as the credential rule, and `redact()` (T2) does not reliably mask keys split by `-` or `_` (section 3.4; threat rows P77, G28). Excerpts may be reconsidered after corpus measurement, and then only on lines where no credential pattern or key variable name matched |
| `fingerprint` | fp1 | Identity key: `path|detector|kind|provider|name`, then `#` and the occurrence index, as STABILITY.md defines fp1. No value-derived input |

Summary: an optional `ai_summary` object with counts per kind, provider and confidence. Text and Markdown reports gain an "AI assets" section with the limits of section 1.2 printed under it.

### 3.3 Endpoint normalisation

URLs come from untrusted files and often carry secrets (`?key=…`, `https://user:token@host`). Normalisation keeps scheme, lower-cased host and explicit port, and drops userinfo, path, query and fragment before any field is built. A host that fails to parse is not recorded; the finding keeps only the rule ID and location. The normaliser is a new parser of untrusted input: **G-SEC**, fuzz target `ai_endpoint_url`.

### 3.4 Credential findings: the no-value rule

T2 (`redact()`) is a heuristic: it masks runs of at least 24 alphanumeric/base64 characters that mix letters and digits. Provider keys contain `-` and `_`, which split runs, so a key could leave segments shorter than 24 characters unmasked. AIBOM therefore MUST NOT rely on `redact()` for credentials. It follows T1 instead: the credential detector never puts any part of the line into `evidence`, `notes`, `name`, warnings or error messages. `evidence` is a fixed string such as `OpenAI-style API key (value not recorded)`. The same fixed-string rule applies to every other AI rule (section 3.2), so a key on the same line as an SDK call or endpoint cannot reach the report through another rule's evidence.

The value is also not hashed, not truncated, not measured, and not compared with anything outside the line. A hash of a high-entropy key is not a privacy leak in itself, but it lets anyone holding a candidate key confirm it against a report, and it correlates one key across repositories. Any future proposal to record a keyed digest (for example to match findings against vault inventory) is **G-CRYPTO (proposal, not approved)** and out of scope here.

Suppression: an inline `aegisq:ignore` on a credential finding is ignored, as for private keys (a pull request must not be able to hide its own key). A protected policy file (pinned with `--policy-sha256`, code-owner reviewed) can waive a credential finding by path with a mandatory `until` date, for test fixtures. Owner decision: section 11. [privacy-architecture.md](privacy-architecture.md) section 2.1 states the same rule.

### 3.5 Opt-in in the first release

The first release puts AI discovery behind `aegisq scan --ai` (a new flag: minor change). Without it, every 1.0 output, golden file and reproducible build stays byte-identical, and nobody's SARIF dashboard fills with new alerts unannounced. Whether `--ai` becomes the default in a later minor is an owner decision. Making it default changes the content, not the schema, of `--json` and `--sarif` output for users who did not ask; the CHANGELOG must say so.

### 3.6 Other outputs

| Output | Change | Contract effect |
|---|---|---|
| Native JSON | `ai_assets`, `ai_summary` | Optional fields; schema regenerated and re-pinned (`AEGISQ_UPDATE_SCHEMAS=1`) |
| SARIF | New rules, proposed IDs `AQ101` `ai-sdk`, `AQ102` `ai-endpoint`, `AQ103` `mcp-server`, `AQ104` `vector-db`, `AQ105` `ai-credential`, `AQ106` `agent-framework`, `AQ107` `ai-model`; emitted only with `--ai`; same `partialFingerprints` key `aegisqFindingHash/v1` | Adding rules is minor; `golden_help/sarif.txt` extended, existing IDs unchanged |
| `aegisq diff` | New, resolved and suppressed AI assets by fp1; new optional `ai` object in diff JSON; `--fail-on-new` counts AI assets only with a new flag value (to decide) | Additive |
| CBOM (`--cbom`) | **Unchanged.** Stays crypto only | `cli_contract.rs` compat checks keep passing |
| AIBOM (`--aibom PATH`) | New CycloneDX file, section 4 | New flag |
| `scan --image`, archives | AI rules run on members as other rules do | Additive |

## 4. CycloneDX output

`--aibom PATH` writes a CycloneDX 1.6 JSON BOM, the version the CBOM already uses and whose schemas are vendored and SHA-256-pinned in `schemas/cyclonedx/`. It is validated offline by the same script as the CBOM (T21). If a later CycloneDX version adds AI-specific fields worth using, adopting it means vendoring and pinning its schema first (reference to confirm whether such a version exists and what it adds).

Proposed mapping (each CycloneDX field name below to confirm against the vendored 1.6 schema during AI-07; the schema validation test is what binds):

| AIBOM kind | CycloneDX element | Key fields |
|---|---|---|
| `ai-sdk`, `agent-framework`, `vector-db` (client library) | `components[]`, `type: "library"` | `name`, `version`, `purl`, properties `aegisq:ai.kind`, `aegisq:ai.provider`, and one `aegisq:ai.endpoint` (`scheme://host[:port]`) for each address the code gives the client (a component has no `endpoints`) |
| `ai-model` | `components[]`, `type: "machine-learning-model"` | `name` = model identifier only. No `modelCard`: AegisQ knows nothing about training data or evaluation and MUST NOT fill it with guesses |
| `ai-endpoint` | `services[]` | `name`, `provider.name` (attribution only), `endpoints` = normalised `scheme://host[:port]`, `x-trust-boundary: true` for external hosts (field name to confirm) |
| `mcp-server` with an endpoint, whatever its declared transport (a URL-only server without `type` included; W1-18a, PR-outputs-1) | `services[]` | As endpoints, plus properties `aegisq:mcp.transport` |
| `mcp-server` without an endpoint | `components[]`, `type: "application"` | `name`, properties `aegisq:mcp.command` (base name), `aegisq:mcp.package`, `aegisq:mcp.pinned` |
| `ai-credential` | No component. A property `aegisq:ai.credential` on the subject application, valued `provider:pattern@path:line` | Never `relatedCryptoMaterialProperties`, never any value |

Every element carries `aegisq:fingerprint`, `aegisq:detector` and `aegisq:confidence` properties, as CBOM components do. An MCP server's `bom-ref` names its endpoint and package or image (or command) as well as its name, and occurrences merge into one element only when every recorded field is equal, so a second server under a known server's name stays a separate element; refs are unique across components and services, and `dependsOn` lists each once (W1-18a, PR-outputs-1 and -2). `dependencies[]` links the subject application to each component and service, so a consumer can see that one repository uses an SDK, an endpoint and a vector database together. Data-flow classification (`services[].data`) is not filled: classification is the gateway's and the data policy's job, and a static guess would be read as a fact.

A combined BOM (crypto and AI in one file) is possible, since CycloneDX allows both component types in one document. It is not the default, because consumers of `--cbom` today expect crypto only. See section 11.

## 5. Combined crypto and AI inventory feed for IntelligenceOS

IntelligenceOS is the owner's separate product. This section defines an interface only and assumes nothing about its internals.

**Delivery.** `scan` writes files; it never pushes. Any upload is done by the operator's CI or another tool. This keeps the "no network access from `scan`" invariant.

**Formats offered**, in order of preference:

1. The native JSON report (`schema_version` "1"), which carries `findings` and `ai_assets` with fp1 fingerprints.
2. The CBOM and the AIBOM, for consumers that speak CycloneDX.
3. Proposed: an inventory feed, `aegisq scan --inventory-feed PATH`, as JSON Lines with its own published schema `aegisq-inventory.v1.schema.json`:

| Field | Meaning |
|---|---|
| `schema_version` | `"1"` |
| `record` | `crypto` or `ai` |
| `subject` | The scan subject: the name given with `--feed-subject` (for example `$GITHUB_REPOSITORY`), or else the scanned directory's or image's own name, which other repositories may share |
| `subject_explicit` | Whether `subject` was given with `--feed-subject`; when false, `subject` with `fingerprint` is not unique across repositories (W1-18a, PR-outputs-4; an added field, always written and optional in the schema so earlier lines stay valid; `schema_version` stays `"1"`) |
| `generated` | RFC 3339, from `SOURCE_DATE_EPOCH` when reproducible |
| `fingerprint` | fp1; with `subject`, the idempotency key for upserts |
| `kind` | Crypto asset type or AI kind |
| `name`, `provider`, `algorithm`, `status`, `usage` | As in the native report; crypto fields only on crypto records |
| `endpoint` | Normalised host and port, AI records only |
| `path`, `line` | Location |
| `confidence`, `suppressed`, `waived` | As in the native report and `policy check` |

No `evidence` field: the feed is for inventory and joins, not review, and leaving excerpts out reduces what a downstream store holds.

**Joins the feed enables.** An `ai-endpoint` host can be joined with `aegisq probe` findings for the same `host:port`, when the operator has put that endpoint on the probe allow-list, to show the TLS posture (for example whether a hybrid group was offered) of each AI endpoint the code uses. AIBOM never adds probe targets itself; the allow-list stays the only source of targets (T13).

**Sensitivity.** The feed and the AIBOM are a map of an organisation's AI use and of where credentials were found. They are sensitive like the CBOM (THREAT_MODEL "Assets"), written 0600, and should be stored with the same care.

## 6. Policy hooks

Two places, matching the two policy formats.

**Rule file `schema_version = 1` (today's `policy check`).** Additive keys:

| Key | Values |
|---|---|
| `match.asset` | Adds `ai-sdk`, `agent-framework`, `vector-db`, `mcp-server`, `ai-endpoint`, `ai-model`, `ai-credential` |
| `match.provider` | Globs over `provider` |
| `match.host` | Globs over the normalised endpoint host |
| `match.route` | `default-provider`, `gateway`, `provider`, `other-host`, `unresolved` |
| `match.approved` | `true`/`false`: whether the host or MCP server is in the file's `[ai]` approved list |
| `[ai] approved_hosts`, `approved_mcp_servers` | Exact hosts and exact server package names only. No wildcards or patterns of any kind: on multi-tenant provider domains such as `<name>.openai.azure.com`, a leading-label wildcard would approve any customer's resource, including one an attacker owns (threat rows P54, G20). Suffix patterns exist only in the detection rule table (section 2.3), never in approval. This matches data-policy.md, where destinations use exact hosts |

Old rule files keep loading with the same meaning. A new rule file given to an older binary fails with exit 2 (unknown keys), which fails closed.

Example rules:

```toml
schema_version = 1

[ai]
approved_hosts = ["ai-gateway.internal.example"]

[[rule]]
id = "ai.no-direct-provider"
description = "Production code reaches AI providers only through the gateway"
paths = ["src/**", "services/**"]
match = { asset = ["ai-endpoint"], approved = false }
severity = "high"

[[rule]]
id = "ai.sdk-must-use-gateway"
description = "AI SDK clients set a base URL that points at the gateway"
paths = ["src/**"]
match = { asset = ["ai-sdk"], route = ["default-provider", "provider", "other-host"] }
severity = "medium"

[[rule]]
id = "ai.mcp-approved-only"
description = "Only approved MCP servers in shared IDE configuration"
match = { asset = ["mcp-server"], approved = false }
severity = "medium"
```

**Built-in rule `aegisq.ai-credential`.** Like `aegisq.private-key`, every `ai-credential` finding is a violation (severity `high`) whenever `ai_assets` is present. It cannot be suppressed inline. Whether it can be waived by path with `until` is an owner decision (default: yes, `until` required, for test fixtures).

**Unified data-policy file (data-policy.md).** When that format exists, the approved endpoint set comes from the destination records: in a gateway deployment, code should name only the gateway, so the approved host list for code is the gateway's own hosts, not the providers'. A provider host in code is a bypass signal even when that provider is an approved destination. In that file the approved lists live under `[discovery.ai]` (`approved_hosts`, `approved_mcp_servers`, same exact-match rule) and AIBOM rules under `[[discovery.rule]]` with the same grammar as the v1 rule file ([data-policy.md](data-policy.md) section 10). The v1 rule file keys above remain valid in every 1.x release.

**`policy test`.** AIBOM fixtures (small trees and expected findings) can be replayed in CI with the same fixture mechanism (data-policy.md section 11), so a change to an approved list is tested before merge.

## 7. Bypass: what AIBOM contributes in each deployment pattern

| Deployment | What prevents bypass | What AIBOM adds | What AIBOM cannot see |
|---|---|---|---|
| Developer laptops, no gateway | Nothing technical | Inventory of SDKs, MCP configs, keys in repos | Everything run outside scanned repos |
| CI with AIBOM gate | Review discipline | Fails a pull request that adds a provider host, a default-route SDK client or a key | Runtime configuration, URLs from secret stores or env |
| Kubernetes with egress NetworkPolicy or egress gateway, gateway in path, no provider keys on workloads | Network controls and credential brokering | Detects code that would fail or that carries its own key; evidence that the network control is needed | Whether the network control is actually applied (cluster policy is out of scan scope) |
| Images (`scan --image`) | As above | Same rules over image layers, including `.env` and config baked into images | Values injected at deploy time |

The guarantee AIBOM gives is narrow: for the files scanned, these rules matched these locations. It never states that a system has no direct AI egress.

## 8. Measuring precision and recall

Following 06-05 (tests/corpus):

- **AI corpus.** Pin 8 to 12 permissively licensed public repositories by commit and tarball SHA-256: applications built on OpenAI and Anthropic SDKs in at least four languages, an agent framework application, a RAG application with a vector database, and repositories with MCP configuration. Fetched by `scripts/corpus.py`, refused on SHA mismatch (T30).
- **Labels** per kind (path, line, kind, provider) in `tests/corpus/labels/ai/*.toml`, written by a session that wrote none of the rules, with 20% held out and a human spot-check of 50 labels.
- **Credentials in the corpus.** If a pinned repository contains a real-looking key, the label records location and pattern ID only. No key value is ever written into the repository, its labels or CI logs.
- **Synthetic negatives** for credentials and endpoints: placeholders, documentation strings, high-entropy non-keys (hashes, UUIDs, base64 blobs), URLs in comments, model names in prose.
- **Metrics** per kind and language: precision and recall into `BASELINE.json`; CI fails on regression, with no absolute threshold at first. The owner may set floors later (section 11).
- **Canary test.** Fixture files carry fake keys and secret-bearing URLs, MCP `env` and `headers` values and `args` tokens with a unique marker. A test runs every output format (`--json`, `--sarif`, `--markdown`, text, `--cbom`, `--aibom`, `--inventory-feed`, `diff`, `policy check`) and fails if the marker or any 8-character substring of it appears, as 07-04 does for tfstate. The fixtures include lines that combine an SDK constructor, a base URL and a key in one call, in each supported language.

## 9. Workstreams

Proposed as a 1.x minor milestone (version to set by the owner), after the 1.0 human review. Same workflow as PLAN_1.0: tests first, at most two build agents, lead-only files, verify.sh at handback, one commit per workstream, threat-model row in the same commit as the feature.

Pairs: AI-00 alone; AI-01 alone; AI-02 + AI-05; AI-03 + AI-04; AI-06 + AI-07; AI-08 + AI-10; AI-09; AI-11.

### AI-00-scaffold (lead)

Module stubs `crates/aegisq-discovery/src/ai/{mod,deps,source,endpoints,mcp,credentials}.rs`, the `--ai`, `--aibom`, `--inventory-feed` clap entries (hidden until AI-08), fuzz `[[bin]]` stubs, and the `ast/mod.rs` change that tells strings from comments.
Gate: G-SEC (`ast/mod.rs` and grammar files are gated paths).
Acceptance: all existing tests, goldens, fp1 pins and the corpus baseline unchanged; a test shows a string-only rule matches in a string literal and not in a comment in each of the six grammars.

### AI-01-model

`AiAsset` type, `ai_assets` and `ai_summary` in the report, schema regeneration, fp1 identity key.
Owns: `ai/mod.rs`, schema files (with lead).
Acceptance: without `--ai`, every output is byte-identical to 1.0 for the simulated bank; the 1.0.0 binary's `diff` and `policy check` accept a report with `ai_assets` (test against the binary in `tests/compat/`); the schema drift test passes.

### AI-02-manifests

AI package table over existing manifest parsers.
Gate: G0. Acceptance: positive, negative and fixture per ecosystem; every table entry has a source link; no AI package appears in `findings` or the CBOM.

### AI-03-credentials

Credential patterns and variable-name assignments, including `.env` files.
Gate: G-SEC (secret handling; new file type). Acceptance: canary test of section 8 passes for every format; inline `aegisq:ignore` does not suppress; placeholder fixtures are Low confidence; a test asserts `evidence` equals the fixed string for every pattern; fuzz target `dotenv` runs 60 s clean.

### AI-04-endpoints

Endpoint and model-name rules over string literals and configuration; URL normaliser.
Gate: G-SEC (normaliser). Acceptance: userinfo, path, query and fragment never reach output (canary); a URL in a comment gives no finding with syntax analysis on; model names alone are Low; fuzz target `ai_endpoint_url` runs 60 s clean.

### AI-05-mcp

MCP configuration recognition and parsing with a typed `serde` visitor over an allow-list of fields, a 1 MiB file cap, a nesting cap and a server-count cap; every other field skipped unread, as `kms/cli_json.rs` does.
Gate: G-SEC. Acceptance: fixtures for each listed client layout; `env`/`headers` values and non-allow-listed `args` never appear in output (canary); unpinned `npx -y` and remote `http` notes; malformed JSON yields a warning, not a panic; fuzz target `mcp_config` runs 60 s clean.

### AI-06-callsites

Syntax-aware SDK client, base-URL and environment-variable rules for the six grammars.
Gate: G-SEC for any grammar-file change; G0 for rule tables. Acceptance: `route` resolves through a constant in each language; an unresolved base URL is `unresolved`, never `gateway`; wrappers one level deep work as for crypto rules.

### AI-07-aibom

CycloneDX AIBOM writer and validation in `scripts/validate_cbom.py` (or a sibling script).
Gate: G0. Acceptance: output validates against the vendored 1.6 schema offline; no `relatedCryptoMaterialProperties` anywhere; no `modelCard`; byte-identical with `--reproducible`.

### AI-08-outputs

Text, Markdown, SARIF rules, `diff` support, flags unhidden, CLI contract and help goldens.
Gate: G0. Acceptance: existing SARIF rule IDs and goldens unchanged; new rule IDs pinned; Markdown escaping covers server names and hosts (T3).

### AI-09-policy

Rule file keys of section 6, built-in `aegisq.ai-credential`.
Gate: G-SEC (`aegisq-policy` rule parser is a gated path). Acceptance: every 1.0 rule file in `tests/compat/` loads with the same result; a new-key file on the 1.0 binary exits 2; inline suppression cannot clear `aegisq.ai-credential`; fuzz target `policy_rules` extended.

### AI-10-corpus

AI corpus, labels, holdout, baseline, CI job (section 8).
Gate: G0, with the human spot-check recorded as pending in REVIEW_STATUS.md. Acceptance: removing one AI rule fails the regression gate; per-kind precision and recall printed.

### AI-11-feed

`--inventory-feed` writer and `aegisq-inventory.v1.schema.json`.
Gate: G0. Acceptance: one record per finding and AI asset; fp1 matches the native report; no evidence field; validated against its schema; byte-identical with `--reproducible`.

**Milestone exit.** CI green including fuzz and corpus jobs; threat-model rows of section 10 landed; ARCHITECTURE.md and SECURITY_ASSUMPTIONS.md updated by the lead with the limits of section 1.2; CHANGELOG entry stating that AI discovery is opt-in and heuristic.

## 10. Threat-model rows, MVP and deferred work

### 10.1 Proposed rows

These rows are carried as P-rows in [privacy-threat-model.md](privacy-threat-model.md) (AIBOM section, P74 onward) and take the next free T-number only when integrated into THREAT_MODEL.md in the same commit as the feature, so no two documents hand out the same T-number.

| Row | Threat | Mitigation |
|---|---|---|
| AI credential leak | A provider key, or part of one, reaches a report through evidence, notes, names, URLs (userinfo or query), MCP `env`/`headers`/`args`, warnings, errors, or a hash, including through the evidence of a non-credential rule on the same line | Fixed evidence strings for every AI rule; normalisation before field construction; allow-listed MCP fields; no hashing; canary test over every format, including lines that combine an SDK call, an endpoint and a key |
| Crafted AI config | A crafted MCP JSON, `.env`, YAML or URL exhausts memory or time or crashes a parser | Size, depth and count caps; typed visitors; linear-time `regex`; fuzz targets |
| Report injection | Server names, hosts or model ids carry control characters or Markdown | Same stripping and escaping as T3, applied to every new field |
| False assurance | A clean AIBOM is read as "no shadow AI" or "no bypass" | Limits printed under every AI section; SECURITY_ASSUMPTIONS entry; wording test |
| Self-hiding pull request | A PR hides its AI use or key with `aegisq:ignore`, path excludes, or by editing the rule file | Suppressed assets stay listed; credentials not suppressible inline; `--no-suppressions`; pin rule files with `--policy-sha256` (T10, T26) |
| Sensitive inventory | The AIBOM or feed reveals AI use and key locations to whoever reads it | 0600, no symlink (T20); no evidence in the feed; documented as sensitive |
| Execution or fetch | An MCP `command` or package name leads AegisQ to run or fetch something | Never executed, resolved or fetched (T7, T8); test with network blocked |

### 10.2 MVP for Wave 1

AI-00 to AI-05, AI-07 and AI-08, opt-in with `--ai`: manifests for the five ecosystems already parsed, credentials (including `.env`), exact-host endpoints, MCP project configs, the AIBOM and SARIF. Then AI-09 (policy) and AI-10 (corpus) to make it a CI gate. AI-06 (call-site routing) follows as soon as the scaffold lands; it is the strongest static bypass signal.

### 10.3 Deferred

| Item | Wave | Why |
|---|---|---|
| NuGet manifests | W1 late | New XML parser, G-SEC |
| Model artefact files (`gguf`, `safetensors`, `onnx`, pickle) by magic bytes | W2 | New binary readers; pickle must never be loaded |
| Endpoints and keys in ELF/PE read-only data and JAR constants | W2 | Extends gated binary readers |
| Home-directory and desktop-client MCP configs | W2 | Privacy of developer machines; owner decision |
| Cross-file base-URL resolution | After measurement | Same cost argument as cross-file constants in PLAN_1.0 |
| Keyed digests of credentials to correlate with vault inventory | Not planned | G-CRYPTO; weakens the no-value rule |
| Signed AIBOM | After signing review | Reuses `experimental-signing`, G-CRYPTO |
| Runtime discovery (flow logs, DNS logs) | Gateway track | Not static; belongs to the gateway design |

## 11. Decisions for the owner (defaults apply until answered)

- **Opt-in or default.** Default: `scan --ai` opt-in for the first minor; revisit after one release of corpus data.
- **Separate or combined BOM.** Default: separate `--aibom` file; `--cbom` stays crypto only.
- **Credential waivers.** Default: inline suppression never applies; a policy waiver by path with a mandatory `until` is allowed for test fixtures. Alternative: treat like private keys (never waivable).
- **Home-directory scanning** of desktop MCP configs. Default: not supported; users may point `scan` at a directory they choose, with a documented warning.
- **Precision floors.** Default: no-regression gate only; floors per kind after the first baseline.
- **Inventory feed.** Default: build it (AI-11) as a file format only; any push to IntelligenceOS is the operator's tooling.
- **Corpus repositories and spot-checker.** Default: permissively licensed public repositories; the owner spot-checks 50 labels.

## 12. Review gates

### G-CRYPTO (proposal, not approved)

AIBOM is designed to need none. These items would bring it in and are not proposed for the MVP:

- Recording any digest, keyed or not, of a detected credential value (rejected by default, section 3.4).
- Signing AIBOMs or the inventory feed (reuses the experimental signing design, already G-CRYPTO).
- Any change to what AegisQ calls hybrid or quantum-resistant when AI endpoints are joined with probe results (the classification snapshot remains the gated source).

fp1 is a non-cryptographic identity hash (FNV-1a) over non-secret fields. It is not a commitment and makes no hiding or binding claim.

### G-SEC

- `ast/mod.rs` and grammar-file changes that tell strings from comments (AI-00, AI-06).
- The credential detector and its no-value rule, including `.env` reading (AI-03).
- The endpoint URL normaliser (AI-04).
- The MCP configuration parser and field allow-list (AI-05).
- The policy rule parser additions and the built-in `aegisq.ai-credential` (AI-09).
- Any NuGet, binary or model-artefact reader added later.

Each G-SEC item needs a bounded design, a fuzz target, a threat-model row in the same commit, and a recorded human review before its output is part of the stability contract.

### Lead notes addressed

| Note | Where |
|---|---|
| 1 Bypass needs network controls | Sections 1.2, 7 |
| 2 Credential brokering | Sections 2.4, 3.4, 6 (`aegisq.ai-credential`) |
| 4 Detection is probabilistic | Sections 1.2, 8; model names Low and out of default gates |
| 5 ZDR and region are declared, not verified | Sections 1.2, 4 (provider is attribution only) |
| 8 Drop-in compatibility | Section 2.2 (base-URL routing as the static check) |
| 10 Scope | Sections 9, 10.2, 10.3 |

Notes 3, 6, 7 and 9 (pseudonymization, ledger, attestation, taint) do not apply to static discovery.
