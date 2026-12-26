//! AI SDK and vector database client call sites (docs/design/aibom.md 2.2,
//! AI-06; PLAN_2.0 W1-08): experimental, behind `aegisq scan --ai`,
//! UNREVIEWED.
//!
//! **What.** A construction of a known client ([`RULES`]: `OpenAI(...)`,
//! `new Anthropic({...})`, `openai.NewClient(...)`,
//! `OpenAIOkHttpClient.builder()`, `new AzureOpenAIClient(...)`,
//! `Client::with_config(...)`, `genai.Client(...)`, `ollama.Client(...)`,
//! `chromadb.HttpClient(...)`...) in Python, Java, Go,
//! TypeScript/JavaScript, C# and Rust source, also under the name an import
//! statement of the same file gives it (`renamed`: `from openai import
//! OpenAI as LLM`, `import AI from "openai"`, `const AI = (await
//! import("openai")).default`) and with C#'s target-typed
//! `new`. Not found: a client made through a variable or a subclass
//! (`K = OpenAI; K()`), renamed in another file or by what a promise gives
//! (`import("openai").then(m => ...)`), reached through a crate or
//! namespace with another name (`use async_openai as ai;`), or made by
//! `Default::default()` alone. A configuration value
//! such as `OpenAIConfig::new()` is not a client. For an SDK client the
//! asset also says where the client sends its requests ([`AiRoute`]), and
//! which known AI environment variables the call reads ([`ENV_NAMES`], the
//! name only).
//!
//! **Where.** Only in code: a match that starts in a comment, a string
//! literal or a docstring gives nothing. The file is read once as a whole
//! ([`Code`]), and every construction in it gives an asset, however many
//! share a line. With syntax analysis ([`ast::Analysis`]) a call may span
//! lines, and an identifier passed as the base URL resolves through the
//! file's constants one level deep, as the crypto rules resolve constants.
//! Without it (no grammar, `--no-syntax`, a build without
//! tree-sitter) quoted text and comments are recognised line by line, a call
//! must close on its line to be read, and an identifier is never resolved.
//!
//! **Route.** The base URL argument (`base_url=`, `baseURL:`,
//! `option.WithBaseURL(...)`, `.baseUrl(...)`, `Endpoint = new Uri(...)`,
//! `.with_api_base(...)`...):
//!
//! | The call shows | `route` |
//! |---|---|
//! | no base URL, and every argument is visible | `default-provider` |
//! | a literal (or a constant bound to one) whose host is a built-in provider API host ([`is_provider_host`]: the provider rows of the endpoint table, loopback excluded) | `provider` |
//! | a literal (or a constant bound to one) whose host is an approved gateway host ([`apply_gateway_hosts`]) | `gateway` |
//! | a literal (or constant) with any other host | `other-host` |
//! | anything else: a variable, an expression, an environment read, an interpolated string, a literal with an escape, a relative URL, a configuration object or `**kwargs` the call does not show, a base URL named twice or inside another call, a call that is not closed on the line without syntax analysis | `unresolved` |
//! | an HTTP client, proxy, transport or cloud backend of its own (`own_transport`), or other options given after the construction (`moved`), whatever the base URL | `unresolved` |
//! | an argument whose name speaks of an address and that is not the rule's own (`openai_api_base=`, `api_url=`, `basePath:`; [`other_address`]), whatever the base URL | `unresolved` |
//! | in Python and JavaScript, a class of that name that the file itself makes or takes from a module that is not the SDK's ([`Origin`]) | `unresolved` |
//!
//! `moved` sees options chained to the constructor (`.with_options(...)`),
//! and in Python and JavaScript an assignment or copy through a variable
//! or field that the statement of the construction names (`c = `, `a = b =`,
//! `with ... as c`), or that is given one of these names later (`d = c`):
//! then `c.base_url = ...`, `c["baseURL"] = ...`, `cs[0].base_url = ...`,
//! `setattr(c, ...)`. A client that is changed in another file, through a
//! parameter, or through what a function returns
//! (`f().with_options(base_url=...)`) is not seen.
//!
//! In Go, Java, C# and Rust a client is known by its name, and for some by
//! an import; a package of another maker with the same name is not told
//! apart.
//!
//! A base URL counts only as the call's own argument: named once in the
//! whole call, at its argument level or in a known options container
//! ([`container`]), its value one whole literal. `base_url` inside a string,
//! a comment, a nested client's arguments or next to a second `base_url`
//! says nothing about where this client sends its requests.
//!
//! `gateway` is set only by [`apply_gateway_hosts`] from an exact host list
//! the caller supplies; the rules alone never produce it, and an unresolved
//! base URL is never `gateway`. A provider host is never `gateway` either,
//! even when the caller lists it: code that names a provider host calls
//! the provider directly (docs/design/aibom.md section 6). Nor is an
//! approved host under a scheme other than `http`, `https`, `ws` or `wss`.
//!
//! **Nothing from the file reaches the asset** except the normalised
//! endpoint (scheme, lower-cased host and port, through
//! [`super::endpoint::normalise`]) and names from the fixed tables: the
//! client name and provider come from the rule, environment variable names
//! from [`ENV_NAMES`]. Evidence and notes are fixed strings. No argument
//! value, key, path or query is kept.

use super::endpoint::{self, normalise};
use crate::ast;
use crate::source::Lang;
use aegisq_core::{AiAsset, AiEndpoint, AiKind, AiRoute, Confidence, Location};
use regex::Regex;
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::LazyLock;

/// A call whose arguments (and builder chain) are longer than this is
/// reported with its route `unresolved`: they are not read.
const MAX_SCOPE: usize = 16 * 1024;
/// Arguments are read at most this many times the length of their file, and
/// at most [`MAX_SCOPE_TOTAL`] bytes of them: those of a call that stands in
/// another are read for both, and so is the rest of a line for each call in
/// it that is not read whole. The first limit also holds for a scan of many
/// small files. Every call after that is still reported, `unresolved`, and
/// the file is not analysed in full.
const MAX_NESTED: usize = 16;
const MAX_SCOPE_TOTAL: usize = 16 * 1024 * 1024;
pub const NOT_READ: &str =
    "AI client calls stand in each other, or on one long line, so often that not all of their arguments were read; the last of them have no resolved route";

pub const DETECTOR: &str = "ai.callsite";
pub const SDK_EVIDENCE: &str = "AI SDK client constructed in source";
pub const VECTOR_EVIDENCE: &str = "Vector database client constructed in source";

pub const DEFAULT_NOTE: &str =
    "no base URL in the call: the SDK's default provider endpoint, unless an environment variable or configuration outside the call redirects it";
pub const GATEWAY_NOTE: &str = "base URL host is an approved gateway host";
pub const OTHER_HOST_NOTE: &str = "base URL names a host that is not an approved gateway host";
pub const PROVIDER_NOTE: &str = "base URL names a known AI provider API host: a direct provider call, never read as gateway";
pub const UNRESOLVED_NOTE: &str =
    "base URL not resolved statically (a variable, expression, environment variable or configuration the call does not show); never read as gateway";
pub const ENV_NOTE: &str = "reads a known AI environment variable (the name only; the value is not read)";

/// Where a rule's base URL argument sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Url {
    /// No route: a vector database client.
    None,
    /// Named arguments or properties (`base_url=`, `baseURL:`,
    /// `Endpoint =`), or builder and option methods (`.baseUrl(`,
    /// `WithBaseURL(`), by the language's syntax ([`Code::marker_value`]).
    Named(&'static [&'static str]),
    /// As `Named`, and the first argument is the URL when no name is given
    /// (`new AzureOpenAIClient(new Uri(...), ...)`).
    FirstOr(&'static [&'static str]),
}

/// One client construction rule.
#[derive(Debug)]
pub struct ClientRule {
    pub lang: Lang,
    /// The callee, matched at a code position and followed by `(` (spaces
    /// allowed). Not preceded by an identifier character or `.`.
    re: &'static str,
    pub kind: AiKind,
    pub provider: &'static str,
    /// The client name reported.
    pub name: &'static str,
    url: Url,
    /// The SDK has no default endpoint (Azure clients take the resource
    /// endpoint): no base URL in the call is `unresolved`, never
    /// `default-provider`.
    no_default: bool,
    /// The arguments hold a configuration value that may carry the base URL
    /// (`Client::with_config(config)`, `genai.NewClient(ctx, cfg)`): unless
    /// the call shows how it is built, the route is `unresolved`.
    config_arg: bool,
    /// What the file must also show for a match to count ([`Gate`]).
    gate: Gate,
    /// Where the client and its arguments are documented.
    pub source: &'static str,
}

/// A condition on the whole file, for a callee whose name alone is too
/// common to be a client (`Client(`, `new Client(`, `client.NewClient(`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Gate {
    /// The callee alone is specific enough.
    None,
    /// The file's text matches this regex (an import of the SDK: `use
    /// async_openai::...Client`, `"github.com/ollama/ollama/api"`, `using
    /// Google.GenAI;`). Imports are read from the text, comments included;
    /// the callee itself must still be in code.
    File(&'static str),
    /// Python: the callee's own name (`Client`, `AsyncClient`) is imported
    /// by `from <module> import ...` where `<module>` matches this regex.
    /// `import X as Y` binds `Y`, which opens the gate for `Y` only
    /// ([`renamed`]).
    PyImport(&'static str),
}

const fn sdk(lang: Lang, re: &'static str, provider: &'static str, name: &'static str, url: Url, source: &'static str) -> ClientRule {
    ClientRule { lang, re, kind: AiKind::AiSdk, provider, name, url, no_default: false, config_arg: false, gate: Gate::None, source }
}

/// An SDK rule whose callee counts only when the file passes `gate`.
const fn gated(
    lang: Lang,
    re: &'static str,
    provider: &'static str,
    name: &'static str,
    url: Url,
    gate: Gate,
    source: &'static str,
) -> ClientRule {
    ClientRule { gate, ..sdk(lang, re, provider, name, url, source) }
}

const fn azure(lang: Lang, re: &'static str, name: &'static str, url: Url, source: &'static str) -> ClientRule {
    ClientRule {
        lang,
        re,
        kind: AiKind::AiSdk,
        provider: "azure",
        name,
        url,
        no_default: true,
        config_arg: false,
        gate: Gate::None,
        source,
    }
}

const fn vector(lang: Lang, re: &'static str, provider: &'static str, name: &'static str, source: &'static str) -> ClientRule {
    ClientRule {
        lang,
        re,
        kind: AiKind::VectorDb,
        provider,
        name,
        url: Url::None,
        no_default: false,
        config_arg: false,
        gate: Gate::None,
        source,
    }
}

/// Python files that import an ollama client class by name.
const PY_OLLAMA: Gate = Gate::PyImport(r"ollama");
/// Python files that import a Cohere client class by name.
const PY_COHERE: Gate = Gate::PyImport(r"cohere");
/// Rust files that import the async-openai `Client` (`use
/// async_openai::Client;`, `use async_openai::{config::OpenAIConfig,
/// Client};`).
const RS_ASYNC_OPENAI: Gate = Gate::File(r"\buse\s+async_openai\s*::\s*(?:Client\b|\{[^;]*\bClient\b)");
const ASYNC_OPENAI_SRC: &str = "https://github.com/64bit/async-openai";
const GENAI_PY_SRC: &str = "https://github.com/googleapis/python-genai";
const VERTEX_PY_SRC: &str = "https://cloud.google.com/vertex-ai/generative-ai/docs/reference/python/latest";
const OLLAMA_PY_SRC: &str = "https://github.com/ollama/ollama-python";
const COHERE_PY_SRC: &str = "https://github.com/cohere-ai/cohere-python";

const PY_BASE: Url = Url::Named(&["base_url"]);
/// Cohere's `environment=` names the endpoint too.
const PY_COHERE_URL: Url = Url::Named(&["base_url", "environment"]);
const JS_BASE: Url = Url::Named(&["baseURL"]);

/// The rule table. More specific rules come first: at one position the
/// first rule that matches wins.
pub static RULES: &[ClientRule] = &[
    // Python
    azure(
        Lang::Python,
        r"(?:\w+\.)*(?:Async)?AzureOpenAI",
        "AzureOpenAI",
        Url::Named(&["azure_endpoint", "base_url"]),
        "https://github.com/openai/openai-python#microsoft-azure-openai",
    ),
    sdk(Lang::Python, r"(?:\w+\.)*(?:Async)?OpenAI", "openai", "OpenAI", PY_BASE, "https://github.com/openai/openai-python"),
    sdk(
        Lang::Python,
        r"(?:\w+\.)*(?:Async)?Anthropic",
        "anthropic",
        "Anthropic",
        PY_BASE,
        "https://github.com/anthropics/anthropic-sdk-python",
    ),
    // Claude on a cloud platform: the default address is that platform's.
    sdk(
        Lang::Python,
        r"(?:\w+\.)*(?:Async)?Anthropic(?:Bedrock|Vertex|Foundry)",
        "anthropic",
        "Anthropic",
        PY_BASE,
        "https://github.com/anthropics/anthropic-sdk-python",
    ),
    sdk(Lang::Python, r"(?:\w+\.)*(?:Async)?Groq", "groq", "Groq", PY_BASE, "https://github.com/groq/groq-python"),
    sdk(
        Lang::Python,
        r"mistralai\.Mistral",
        "mistral",
        "Mistral",
        Url::Named(&["server_url"]),
        "https://github.com/mistralai/client-python",
    ),
    sdk(Lang::Python, r"cohere\.(?:Async)?Client(?:V2)?", "cohere", "cohere Client", PY_COHERE_URL, COHERE_PY_SRC),
    gated(Lang::Python, r"(?:Async)?Client(?:V2)?", "cohere", "cohere Client", PY_COHERE_URL, PY_COHERE, COHERE_PY_SRC),
    sdk(Lang::Python, r"ollama\.(?:Async)?Client", "ollama", "ollama Client", Url::FirstOr(&["host"]), OLLAMA_PY_SRC),
    gated(Lang::Python, r"(?:Async)?Client", "ollama", "ollama Client", Url::FirstOr(&["host"]), PY_OLLAMA, OLLAMA_PY_SRC),
    // Gemini and Vertex AI: google-genai (`genai.Client(vertexai=True)` is
    // Vertex AI), the older google-generativeai model handle, and the
    // Vertex AI SDK's model handle and prediction client.
    sdk(Lang::Python, r"genai\.Client", "google", "genai Client", PY_BASE, GENAI_PY_SRC),
    gated(Lang::Python, r"Client", "google", "genai Client", PY_BASE, Gate::PyImport(r"google\.genai"), GENAI_PY_SRC),
    ClientRule {
        // Configured by `genai.configure(...)` outside the call.
        no_default: true,
        ..sdk(
            Lang::Python,
            r"genai\.GenerativeModel",
            "google",
            "genai GenerativeModel",
            Url::Named(&[]),
            "https://github.com/google-gemini/deprecated-generative-ai-python",
        )
    },
    ClientRule {
        // Configured by `vertexai.init(...)` outside the call.
        no_default: true,
        ..gated(
            Lang::Python,
            r"GenerativeModel",
            "google",
            "Vertex AI GenerativeModel",
            Url::Named(&[]),
            Gate::PyImport(r"vertexai(?:\.preview)?\.generative_models"),
            VERTEX_PY_SRC,
        )
    },
    sdk(
        Lang::Python,
        r"aiplatform(?:_v1(?:beta1)?)?\.(?:gapic\.)?PredictionServiceClient",
        "google",
        "Vertex AI PredictionServiceClient",
        Url::Named(&["api_endpoint"]),
        "https://cloud.google.com/python/docs/reference/aiplatform/latest",
    ),
    vector(
        Lang::Python,
        r"chromadb\.(?:Persistent|Http|AsyncHttp|Cloud|Ephemeral)?Client",
        "chroma",
        "chromadb client",
        "https://docs.trychroma.com/docs/run-chroma/clients",
    ),
    vector(
        Lang::Python,
        r"(?:qdrant_client\.)?(?:Async)?QdrantClient",
        "qdrant",
        "QdrantClient",
        "https://github.com/qdrant/qdrant-client",
    ),
    vector(
        Lang::Python,
        r"(?:pinecone\.)?Pinecone(?:Asyncio)?",
        "pinecone",
        "Pinecone",
        "https://github.com/pinecone-io/pinecone-python-client",
    ),
    // TypeScript and JavaScript
    azure(
        Lang::Js,
        r"new\s+(?:\w+\.)*AzureOpenAI",
        "AzureOpenAI",
        Url::Named(&["endpoint", "baseURL"]),
        "https://github.com/openai/openai-node#microsoft-azure-openai",
    ),
    sdk(Lang::Js, r"new\s+(?:\w+\.)*OpenAI", "openai", "OpenAI", JS_BASE, "https://github.com/openai/openai-node"),
    sdk(
        Lang::Js,
        r"new\s+(?:\w+\.)*Anthropic",
        "anthropic",
        "Anthropic",
        JS_BASE,
        "https://github.com/anthropics/anthropic-sdk-typescript",
    ),
    sdk(
        Lang::Js,
        r"new\s+(?:\w+\.)*Anthropic(?:Bedrock|Vertex|Foundry)",
        "anthropic",
        "Anthropic",
        JS_BASE,
        "https://github.com/anthropics/anthropic-sdk-typescript",
    ),
    gated(
        Lang::Js,
        r"new\s+(?:\w+\.)*Mistral",
        "mistral",
        "Mistral",
        Url::Named(&["serverURL"]),
        Gate::File(r#"["'](?:npm:)?@mistralai/mistralai(?:@[^"'/]{1,40})?["']"#),
        "https://github.com/mistralai/client-ts",
    ),
    sdk(Lang::Js, r"new\s+(?:\w+\.)*Groq", "groq", "Groq", JS_BASE, "https://github.com/groq/groq-typescript"),
    sdk(Lang::Js, r"(?:\w+\.)*createOpenAI", "openai", "createOpenAI", JS_BASE, "https://ai-sdk.dev/providers/ai-sdk-providers/openai"),
    sdk(
        Lang::Js,
        r"(?:\w+\.)*createAnthropic",
        "anthropic",
        "createAnthropic",
        JS_BASE,
        "https://ai-sdk.dev/providers/ai-sdk-providers/anthropic",
    ),
    sdk(Lang::Js, r"new\s+GoogleGenAI", "google", "GoogleGenAI", Url::Named(&["baseUrl"]), "https://github.com/googleapis/js-genai"),
    sdk(
        Lang::Js,
        r"new\s+GoogleGenerativeAI",
        "google",
        "GoogleGenerativeAI",
        Url::Named(&["baseUrl"]),
        "https://github.com/google-gemini/deprecated-generative-ai-js",
    ),
    sdk(Lang::Js, r"new\s+VertexAI", "google", "VertexAI", Url::Named(&["apiEndpoint"]), "https://github.com/googleapis/nodejs-vertexai"),
    gated(
        Lang::Js,
        r"new\s+Ollama",
        "ollama",
        "Ollama",
        Url::Named(&["host"]),
        Gate::File(r#"(?:\bfrom|\brequire\s*\(|\bimport\s*\()\s*["'](?:npm:)?ollama(?:@[^"'/]{1,40})?(?:/browser)?["']"#),
        "https://github.com/ollama/ollama-js",
    ),
    sdk(
        Lang::Js,
        r"new\s+CohereClient(?:V2)?",
        "cohere",
        "CohereClient",
        Url::Named(&["environment", "baseUrl"]),
        "https://github.com/cohere-ai/cohere-typescript",
    ),
    vector(Lang::Js, r"new\s+ChromaClient", "chroma", "ChromaClient", "https://docs.trychroma.com/docs/run-chroma/clients"),
    vector(Lang::Js, r"new\s+Pinecone", "pinecone", "Pinecone", "https://github.com/pinecone-io/pinecone-ts-client"),
    vector(Lang::Js, r"new\s+QdrantClient", "qdrant", "QdrantClient", "https://github.com/qdrant/qdrant-js"),
    // Go
    ClientRule {
        lang: Lang::Go,
        re: r"openai\.NewClientWithConfig",
        kind: AiKind::AiSdk,
        provider: "openai",
        name: "openai.NewClientWithConfig",
        url: Url::Named(&["WithBaseURL"]),
        // The base URL is a field of the configuration value, set outside
        // the call.
        no_default: true,
        config_arg: false,
        gate: Gate::None,
        source: "https://github.com/sashabaranov/go-openai",
    },
    sdk(Lang::Go, r"openai\.NewClient", "openai", "openai.NewClient", Url::Named(&["WithBaseURL"]), "https://github.com/openai/openai-go"),
    sdk(
        Lang::Go,
        r"anthropic\.NewClient",
        "anthropic",
        "anthropic.NewClient",
        Url::Named(&["WithBaseURL"]),
        "https://github.com/anthropics/anthropic-sdk-go",
    ),
    ClientRule {
        config_arg: true,
        ..sdk(
            Lang::Go,
            r"genai\.NewClient",
            "google",
            "genai.NewClient",
            Url::Named(&["WithEndpoint", "BaseURL"]),
            "https://pkg.go.dev/google.golang.org/genai",
        )
    },
    gated(
        Lang::Go,
        r"api\.(?:ClientFromEnvironment|NewClient)",
        "ollama",
        "ollama api client",
        Url::FirstOr(&[]),
        Gate::File(r#""github\.com/ollama/ollama/api""#),
        "https://pkg.go.dev/github.com/ollama/ollama/api",
    ),
    gated(
        Lang::Go,
        r"client\.NewClient",
        "cohere",
        "cohere client.NewClient",
        Url::Named(&["WithBaseURL"]),
        Gate::File(r#""github\.com/cohere-ai/cohere-go/v2/client""#),
        "https://github.com/cohere-ai/cohere-go",
    ),
    // Java
    sdk(
        Lang::Jvm,
        r"OpenAIOkHttpClient(?:Async)?\s*\.\s*(?:builder|fromEnv)",
        "openai",
        "OpenAIOkHttpClient",
        Url::Named(&["baseUrl"]),
        "https://github.com/openai/openai-java",
    ),
    sdk(
        Lang::Jvm,
        r"AnthropicOkHttpClient(?:Async)?\s*\.\s*(?:builder|fromEnv)",
        "anthropic",
        "AnthropicOkHttpClient",
        Url::Named(&["baseUrl"]),
        "https://github.com/anthropics/anthropic-sdk-java",
    ),
    azure(
        Lang::Jvm,
        r"new\s+OpenAIClientBuilder",
        "OpenAIClientBuilder",
        Url::Named(&["endpoint"]),
        "https://learn.microsoft.com/java/api/overview/azure/ai-openai-readme",
    ),
    gated(
        Lang::Jvm,
        r"(?:new\s+Client|Client\s*\.\s*builder)",
        "google",
        "genai Client",
        Url::Named(&["baseUrl"]),
        Gate::File(r"\bimport\s+com\.google\.genai\.(?:Client\b|\*)"),
        "https://github.com/googleapis/java-genai",
    ),
    sdk(
        Lang::Jvm,
        r"new\s+VertexAI(?:\s*\.\s*Builder)?",
        "google",
        "VertexAI",
        Url::Named(&["setApiEndpoint"]),
        "https://cloud.google.com/java/docs/reference/google-cloud-vertexai/latest/com.google.cloud.vertexai.VertexAI",
    ),
    sdk(
        Lang::Jvm,
        r"Cohere\s*\.\s*builder",
        "cohere",
        "Cohere",
        Url::Named(&["url", "environment"]),
        "https://github.com/cohere-ai/cohere-java",
    ),
    // C#
    azure(
        Lang::CSharp,
        r"new\s+(?:\w+\.)*AzureOpenAIClient",
        "AzureOpenAIClient",
        Url::FirstOr(&["Endpoint"]),
        "https://learn.microsoft.com/dotnet/api/overview/azure/ai.openai-readme",
    ),
    sdk(
        Lang::CSharp,
        r"new\s+(?:\w+\.)*OpenAIClient",
        "openai",
        "OpenAIClient",
        Url::Named(&["Endpoint"]),
        "https://github.com/openai/openai-dotnet",
    ),
    sdk(
        Lang::CSharp,
        r"new\s+(?:\w+\.)*ChatClient",
        "openai",
        "ChatClient",
        Url::Named(&["Endpoint"]),
        "https://github.com/openai/openai-dotnet",
    ),
    gated(
        Lang::CSharp,
        r"new\s+(?:\w+\.)*Client",
        "google",
        "Google.GenAI Client",
        Url::Named(&["BaseUrl"]),
        Gate::File(r"\busing\s+Google\.GenAI\s*;"),
        "https://github.com/googleapis/dotnet-genai",
    ),
    sdk(
        Lang::CSharp,
        r"(?:PredictionServiceClient\s*\.\s*Create(?:Async)?|new\s+PredictionServiceClientBuilder)",
        "google",
        "Vertex AI PredictionServiceClient",
        Url::Named(&["Endpoint"]),
        "https://cloud.google.com/dotnet/docs/reference/Google.Cloud.AIPlatform.V1/latest",
    ),
    sdk(
        Lang::CSharp,
        r"new\s+(?:\w+\.)*OllamaApiClient",
        "ollama",
        "OllamaApiClient",
        Url::FirstOr(&[]),
        "https://github.com/awaescher/OllamaSharp",
    ),
    // Rust. `OpenAIConfig::new()` and `AzureConfig::new()` are
    // configuration values, not clients (W1-08e): the client is
    // `Client::new()` or `Client::with_config(config)`, whose base URL is
    // the inline configuration's `.with_api_base(...)`. A bare `Client`
    // counts only where the file imports async-openai's.
    azure(
        Lang::Rust,
        r"async_openai\s*::\s*Client\s*(?:::\s*<[^<>;(){}]{0,200}>\s*)?::\s*with_config\s*\(\s*(?:\w+\s*::\s*)*AzureConfig\s*::\s*new",
        "async_openai::Client",
        Url::Named(&["with_api_base"]),
        ASYNC_OPENAI_SRC,
    ),
    ClientRule {
        gate: RS_ASYNC_OPENAI,
        ..azure(
            Lang::Rust,
            r"Client\s*(?:::\s*<[^<>;(){}]{0,200}>\s*)?::\s*with_config\s*\(\s*(?:\w+\s*::\s*)*AzureConfig\s*::\s*new",
            "async_openai::Client",
            Url::Named(&["with_api_base"]),
            ASYNC_OPENAI_SRC,
        )
    },
    ClientRule {
        config_arg: true,
        ..sdk(
            Lang::Rust,
            r"async_openai\s*::\s*Client\s*(?:::\s*<[^<>;(){}]{0,200}>\s*)?::\s*(?:new|default|with_config|build)",
            "openai",
            "async_openai::Client",
            Url::Named(&["with_api_base"]),
            ASYNC_OPENAI_SRC,
        )
    },
    ClientRule {
        config_arg: true,
        ..gated(
            Lang::Rust,
            r"Client\s*(?:::\s*<[^<>;(){}]{0,200}>\s*)?::\s*(?:new|default|with_config|build)",
            "openai",
            "async_openai::Client",
            Url::Named(&["with_api_base"]),
            RS_ASYNC_OPENAI,
            ASYNC_OPENAI_SRC,
        )
    },
    gated(
        Lang::Rust,
        r"Ollama\s*::\s*(?:new|default|from_url|new_with_history|new_default_with_history)",
        "ollama",
        "ollama_rs::Ollama",
        Url::FirstOr(&[]),
        Gate::File(r"\bollama_rs\b"),
        "https://github.com/pepperoni21/ollama-rs",
    ),
];

/// Known AI environment variables that a call may read: the key variables
/// of [`super::credentials::KEY_VARIABLES`] and these base URL and endpoint
/// variables. Only names in these tables are ever reported.
pub static ENV_NAMES: &[&str] = &[
    "OPENAI_BASE_URL",
    "OPENAI_API_BASE",
    "ANTHROPIC_BASE_URL",
    "AZURE_OPENAI_ENDPOINT",
    "GROQ_BASE_URL",
    "MISTRAL_SERVER_URL",
    "OLLAMA_HOST",
    "CHROMA_HOST",
    "QDRANT_URL",
];

/// Whether `name` is a known AI environment variable.
pub fn known_env(name: &str) -> bool {
    ENV_NAMES.contains(&name) || super::credentials::key_variable(name).is_some()
}

struct Compiled {
    rule: &'static ClientRule,
    callee: Regex,
    /// Any of the rule's base URL words.
    words: Option<Regex>,
    /// [`Gate::File`]: the file regex; [`Gate::PyImport`]: the module's.
    gate: Option<Regex>,
}

/// Whether a file passes each compiled rule's gate, and for a
/// [`Gate::PyImport`] rule the names it imports. Computed once per file.
enum GateState {
    Open,
    Closed,
    Names(BTreeSet<String>),
}

impl GateState {
    fn of(c: &Compiled, text: &str, imports: &BTreeSet<Import>) -> Self {
        match (c.rule.gate, &c.gate) {
            (Gate::File(_), Some(re)) => {
                if re.is_match(text) {
                    GateState::Open
                } else {
                    GateState::Closed
                }
            }
            (Gate::PyImport(_), Some(module)) => {
                let named = |i: &&Import| module.is_match(&i.module);
                let names: BTreeSet<String> = imports.iter().filter(named).map(|i| i.bound.clone()).collect();
                if names.is_empty() {
                    GateState::Closed
                } else {
                    GateState::Names(names)
                }
            }
            _ => GateState::Open,
        }
    }

    /// Whether a callee whose matched text is `callee` counts.
    fn admits(&self, callee: &str) -> bool {
        match self {
            GateState::Open => true,
            GateState::Closed => false,
            GateState::Names(n) => n.contains(callee),
        }
    }
}

/// One name that an import statement binds.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Import {
    /// The module it is from (`mistralai`, `@anthropic-ai/sdk`,
    /// `github.com/openai/openai-go`).
    module: String,
    /// The name there; empty for the module itself.
    name: String,
    /// The name the file calls.
    bound: String,
}

/// The names that the import statements of a file bind. `kept` is the file
/// without comments; an import written in a string counts too, which can
/// only add a call that is in code. Each statement's names are read once: no
/// list reaches into the next statement (V6-1).
fn imports(lang: Lang, kept: &str) -> BTreeSet<Import> {
    static PYTHON: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?m)(?:^|[;:])[ \t]*(?:from[ \t]+([\w.]{1,200})[ \t]+import\b|import[ \t]+)[ \t]*(\(?)").expect("python import")
    });
    // `import A, { B as C } from "m"`, `import * as N from "m"`, `const { B: C }
    // = require("m")`, `const A = await import("m")`, read back from the module.
    static JS_MODULE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"\b(from|require\s*\(|import\s*\()\s*["']([\w@/.:-]{1,200})["']\s*(?:\)\s*){0,4}((?:\.\s*\w+)?)"#).expect("js import")
    });
    static CSHARP: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?m)^[ \t]*(?:global[ \t]+)?using[ \t]+(\w+)[ \t]*=[ \t]*([\w.:]{1,200})[ \t]*;").expect("c# using"));
    static GO: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?m)(?:^|[;(]|\bimport)[ \t]*(\w+|\.)[ \t]*["`]([\w./-]{1,200})["`]"#).expect("go import"));
    static RUST: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\buse\s+(async_openai)\s*::\s*(?:\{[^;]{0,500}?)?\b(Client)\s+as\s+(\w+)").expect("rust use"));
    // Each once: borrowed first, since a file can repeat one very often.
    let import = |module, name, bound| (module, name, bound);
    let mut out: BTreeSet<(&str, &str, &str)> = BTreeSet::new();
    match lang {
        Lang::Python => {
            for caps in PYTHON.captures_iter(kept) {
                let end = caps.get(0).map_or(0, |m| m.end());
                let bracket = caps.get(2).is_some_and(|m| !m.is_empty());
                let module = caps.get(1).map(|m| m.as_str());
                for (name, bound) in import_list(&kept[end..], bracket) {
                    out.extend(match module {
                        Some(m) => Some(import(m, name, bound)),
                        // `import a.b` binds `a`; its names are dotted.
                        None => (bound != name).then(|| import(name, "", bound)),
                    });
                }
            }
        }
        Lang::Js => {
            let mut from = 0;
            for caps in JS_MODULE.captures_iter(kept) {
                let (Some(word), Some(module)) = (caps.get(1), caps.get(2)) else { continue };
                let module = js_package(module.as_str());
                let member = caps.get(3).map_or("", |m| m.as_str()).trim_start_matches(|c: char| c == '.' || c.is_whitespace());
                // The statement up to here, after the import before it.
                let near = word.start().saturating_sub(MAX_STATEMENT).max(from);
                let near = (near..=word.start()).find(|i| kept.is_char_boundary(*i)).unwrap_or(word.start());
                let before = &kept[near..word.start()];
                from = caps.get(0).map_or(from, |m| m.end());
                let start = before.rfind(';').map_or(0, |i| i + 1);
                let part = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$');
                // The word itself: `__importStar` is none.
                let last = |w: &&str| {
                    let whole = |i: &usize| {
                        let (b, end) = (before.as_bytes(), i + w.len());
                        !(*i > 0 && part(b[i - 1]) || b.get(end).is_some_and(|c| part(*c)))
                    };
                    before[start..].rmatch_indices(*w).map(|(i, _)| start + i).find(whole).map(|i| i + w.len())
                };
                let start = ["import", "const", "let", "var"].iter().filter_map(last).max();
                let Some(mut clause) = start.map(|i| before[i..].trim()) else { continue };
                if word.as_str() != "from" {
                    // `= await (`, `= (await `, `= __importStar(`: the last
                    // as compilers write it.
                    const AROUND: &[&str] =
                        &["await", "(", "__importStar", "__importDefault", "_interopRequireDefault", "_interopRequireWildcard", "__toESM"];
                    while let Some(c) = AROUND.iter().find_map(|a| clause.strip_suffix(a)) {
                        clause = c.trim_end();
                    }
                    let Some(c) = clause.strip_suffix('=') else { continue };
                    clause = c.trim();
                }
                clause = clause.strip_prefix("type ").unwrap_or(clause);
                let (outer, inner) = match (clause.find('{'), clause.rfind('}')) {
                    (Some(a), Some(b)) if a < b => (&clause[..a], &clause[a + 1..b]),
                    _ => (clause, ""),
                };
                let whole = outer.trim().trim_end_matches(',').trim();
                if let Some(n) = whole.strip_prefix('*') {
                    out.insert(import(module, "", n.trim_start().trim_start_matches("as").trim()));
                } else if !whole.is_empty() {
                    out.insert(import(module, if member.is_empty() { "default" } else { member }, whole));
                }
                for item in inner.split(',') {
                    let item = item.trim().strip_prefix("type ").unwrap_or(item.trim());
                    let (name, bound) = item.split_once(':').or_else(|| item.split_once(" as ")).unwrap_or((item, item));
                    if !name.trim().is_empty() {
                        out.insert(import(module, name.trim(), bound.trim()));
                    }
                }
            }
        }
        Lang::CSharp => {
            for (_, [bound, target]) in CSHARP.captures_iter(kept).map(|c| c.extract()) {
                let (module, name) = target.rsplit_once(['.', ':']).unwrap_or(("", target));
                out.insert(import(module, name, bound));
            }
        }
        Lang::Go => out.extend(GO.captures_iter(kept).map(|c| c.extract()).map(|(_, [bound, path])| import(path, "", bound))),
        Lang::Rust => out.extend(RUST.captures_iter(kept).map(|c| c.extract()).map(|(_, [krate, name, bound])| import(krate, name, bound))),
        _ => {}
    }
    let is_name = |n: &str| !n.is_empty() && n.len() <= 200 && n.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'));
    out.into_iter()
        // Go's `import . "m"` binds every name of the package.
        .filter(|(_, _, bound)| is_name(bound) || (lang == Lang::Go && *bound == "."))
        .map(|(module, name, bound)| Import { module: module.into(), name: name.into(), bound: bound.into() })
        .collect()
}

/// A JavaScript import statement is looked for this far before its module.
const MAX_STATEMENT: usize = 4096;

/// The names of a Python import list and the names they are bound to: `a, b
/// as c`, over lines in brackets or after a `\`. It ends at the first thing
/// that no such list has, the next `import` or `from` among them: a list
/// that never closes, or one written in a string, hides nothing behind it.
fn import_list(text: &str, bracket: bool) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    let mut item: Vec<&str> = Vec::new();
    let is_word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '.');
    let mut rest = text;
    let mut continued = bracket;
    loop {
        let c = rest.chars().next();
        match c {
            Some('\n') if !continued => {}
            Some('\\') => {
                continued = true;
                rest = &rest[1..];
                continue;
            }
            Some(c) if c.is_whitespace() => {
                if c == '\n' {
                    continued = bracket;
                }
                rest = &rest[c.len_utf8()..];
                continue;
            }
            Some(c) if is_word(c) => {
                let (word, after) = rest.split_at(rest.find(|c| !is_word(c)).unwrap_or(rest.len()));
                if item.len() < 3 && !matches!(word, "import" | "from") {
                    item.push(word);
                    rest = after;
                    continue;
                }
            }
            _ => {}
        }
        // The end of an item, or of the list.
        match item[..] {
            [name, "as", bound] => out.push((name, bound)),
            [name, ..] => out.push((name, name)),
            [] => {}
        }
        item.clear();
        if c != Some(',') {
            return out;
        }
        rest = &rest[1..];
    }
}

/// The package that a JavaScript module is: `openai` of `npm:openai@4`
/// (Deno) and of the usual addresses of a package on the web.
fn js_package(module: &str) -> &str {
    let from = [
        "npm:",
        "jsr:",
        "https://esm.sh/",
        "https://esm.run/",
        "https://cdn.skypack.dev/",
        "https://cdn.jsdelivr.net/npm/",
        "https://unpkg.com/",
        "https://deno.land/x/",
    ];
    let Some(name) = from.iter().find_map(|p| module.strip_prefix(p)) else { return module };
    name.char_indices().skip(1).find(|(_, c)| *c == '@').map_or(name, |(i, _)| &name[..i])
}

/// Modules whose classes are the clients of [`RULES`] and take their
/// arguments: the SDKs, and LangChain's classes of the same names, which
/// take `base_url` too (read in the packages of December 2026).
const PYTHON_SDKS: &[&str] = &[
    "openai",
    "anthropic",
    "groq",
    "mistralai",
    "cohere",
    "ollama",
    "google",
    "genai",
    "vertexai",
    "aiplatform",
    "aiplatform_v1",
    "aiplatform_v1beta1",
    "langchain_openai",
    "langchain_anthropic",
];
const JS_SDKS: &[&str] = &[
    "openai",
    "@openai/openai",
    "@ai-sdk/openai",
    "@ai-sdk/azure",
    "@ai-sdk/anthropic",
    "@anthropic-ai/sdk",
    "@anthropic-ai/bedrock-sdk",
    "@anthropic-ai/vertex-sdk",
    "@anthropic-ai/foundry-sdk",
    "groq-sdk",
    "@google/genai",
    "@google/generative-ai",
    "@google-cloud/vertexai",
    "cohere-ai",
    "@mistralai/mistralai",
    "ollama",
];

/// Whether `module` is one of the SDKs' or a part of one (`openai.lib`,
/// `ollama/browser`).
fn is_sdk(lang: Lang, module: &str) -> bool {
    match lang {
        Lang::Python => PYTHON_SDKS.contains(&module.split('.').next().unwrap_or_default()),
        _ => JS_SDKS.iter().any(|m| module.strip_prefix(m).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))),
    }
}

/// Where the names of a Python or JavaScript file come from, as far as the
/// file says. The rules know a class by its name, and other libraries have
/// classes of the same names that take their address under another name or
/// from somewhere else (`llama_index`, a wrapper of the project's own).
#[derive(Default)]
struct Origin {
    /// Names bound by an import of an SDK, and of any other module.
    sdk: BTreeSet<String>,
    other: BTreeSet<String>,
    /// Names that the file gives to a class, a function or a value of its own.
    own: BTreeSet<String>,
    /// Python: `from m import *` of another module.
    star: bool,
}

impl Origin {
    fn of(lang: Lang, code: &Code<'_>, imports: &BTreeSet<Import>) -> Self {
        static OWN: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?m)\b(?:class|def|function)\s+([\w$]+)|^[ \t]*(?:(?:export|const|let|var)[ \t]+){0,2}([\w$]+)[ \t]*=(?:[^=>]|$)")
                .expect("own")
        });
        static STAR: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?m)^[ \t]*from[ \t]+([\w.]{1,200})[ \t]+import[ \t]*\(?[ \t]*\*").expect("star import"));
        let mut out = Origin::default();
        if !matches!(lang, Lang::Python | Lang::Js) {
            return out;
        }
        for i in imports {
            let names = if is_sdk(lang, &i.module) { &mut out.sdk } else { &mut out.other };
            names.insert(i.bound.clone());
        }
        out.own = OWN.captures_iter(&code.mask).filter_map(|c| c.get(1).or(c.get(2))).map(|m| m.as_str().to_string()).collect();
        // `const OpenAI = require("openai")` is no value of its own.
        if lang == Lang::Js {
            out.own.retain(|n| !out.sdk.contains(n));
        }
        out.star = lang == Lang::Python && STAR.captures_iter(&code.mask).any(|c| !is_sdk(lang, &c[1]));
        out
    }

    /// Whether the class that `callee` names may be another one than the
    /// SDK's.
    fn foreign(&self, lang: Lang, callee: &str) -> bool {
        if !matches!(lang, Lang::Python | Lang::Js) {
            return false;
        }
        let path = callee.strip_prefix("new").filter(|r| r.starts_with(|c: char| c.is_ascii_whitespace())).unwrap_or(callee).trim();
        let (root, dotted) = path.split_once('.').map_or((path, false), |(r, _)| (r.trim(), true));
        if self.other.contains(root) || self.own.contains(root) {
            return true;
        }
        if self.sdk.contains(root) {
            return false;
        }
        // `import a` is not kept as an import of its own, so in Python a module
        // is known by its usual name.
        if dotted && lang == Lang::Python {
            return !PYTHON_SDKS.contains(&root.to_ascii_lowercase().as_str());
        }
        self.star
    }
}

/// The class that a JavaScript module exports as its default.
fn default_export(module: &str) -> Option<&'static str> {
    Some(match module {
        "openai" => "OpenAI",
        "@anthropic-ai/sdk" => "Anthropic",
        "groq-sdk" => "Groq",
        "@anthropic-ai/bedrock-sdk" => "AnthropicBedrock",
        "@anthropic-ai/vertex-sdk" => "AnthropicVertex",
        _ => return None,
    })
}

/// The package name that a rule for Go calls, by its import path.
fn go_package(path: &str) -> Option<&'static str> {
    [
        ("github.com/openai/openai-go", "openai"),
        ("github.com/sashabaranov/go-openai", "openai"),
        ("github.com/anthropics/anthropic-sdk-go", "anthropic"),
        ("google.golang.org/genai", "genai"),
        ("github.com/ollama/ollama/api", "api"),
        ("github.com/cohere-ai/cohere-go/v2/client", "client"),
    ]
    .into_iter()
    .find(|(p, _)| path.strip_prefix(p).is_some_and(|v| v.is_empty() || v.strip_prefix("/v").is_some_and(|n| n.parse::<u8>().is_ok())))
    .map(|(_, name)| name)
}

/// The callees that `imports` give the client of `c` under a name that its
/// own pattern does not have (`from openai import OpenAI as LLM`, `import AI
/// from "openai"`, `from mistralai import Mistral`): patterns in which the
/// group `name` is one of the names beside them. The patterns are as few as
/// the rules, so a file full of imports is still read once.
fn renamed<'i>(c: &Compiled, imports: &'i BTreeSet<Import>) -> BTreeMap<String, BTreeSet<&'i str>> {
    const NAME: &str = r"(?P<name>[\w$]+)";
    let mut out: BTreeMap<String, BTreeSet<&'i str>> = BTreeMap::new();
    for i in imports {
        let mut add = |pattern: String, i: &'i Import| {
            out.entry(pattern).or_default().insert(i.bound.as_str());
        };
        let last = i.module.rsplit('.').next().unwrap_or_default();
        match c.rule.lang {
            Lang::Python => {
                // `mistralai\.Mistral`: the module and the class of a rule.
                let split = c.rule.re.split_once(r"\.").filter(|(m, _)| m.starts_with(|c: char| c.is_ascii_lowercase()));
                if let Some((module, class)) = split {
                    let module = module.split('(').next().unwrap_or(module);
                    // The module under another name: `import mistralai as m`,
                    // `from google import genai as g`.
                    let known = if i.name.is_empty() { last } else { i.name.as_str() };
                    if i.bound != known && known == module {
                        add(format!(r"{NAME}\.{class}"), i);
                    }
                    if i.module.split('.').any(|m| m == module) && full(class).is_match(&i.name) {
                        add(NAME.into(), i);
                    }
                } else if i.name != i.bound
                    && !i.name.is_empty()
                    && full(c.rule.re).is_match(&i.name)
                    && c.gate.as_ref().is_none_or(|g| g.is_match(&i.module))
                {
                    add(NAME.into(), i);
                }
            }
            Lang::Js => {
                let name = if i.name == "default" { default_export(&i.module).unwrap_or_default() } else { i.name.as_str() };
                if name.is_empty() || name == i.bound {
                    continue;
                }
                if full(c.rule.re).is_match(&format!("new {name}")) {
                    add(format!(r"new\s+{NAME}"), i);
                } else if full(c.rule.re).is_match(name) {
                    add(NAME.into(), i);
                }
            }
            Lang::CSharp => {
                if i.name != i.bound && full(c.rule.re).is_match(&format!("new {}", i.name)) {
                    add(format!(r"new\s+{NAME}"), i);
                    add(target_typed(NAME), i);
                }
            }
            Lang::Go => {
                if let Some(name) = go_package(&i.module).filter(|n| *n != i.bound) {
                    match c.rule.re.strip_prefix(name).and_then(|r| r.strip_prefix(r"\.")) {
                        // Called by its own name alone.
                        Some(function) if i.bound == "." => {
                            out.entry(format!("(?P<name>){function}")).or_default().insert("");
                        }
                        Some(function) => add(format!(r"{NAME}\.{function}"), i),
                        None => {}
                    }
                }
            }
            Lang::Rust if c.rule.gate == RS_ASYNC_OPENAI => add(c.rule.re.replacen("Client", NAME, 1), i),
            _ => {}
        }
    }
    out
}

/// A pattern for all of a text. The patterns of [`RULES`] are few and each
/// is made once.
fn full(re: &'static str) -> &'static Regex {
    static FULL: LazyLock<BTreeMap<&'static str, Regex>> = LazyLock::new(|| {
        let class = |r: &'static str| r.split_once(r"\.").map(|(_, c)| c);
        RULES
            .iter()
            .flat_map(|r| [Some(r.re), class(r.re)])
            .flatten()
            .filter_map(|re| Some((re, Regex::new(&format!("^(?:{re})$")).ok()?)))
            .collect()
    });
    static NEVER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[^\s\S]").expect("never"));
    FULL.get(re).unwrap_or(&NEVER)
}

/// C# since version 9: a declaration whose type is the class and whose value
/// is `new(...)`.
fn target_typed(class: &str) -> String {
    format!(r"{class}\??\s+\w+\s*(?:\{{[^{{}}]{{0,200}}\}}\s*)?=\s*new")
}

/// What follows a callee: the `(` of its arguments in group 2. C# may
/// construct with an object initialiser alone (`new XBuilder { ... }`), and
/// JavaScript without any arguments (`new OpenAI;`).
fn opening(rule: &ClientRule) -> &'static str {
    match rule.lang {
        Lang::CSharp => r"([({])",
        Lang::Js if rule.re.starts_with("new") => r"(?:(\()|[;,)\]}\n]|$)",
        _ => r"(\()",
    }
}

/// The pattern of the callees `callee` of a rule, with what opens the call.
fn callee_regex(rule: &ClientRule, callee: &str) -> Result<Regex, regex::Error> {
    // Java's classes also go by their full name.
    let package = if rule.lang == Lang::Jvm { r"(?:[a-z_][\w$]*\s*\.\s*)*" } else { "" };
    Regex::new(&format!(r"(?:^|[^A-Za-z0-9_.$])({package}(?:{callee}))\s*{}", opening(rule)))
}

static COMPILED: LazyLock<Vec<Compiled>> = LazyLock::new(|| {
    RULES
        .iter()
        .map(|rule| {
            let words: &[&str] = match rule.url {
                Url::None => &[],
                Url::Named(w) | Url::FirstOr(w) => w,
            };
            let gate = match rule.gate {
                Gate::None => None,
                Gate::File(re) => Some(Regex::new(re).expect("gate regex")),
                Gate::PyImport(module) => Some(Regex::new(&format!(r"^(?:{module})$")).expect("module regex")),
            };
            let own = match (rule.lang, rule.re.strip_prefix(r"new\s+")) {
                (Lang::CSharp, Some(class)) => format!("{}|{}", rule.re, target_typed(class)),
                _ => rule.re.to_string(),
            };
            Compiled {
                rule,
                callee: callee_regex(rule, &own).expect("callee regex"),
                words: (!words.is_empty()).then(|| Regex::new(&format!(r"\b(?:{})\b", words.join("|"))).expect("word regex")),
                gate,
            }
        })
        .collect()
});

/// Environment reads with a literal name, in every supported language:
/// `os.environ["N"]`, `os.environ.get("N")`, `os.getenv("N")`,
/// `process.env.N`, `process.env["N"]`, `os.Getenv("N")`,
/// `os.LookupEnv("N")`, `System.getenv("N")`,
/// `Environment.GetEnvironmentVariable("N")`, `env::var("N")`.
static ENV_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?:os\.environ\.get|os\.getenv|os\.Getenv|os\.LookupEnv|System\.getenv|Environment\.GetEnvironmentVariable|env\s*::\s*var(?:_os)?)\s*\(\s*["']([A-Z][A-Z0-9_]{1,63})["']"#,
        r#"|os\.environ\s*\[\s*["']([A-Z][A-Z0-9_]{1,63})["']"#,
        r#"|process\.env(?:\.([A-Z][A-Z0-9_]{1,63})\b|\s*\[\s*["']([A-Z][A-Z0-9_]{1,63})["'])"#,
    ))
    .expect("env regex")
});

/// The known AI environment variables `text` reads, sorted, each once.
pub fn env_reads(text: &str) -> Vec<String> {
    let mut out: Vec<String> = ENV_RE
        .captures_iter(text)
        .filter_map(|c| (1..=4).find_map(|i| c.get(i)).map(|m| m.as_str()))
        .filter(|n| known_env(n))
        .map(str::to_string)
        .collect();
    out.sort();
    out.dedup();
    out
}

/// A source file prepared for matching: what is code, and which brackets
/// belong together. All offsets are byte offsets of the file.
struct Code<'a> {
    lang: Lang,
    raw: &'a str,
    /// The file with comments as spaces, string literals as `"` and every
    /// other non-ASCII character as a letter or a control character: ASCII,
    /// same length. Structure (callees, brackets, names) is read here.
    mask: String,
    /// The file with comments as spaces, string literals kept.
    kept: String,
    /// The closing bracket of every opening bracket in code that has one.
    close: BTreeMap<usize, usize>,
    analysis: Option<&'a ast::Analysis>,
    rebound: Rebound,
    /// See [`repointed`].
    repointed: BTreeSet<String>,
    /// See [`Code::address_words`].
    address_words: OnceCell<Vec<Range<usize>>>,
}

/// How a byte range of a file is read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Code,
    Text,
    Comment,
}

impl<'a> Code<'a> {
    fn new(lang: Lang, raw: &'a str, analysis: Option<&'a ast::Analysis>) -> Self {
        let mut mask: Vec<u8> = Vec::with_capacity(raw.len());
        let mut kept = String::with_capacity(raw.len());
        let lines = if analysis.is_none() { text_ranges(lang, raw) } else { Vec::new() };
        let mut next = 0usize;
        for (o, ch) in raw.char_indices() {
            let class = match analysis {
                Some(a) if a.in_comment(o) => Class::Comment,
                Some(a) if a.in_text(o) => Class::Text,
                Some(_) => Class::Code,
                None => {
                    while lines.get(next).is_some_and(|(r, _)| r.end <= o) {
                        next += 1;
                    }
                    lines.get(next).filter(|(r, _)| r.start <= o).map_or(Class::Code, |(_, c)| *c)
                }
            };
            let blank = matches!(ch, '\n' | '\r');
            let byte = match class {
                Class::Comment if !blank => b' ',
                Class::Text if !blank => b'"',
                _ if ch.is_ascii() => ch as u8,
                _ if ch.is_whitespace() => b' ',
                _ if ch.is_alphanumeric() => b'a',
                _ => 1,
            };
            mask.extend(std::iter::repeat_n(byte, ch.len_utf8()));
            if class == Class::Comment && !blank {
                kept.extend(std::iter::repeat_n(' ', ch.len_utf8()));
            } else {
                kept.push(ch);
            }
        }
        // A line continuation (`OpenAI \` and the rest on the next line) is
        // white space.
        if lang == Lang::Python {
            for i in 0..mask.len() {
                if mask[i] == b'\\' && matches!(&mask[i + 1..], [b'\n', ..] | [b'\r', b'\n', ..]) {
                    mask[i] = b' ';
                }
            }
        }
        let close = brackets(&mask, analysis.is_none());
        // Every byte pushed is ASCII.
        let mask = String::from_utf8(mask).unwrap_or_default();
        let rebound = if analysis.is_some() { Rebound::of(lang, &mask) } else { Rebound::default() };
        let repointed = repointed(lang, &mask, &kept, &close);
        Code { lang, raw, mask, kept, close, analysis, rebound, repointed, address_words: OnceCell::new() }
    }

    /// The names of the file that speak of an address
    /// ([`speaks_of_an_address`]), in order. Each name is looked at once,
    /// however many calls it stands in.
    fn address_words(&self) -> &[Range<usize>] {
        static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z_$][\w$]*").expect("name"));
        self.address_words
            .get_or_init(|| NAME.find_iter(&self.kept).filter(|m| speaks_of_an_address(m.as_str())).map(|m| m.range()).collect())
    }

    fn at(&self, o: usize) -> Option<u8> {
        self.mask.as_bytes().get(o).copied()
    }

    /// The first offset at or after `o` that is not white space.
    fn skip(&self, mut o: usize) -> usize {
        while self.at(o).is_some_and(|b| b.is_ascii_whitespace()) {
            o += 1;
        }
        o
    }

    /// The last character before `o` that is not white space.
    fn before(&self, o: usize) -> Option<u8> {
        self.mask[..o].bytes().rev().find(|b| !b.is_ascii_whitespace())
    }

    /// Whether nothing but a closing bracket, a separator or the end follows
    /// at `o`: the value before it is the whole value.
    fn ends_value(&self, o: usize) -> bool {
        self.at(self.skip(o)).is_none_or(|b| matches!(b, b',' | b')' | b'}' | b']' | b';'))
    }

    /// The top-level arguments in `r`, split at `,`. A trailing comma adds
    /// none.
    fn split(&self, r: Range<usize>) -> Vec<Range<usize>> {
        let mut out = Vec::new();
        let (mut start, mut i) = (r.start, r.start);
        while i < r.end {
            match self.at(i) {
                Some(b',') => {
                    out.push(start..i);
                    start = i + 1;
                }
                Some(b'(' | b'[' | b'{') => i = self.close.get(&i).copied().unwrap_or(r.end).min(r.end),
                _ => {}
            }
            i += 1;
        }
        out.push(start..r.end);
        out.retain(|a| !self.mask[a.clone()].trim().is_empty());
        out
    }

    /// The calls chained to an expression that ends at `end`
    /// (`.name(...).other(...)`): their names and where the chain ends.
    /// `None` when a link does not close.
    fn chain(&self, end: usize) -> Option<(Vec<&str>, usize)> {
        let (mut names, mut end) = (Vec::new(), end);
        loop {
            aegisq_core::clock::tick();
            let dot = self.skip(end);
            if self.at(dot) != Some(b'.') {
                return Some((names, end));
            }
            let start = self.skip(dot + 1);
            let mut stop = start;
            while self.at(stop).is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_') {
                stop += 1;
            }
            let open = self.skip(stop);
            if stop == start || self.at(open) != Some(b'(') {
                return Some((names, end));
            }
            end = self.close.get(&open)? + 1;
            names.push(&self.mask[start..stop]);
        }
    }

    /// The offset of the value a base URL word names: `word` is where the
    /// word was found. `None` when it is not a named argument, a property or
    /// a builder method there (a shorthand property, a use of a variable of
    /// that name, a word in a string).
    fn marker_value(&self, word: Range<usize>) -> Option<usize> {
        let quoted = self.at(word.start) == Some(b'"');
        let (key, after) = if quoted {
            // `{"base_url": ...}`: the whole string is the key.
            let raw = self.raw.as_bytes();
            let q = word.start.checked_sub(1).map(|i| raw[i]).filter(|q| matches!(q, b'"' | b'\''))?;
            if !matches!(self.lang, Lang::Js | Lang::Python) || raw.get(word.end) != Some(&q) {
                return None;
            }
            (word.start - 1, word.end + 1)
        } else {
            (word.start, word.end)
        };
        let method = matches!(self.lang, Lang::Jvm | Lang::Rust) || (self.lang == Lang::Go && self.mask[word.clone()].starts_with("With"));
        let prev = self.before(key)?;
        if !(if method { prev == b'.' } else { matches!(prev, b'(' | b',' | b'{') }) {
            return None;
        }
        let sep = self.skip(after);
        let follows = self.at(sep + 1);
        let want = match self.lang {
            _ if method => b'(',
            Lang::Python if !quoted => b'=',
            Lang::CSharp => b'=',
            _ => b':',
        };
        (self.at(sep) == Some(want) && !matches!(follows, Some(b'=' | b'>' | b':'))).then_some(sep + 1)
    }

    /// The base URL at `at`, and where its value ends: one whole string
    /// literal, a constant of the file bound to one, or a URL constructor
    /// around either (`new Uri(...)` in C#, `URI.create(...)` in Java,
    /// `Url::parse(...)` in Rust) with no other argument that could change
    /// the host.
    /// Nothing is read past `limit`, the end of the call: a quote that is not
    /// closed there would be looked for in the whole file, once for each call
    /// (U5A-1).
    fn url_value(&self, at: usize, limit: usize) -> Option<(AiEndpoint, usize)> {
        static WRAP: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"^(?:new\s+(?:System\s*\.\s*)?Uri|URI\s*\.\s*create|(?:url\s*::\s*)?Url\s*::\s*parse)\s*\(").expect("wrap")
        });
        static KIND: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(?:,\s*UriKind\s*\.\s*\w+\s*)?$").expect("kind"));
        static UNWRAP: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r#"^\s*(?:\?|\.\s*unwrap\s*\(\s*\)|\.\s*expect\s*\(\s*"+\s*\))"#).expect("unwrap"));
        let at = self.skip(at);
        if let Some(m) = WRAP.find(&self.mask[at..]) {
            let open = at + m.end() - 1;
            let close = *self.close.get(&open)?;
            let (e, end) = self.plain_value(open + 1, limit.min(close))?;
            KIND.find(self.mask.get(end..close)?)?;
            let end = match self.lang {
                Lang::Rust => close + 1 + UNWRAP.find(&self.mask[close + 1..]).map_or(0, |m| m.end()),
                _ => close + 1,
            };
            return self.ends_value(end).then_some((e, end));
        }
        self.plain_value(at, limit).filter(|(_, end)| self.ends_value(*end))
    }

    /// A string literal at `at`, or an identifier the file binds to one.
    fn plain_value(&self, at: usize, limit: usize) -> Option<(AiEndpoint, usize)> {
        let at = self.skip(at);
        let raw = self.raw.as_bytes().get(at..limit)?;
        if let Some(prefix) = raw.iter().take(4).position(|b| matches!(b, b'"' | b'\'' | b'`')) {
            // Whether a text starts there at all, and whether the language has
            // such a prefix, before its end is looked for.
            let known = |b: &u8| match self.lang {
                Lang::Python => b"rRbBuU".contains(b),
                Lang::Rust => b"rb#".contains(b),
                Lang::CSharp => *b == b'@',
                _ => false,
            };
            let is_text = matches!(self.at(at + prefix), Some(b'"' | b'`'));
            if is_text && raw[..prefix].iter().all(known) {
                let l = literal(self.raw.get(at..limit)?)?;
                return Some((absolute(l.content)?, at + l.end));
            }
        }
        let id = identifier_at(&self.mask[at..])?;
        if self.rebound.contains(id) {
            return None;
        }
        // A long text can be the constant of many calls.
        let (bound, _) = self.analysis?.constant_at(id, at)?;
        let bound = Some(bound).filter(|b| b.len() <= 2 * MAX_URL)?;
        Some((absolute(literal_at(bound)?)?, at + id.len()))
    }
}

/// A longer text is no address.
const MAX_URL: usize = 4096;

/// The endpoint of a literal's source text. An escape is not decoded, so a
/// literal with a backslash is not read: `"https://gw.example\x2eevil"`
/// names another host than its text.
fn absolute(content: &str) -> Option<AiEndpoint> {
    if content.len() > MAX_URL {
        return None;
    }
    let url = content.trim();
    (!url.contains(|c: char| c == '\\' || c.is_control())).then(|| normalise(url))?
}

/// The matching bracket of every bracket in `mask`. A bracket closed by
/// another kind means the text is not what it seems: everything open there
/// stays unclosed. With `by_line` (no syntax analysis, so a stray quote can
/// hide a bracket) a pair must be on one line.
fn brackets(mask: &[u8], by_line: bool) -> BTreeMap<usize, usize> {
    let mut close = BTreeMap::new();
    let mut open: Vec<(u8, usize)> = Vec::new();
    for (i, b) in mask.iter().enumerate() {
        match b {
            b'(' => open.push((b')', i)),
            b'[' => open.push((b']', i)),
            b'{' => open.push((b'}', i)),
            b')' | b']' | b'}' => match open.pop() {
                Some((want, at)) if want == *b => {
                    close.insert(at, i);
                }
                _ => open.clear(),
            },
            b'\n' if by_line => open.clear(),
            _ => {}
        }
    }
    close
}

/// Names a file may bind in ways the constant bookkeeping of
/// [`ast::Analysis::constant`] does not see: an import, `with ... as`, `:=`,
/// a pointer taken in Go (`flag.StringVar(&gw, ...)`). A constant of such a
/// name is not resolved.
#[derive(Default)]
struct Rebound {
    /// `from m import *`, `globals()[...]`: any name may be rebound.
    any: bool,
    names: BTreeSet<String>,
}

impl Rebound {
    fn of(lang: Lang, mask: &str) -> Self {
        static PYTHON_ANY: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\bimport\s*\*|\b(?:globals|locals|vars|exec)\s*\(").expect("rebind any"));
        static PYTHON: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r"(?m)\bimport\b\s*(\(|[^\n]*)|\bas\s+(\(|\w+)|(\w+)\s*:=|\b(?:def|class)\s+(\w+)|\b(for)\b|^[ \t]*case\s([^\n]*)|^[ \t]*type\s+(\w+)",
            )
            .expect("rebind")
        });
        static JVM: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(\([\w\s,.<>\[\]]*\)|\w+)\s*->|\binstanceof\s+(?:final\s+)?[\w.<>]+\s+(\w+)|\btry\s*\(([^)]*)").expect("rebind")
        });
        static GO: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"&\s*(\w+)|\b(?:switch|case)\s+([\w\s,]*?)\s*:?=|([\w \t,]+?)\s*:?=\s*<-").expect("rebind"));
        let re: &Regex = match lang {
            Lang::Python => &PYTHON,
            Lang::Jvm => &JVM,
            Lang::Go => &GO,
            _ => return Rebound::default(),
        };
        let mut names = BTreeSet::new();
        // A list in brackets and the names of a `for` are read here and not by
        // the pattern: with many that never end, each search would read to the
        // end (V6-4).
        let (mut from, mut open) = (0, false);
        while let Some(caps) = re.captures_at(mask, from) {
            aegisq_core::clock::tick();
            let Some(whole) = caps.get(0) else { break };
            from = whole.end().max(from + 1);
            for group in caps.iter().skip(1).flatten() {
                let mut text = group.as_str();
                if text == "(" {
                    let rest = &mask[group.end()..];
                    let close = if open { None } else { rest.find(')') };
                    open = close.is_none();
                    // Without an end, the names on its line.
                    let len = close.unwrap_or_else(|| rest.find('\n').unwrap_or(rest.len()));
                    text = &rest[..len];
                    from = group.end() + len;
                } else if lang == Lang::Python && text == "for" && group.start() == whole.start() {
                    text = loop_names(&mask[group.end()..]);
                } else if lang == Lang::Python {
                    // An `import` or a `case` that goes on in the next line.
                    let mut end = group.end();
                    while mask[..end].trim_end_matches('\r').ends_with('\\') && end < mask.len() {
                        end = mask[end + 1..].find('\n').map_or(mask.len(), |i| end + 1 + i);
                    }
                    text = &mask[group.start()..end];
                    from = from.max(end);
                }
                names.extend(text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).map(str::to_string));
            }
            if from > mask.len() {
                break;
            }
        }
        Rebound { any: lang == Lang::Python && PYTHON_ANY.is_match(mask), names }
    }

    fn contains(&self, name: &str) -> bool {
        self.any || self.names.contains(name)
    }
}

/// What stands between a Python `for` and its `in`: over lines only in
/// brackets, and never into another `for`.
fn loop_names(rest: &str) -> &str {
    let (mut depth, mut word) = (0usize, 0usize);
    for (i, c) in rest.char_indices() {
        if c.is_alphanumeric() || c == '_' {
            continue;
        }
        if matches!(&rest[word..i], "in" | "for") {
            return &rest[..word];
        }
        word = i + c.len_utf8();
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.saturating_sub(1),
            '\n' if depth > 0 => {}
            ':' | '\n' => return &rest[..i],
            _ => {}
        }
    }
    rest
}

/// A string literal at the start of a text.
struct Literal<'a> {
    content: &'a str,
    /// Where it ends, after the closing quote.
    end: usize,
}

/// The string literal `s` starts with, or `None` when it does not start with
/// a plain one (an interpolated string and an unterminated literal are not
/// plain).
fn literal(s: &str) -> Option<Literal<'_>> {
    // Prefixes: Python (r, b, u, f), C# (@, $), Rust (r#, b).
    // Looked for near the start only: `s` can be the rest of the file.
    let prefix_len = s.bytes().take(4).position(|b| matches!(b, b'"' | b'\'' | b'`'))?;
    let prefix = &s[..prefix_len];
    if !prefix.chars().all(|c| matches!(c, 'r' | 'R' | 'b' | 'B' | 'u' | 'U' | '@' | '#')) {
        return None;
    }
    let rest = &s.as_bytes()[prefix_len..];
    let hashes = prefix.chars().filter(|c| *c == '#').count();
    let q = rest[0];
    let open = if rest.len() >= 6 && rest[1] == q && rest[2] == q { 3 } else { 1 };
    let close: Vec<u8> = std::iter::repeat_n(q, open).chain(std::iter::repeat_n(b'#', hashes)).collect();
    let raw = prefix.contains(['r', 'R', '@']);
    let mut i = open;
    while i < rest.len() {
        if !raw && rest[i] == b'\\' {
            i += 2;
            continue;
        }
        // Compared as bytes: `i` need not be a character boundary. A match
        // is one, since a quote is ASCII.
        if rest[i..].starts_with(&close) {
            let content = s.get(prefix_len + open..prefix_len + i)?;
            // A template literal with a placeholder is not plain.
            if q == b'`' && content.contains("${") {
                return None;
            }
            return Some(Literal { content, end: prefix_len + i + close.len() });
        }
        i += 1;
    }
    None
}

/// The content of a string literal that is the whole value at the start of
/// `s`: what follows it is a separator, a closing bracket or the end. A
/// concatenation, a method on the literal, a conditional or a second literal
/// after it is not the whole value.
fn literal_at(s: &str) -> Option<&str> {
    let s = s.trim_start();
    let l = literal(s)?;
    let after = s[l.end..].trim_start();
    (after.is_empty() || after.starts_with([',', ')', '}', ']', ';'])).then_some(l.content)
}

/// An identifier at the start of `s` that is the whole value (followed by
/// a delimiter or the end), such as `GATEWAY_URL` in `base_url=GATEWAY_URL)`.
fn identifier_at(s: &str) -> Option<&str> {
    let s = s.trim_start();
    let end = s.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(s.len());
    let id = &s[..end];
    let after = s[end..].trim_start();
    let starts_ok = id.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
    let whole = after.is_empty() || after.starts_with([',', ')', '}', ';', ']']);
    (starts_ok && whole).then_some(id)
}

/// Whether `host` (normalised, lower-case) is a built-in AI provider API
/// host: a row of the endpoint table ([`endpoint::HOSTS`]), exact or by
/// its fixed label pattern, other than the loopback rule (a local model
/// server is not a provider API).
pub fn is_provider_host(host: &str) -> bool {
    endpoint::lookup(host, None).is_some()
}

/// The route of a resolved base URL: `provider` for a provider host,
/// `other-host` otherwise (and `gateway` later, [`apply_gateway_hosts`]).
fn explicit(e: AiEndpoint) -> (AiRoute, Option<AiEndpoint>) {
    let r = if is_provider_host(&e.host) { AiRoute::Provider } else { AiRoute::OtherHost };
    (r, Some(e))
}

/// One client construction: where its parts are.
struct Call {
    /// The offset of the callee.
    callee: usize,
    /// The bracket that opens the arguments; `None` for `new OpenAI;`.
    open: Option<usize>,
}

/// The parts of a call that are read for its route.
struct Scope<'a> {
    /// Between the call's brackets.
    args: Range<usize>,
    /// The arguments and what belongs to the constructor after them: the
    /// builder chain (Java, Rust), the object initialiser (C#).
    all: Range<usize>,
    /// The names of the chained calls.
    chain: Vec<&'a str>,
    /// Where the callee starts, and where the constructor ends.
    callee: usize,
    end: usize,
}

/// What a call reads, or `None` when it is not closed or longer than
/// [`MAX_SCOPE`].
fn scope<'a>(code: &'a Code<'_>, call: &Call) -> Option<Scope<'a>> {
    let Some(open) = call.open else {
        return Some(Scope { args: 0..0, all: 0..0, chain: Vec::new(), callee: call.callee, end: call.callee });
    };
    let close = *code.close.get(&open)?;
    let args = open + 1..close;
    let (chain, end) = match code.lang {
        Lang::Jvm | Lang::Rust => code.chain(close + 1)?,
        Lang::CSharp if code.at(open) == Some(b'(') && code.at(code.skip(close + 1)) == Some(b'{') => {
            (Vec::new(), code.close.get(&code.skip(close + 1))? + 1)
        }
        _ => (Vec::new(), close),
    };
    (end - open <= MAX_SCOPE).then_some(Scope { all: args.start..end, end: end.max(close + 1), args, chain, callee: call.callee })
}

/// The route of a call, and the endpoint when the base URL resolves. A base
/// URL counts only when the call names it once, as its own argument.
fn route(c: &Compiled, code: &Code<'_>, origin: &Origin, callee: &str, s: &Scope<'_>) -> (AiRoute, Option<AiEndpoint>) {
    const UNRESOLVED: (AiRoute, Option<AiEndpoint>) = (AiRoute::Unresolved, None);
    if origin.foreign(code.lang, callee) {
        return UNRESOLVED;
    }
    // A C# client's options are an argument of their own, whose initialiser
    // is read below; the other arguments cannot name another base URL.
    if code.lang != Lang::CSharp && opaque(c.rule, code, callee, s) {
        return UNRESOLVED;
    }
    // What carries the requests, or changes the client, decides where they
    // go, whatever base URL stands beside it.
    if own_transport(code, s) || moved(c, code, s) || other_address(c, code, s) {
        return UNRESOLVED;
    }
    let mentions: Vec<Range<usize>> = c
        .words
        .iter()
        .flat_map(|w| w.find_iter(&code.kept[s.all.clone()]))
        .map(|m| s.all.start + m.start()..s.all.start + m.end())
        .collect();
    if !mentions.is_empty() {
        let mut markers = mentions.iter().filter_map(|m| Some((m, code.marker_value(m.clone())?)));
        let (Some((word, value)), None) = (markers.next(), markers.next()) else { return UNRESOLVED };
        let Some((e, end)) = code.url_value(value, s.all.end) else { return UNRESOLVED };
        // The same word elsewhere in the call: a second base URL, or one
        // set through an object the call does not show.
        let elsewhere = mentions.iter().any(|m| m != word && !(value <= m.start && m.end <= end));
        // `fromEnv()` in a builder chain may replace what it follows.
        let own = Open::at_start(s).own_argument(code, s, word.start) == Some(true);
        if elsewhere || !own || s.chain.contains(&"fromEnv") {
            return UNRESOLVED;
        }
        return explicit(e);
    }
    if let Url::FirstOr(_) = c.rule.url {
        if let Some(first) = code.split(s.args.clone()).first().and_then(|a| positional(code, a.clone())) {
            return code.url_value(first, s.all.end).map_or(UNRESOLVED, |(e, _)| explicit(e));
        }
    }
    if c.rule.no_default || (code.lang == Lang::CSharp && opaque(c.rule, code, callee, s)) {
        return UNRESOLVED;
    }
    (AiRoute::DefaultProvider, None)
}

/// Whether an argument of the call, by its name, says where requests go and
/// is not one of the rule's own words for the base URL (U45X-3): `api_url=`,
/// `openai_api_base=`, `websocket_base_url=`, `basePath:`, or one of the
/// SDKs' own that choose another service (`provider`, `profile`).
fn other_address(c: &Compiled, code: &Code<'_>, s: &Scope<'_>) -> bool {
    /// More such words than any call has: some are nested ones.
    const MAX_WORDS: usize = 16;
    let own: &[&str] = match c.rule.url {
        Url::None => &[],
        Url::Named(w) | Url::FirstOr(w) => w,
    };
    let words = code.address_words();
    let words = &words[words.partition_point(|w| w.start < s.all.start)..];
    let mut open = Open::at_start(s);
    let mut seen = 0;
    for word in words.iter().take_while(|w| w.end <= s.all.end).filter(|w| !own.contains(&&code.kept[(*w).clone()])) {
        // `{apiUrl}` gives a property its own name.
        let short = || {
            code.lang == Lang::Js
                && code.at(word.start) != Some(b'"')
                && matches!(code.before(word.start), Some(b'{' | b','))
                && matches!(code.at(code.skip(word.end)), Some(b',' | b'}'))
        };
        if code.marker_value(word.clone()).is_none() && !short() {
            continue;
        }
        seen += 1;
        // Where that is not known, the name counts.
        if seen > MAX_WORDS || open.own_argument(code, s, word.start) != Some(false) {
            return true;
        }
    }
    false
}

fn speaks_of_an_address(name: &str) -> bool {
    const WORDS: &[&str] = &["base", "url", "uri", "endpoint", "host", "server", "domain", "address", "gateway", "proxy", "residency"];
    /// Words that have one of these in them and are none.
    const OTHER: &[&str] = &["database", "base64", "codebase", "securi", "observer", "curl"];
    const SERVICES: &[&str] = &["provider", "config", "profile", "middleware"];
    let mut name = name.to_ascii_lowercase();
    if SERVICES.contains(&name.as_str()) {
        return true;
    }
    for o in OTHER {
        name = name.replace(o, "");
    }
    WORDS.iter().any(|w| name.contains(w))
}

/// Where the value of a first argument starts that is the URL by its
/// position: `None` for a Python keyword argument. A C# argument name is
/// skipped (`new OllamaApiClient(uri: ...)`).
fn positional(code: &Code<'_>, arg: Range<usize>) -> Option<usize> {
    static KEYWORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*\w+\s*=[^=]").expect("keyword"));
    static NAMED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*\w*(?i:uri|url|endpoint)\w*\s*:").expect("named"));
    let text = &code.mask[arg.clone()];
    match code.lang {
        Lang::Python if KEYWORD.is_match(text) => None,
        Lang::CSharp => Some(arg.start + NAMED.find(text).map_or(0, |m| m.end())),
        _ => Some(arg.start),
    }
}

/// The brackets of a call that are open at one place of it. The places are
/// asked for from left to right, so that every byte and every bracket is
/// looked at once for all the words of the call (X3-1).
struct Open {
    /// How far the call is read.
    at: usize,
    open: Vec<usize>,
    /// How many of `open`, from the outermost, are known to be options
    /// containers.
    fit: usize,
    /// What [`container`] said of the one after them, when it is none.
    misfit: Option<Option<bool>>,
}

impl Open {
    fn at_start(s: &Scope<'_>) -> Self {
        Open { at: s.all.start, open: Vec::new(), fit: 0, misfit: None }
    }

    /// Whether the word at `at` is the call's own argument: at its argument
    /// level, or in options containers only ([`container`]). `None` when that
    /// is not known. Nothing is read of what stands in a bracket that is no
    /// container.
    fn own_argument(&mut self, code: &Code<'_>, s: &Scope<'_>, at: usize) -> Option<bool> {
        for (i, b) in code.mask[self.at..at].bytes().enumerate() {
            match b {
                b'(' | b'[' | b'{' => self.open.push(self.at + i),
                b')' | b']' | b'}' => {
                    self.open.pop();
                    if self.open.len() <= self.fit {
                        self.misfit = None;
                        self.fit = self.open.len();
                    }
                }
                _ => {}
            }
        }
        self.at = at;
        while self.misfit.is_none() {
            let Some(open) = self.open.get(self.fit) else { return Some(true) };
            match container(code, s, *open) {
                Some(true) => self.fit += 1,
                other => self.misfit = Some(other),
            }
        }
        self.misfit.flatten()
    }
}

/// Whether the bracket at `open` holds the client's own options: the object
/// argument in JavaScript, `http_options=types.HttpOptions(` in Python,
/// `&genai.ClientConfig{HTTPOptions: genai.HTTPOptions{` in Go,
/// `.httpOptions(` in Java, `new OpenAIClientOptions {` in C#. `None` when
/// what stands before the bracket is longer than [`MAX_LABEL`].
fn container(code: &Code<'_>, s: &Scope<'_>, open: usize) -> Option<bool> {
    static LABELS: LazyLock<Vec<(Lang, u8, Regex)>> = LazyLock::new(|| {
        [
            (
                Lang::Python,
                b'(',
                r"\b(?:http_options|client_options)\s*=\s*(?:\w+\s*\.\s*)*(?:HttpOptions|HttpOptionsDict|ClientOptions)\s*$",
            ),
            (Lang::Python, b'{', r"\b(?:http_options|client_options)\s*=\s*$"),
            (Lang::Js, b'{', r#"^\s*$|\bhttpOptions["']?\s*:\s*$"#),
            (Lang::Go, b'{', r"(?:^|,)\s*&?\s*(?:\w+\s*\.\s*)?ClientConfig\s*$|\bHTTPOptions\s*:\s*(?:\w+\s*\.\s*)?HTTPOptions\s*$"),
            (Lang::Jvm, b'(', r"\.\s*httpOptions\s*$"),
            (Lang::CSharp, b'{', r"\bnew\s+(?:[\w.]*(?:Options|Builder)\s*)?(?:\(\s*\)\s*)?$"),
        ]
        .into_iter()
        .map(|(lang, bracket, re)| (lang, bracket, Regex::new(re).expect("container regex")))
        .collect()
    });
    // The object initialiser right after the constructor's arguments.
    if code.lang == Lang::CSharp && open > s.args.end {
        return Some(code.mask[s.args.end + 1..open].trim().is_empty());
    }
    let mut labels = LABELS.iter().filter(|(lang, b, _)| *lang == code.lang && code.at(open) == Some(*b)).peekable();
    if labels.peek().is_none() {
        return Some(false);
    }
    // Only back to the first character that no label has in it, which is read
    // too: Go's label may follow a comma. All of the text before, read for
    // each bracket, took minutes for a small file (X3-1).
    let part = |c: char| {
        c.is_ascii_alphanumeric()
            || !c.is_ascii()
            || c.is_whitespace()
            || matches!(c, '_' | '.' | '=' | ':' | '&' | '"' | '\'')
            || (code.lang == Lang::CSharp && matches!(c, '(' | ')'))
    };
    let before = &code.kept[s.args.start..open];
    let (mut from, mut cut) = (before.len(), false);
    for (i, c) in before.char_indices().rev() {
        from = i;
        cut = i > 0 && part(c) && before.len() - i >= MAX_LABEL;
        if cut || !part(c) {
            break;
        }
    }
    let fits = labels.any(|(_, _, re)| re.is_match_at(before, from));
    (fits || !cut).then_some(fits)
}

/// A longer text before a bracket is not read back to its start.
const MAX_LABEL: usize = 256;

/// Whether a call may take a base URL it does not show: `**kwargs`, a
/// spread, an options object passed by name, an argument of an unknown kind,
/// a name written with an escape.
fn opaque(rule: &ClientRule, code: &Code<'_>, callee: &str, s: &Scope<'_>) -> bool {
    /// A key written with an escape (`"base\u005furl": ...`).
    static ESCAPED_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"\\[^"'\n]*["']\s*:"#).expect("escaped key"));
    let all = &code.mask[s.all.clone()];
    if all.contains('\\') || (matches!(code.lang, Lang::Python | Lang::Js) && ESCAPED_KEY.is_match(&code.kept[s.all.clone()])) {
        return true;
    }
    if hidden_options(code, s) {
        return true;
    }
    match code.lang {
        Lang::Python => {
            static STAR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:^|[(,{\[])\s*\*").expect("star"));
            // Past the first (a key, or the URL of a `FirstOr` rule), an
            // argument by position may be the base URL.
            let by_position = code.split(s.args.clone()).into_iter().filter(|a| positional(code, a.clone()).is_some()).count();
            STAR.is_match(all) || by_position > 1
        }
        Lang::Js => {
            static AFTER: LazyLock<Regex> =
                LazyLock::new(|| Regex::new(r"^\s*(?:(?:as|satisfies)\s+[\w.<>|& ]+)?\s*,?\s*$").expect("after object"));
            static COMPUTED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[{,]\s*\[|\b__proto__\b").expect("computed key"));
            let start = code.skip(s.args.start);
            if start >= s.args.end {
                return false;
            }
            let object = code.at(start) == Some(b'{')
                && code.close.get(&start).is_some_and(|c| *c < s.args.end && AFTER.is_match(&code.mask[c + 1..s.args.end]));
            !object || all.contains("...") || COMPUTED.is_match(all)
        }
        Lang::Go => {
            // An option of the SDK (`option.WithAPIKey(...)`), a key, or the
            // configuration value written out. An option of another package
            // (`azure.WithEndpoint`, `bedrock.With...`) moves the endpoint.
            static VISIBLE: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(
                    r#"(?s)^\s*(?:(?:option|client)\s*\.\s*With\w+\s*\(.*\)|"+|nil|os\s*\.\s*Getenv\s*\(\s*"+\s*\)|\w*(?i:key|token)|&?\s*(?:\w+\s*\.\s*)?ClientConfig\s*\{.*\})\s*$"#,
                )
                .expect("go argument")
            });
            static ENVIRONMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bWithEnvironment").expect("environment option"));
            if matches!(rule.url, Url::FirstOr(_)) {
                return false;
            }
            // `genai.NewClient(ctx, ...)`: the context first.
            let args = code.split(s.args.clone());
            all.contains("...")
                || ENVIRONMENT.is_match(all)
                || args.into_iter().skip(usize::from(rule.config_arg)).any(|a| !VISIBLE.is_match(&code.mask[a]))
        }
        // A builder that is not built here may be configured further.
        Lang::Jvm => callee.to_ascii_lowercase().ends_with("builder") && !s.chain.iter().any(|n| n.starts_with("build")),
        Lang::Rust if rule.config_arg => {
            /// `OpenAIConfig::new()` and the options chained to it.
            static CONFIG: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(r"^\s*(?:\w+\s*::\s*)*(?:OpenAI|Azure)Config\s*::\s*(?:new|default)\s*(\()\s*\)").expect("config")
            });
            let args = &code.mask[s.args.clone()];
            if args.trim().is_empty() {
                return false;
            }
            let Some(open) = CONFIG.captures(args).and_then(|c| c.get(1)) else { return true };
            let built = code.close.get(&(s.args.start + open.start())).and_then(|c| code.chain(c + 1));
            !built.is_some_and(|(names, end)| {
                names.iter().all(|n| n.starts_with("with_")) && end <= s.args.end && matches!(code.mask[end..s.args.end].trim(), "" | ",")
            })
        }
        // `AzureConfig::new()` itself is the callee of the Azure rule.
        Lang::Rust => rule.no_default && !s.chain.iter().all(|n| n.starts_with("with_")),
        Lang::CSharp => {
            /// Arguments known to hold no endpoint: a literal, a key, a
            /// credential, a model name, options written out.
            static VISIBLE: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(concat!(
                    r#"(?is)^\s*(?:"+!?|null|default|[\w.]*(?:key|token|cred|credential|credentials|secret|model|deployment|modelid|modelname|deploymentname)!?"#,
                    r"|new\s+[\w.]*Credential\s*\(.*\)|Environment\s*\.\s*GetEnvironmentVariable\s*\([^()]*\)!?",
                    r"|new\s+[\w.]*Options\s*(?:\(\s*\))?\s*(?:\{.*\})?|new\s*\(\s*\)\s*(?:\{.*\})?)\s*$",
                ))
                .expect("c# argument")
            });
            static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(\w+)\s*:").expect("c# name"));
            static CARRIER: LazyLock<Regex> =
                LazyLock::new(|| Regex::new(r"(?i)option|config|client|endpoint|ur[il]|pipeline|transport").expect("c# carrier"));
            code.at(s.args.start.wrapping_sub(1)) == Some(b'(')
                && code.split(s.args.clone()).into_iter().any(|a| {
                    let text = &code.mask[a];
                    match NAME.captures(text) {
                        // A named argument whose name says it is no endpoint.
                        Some(n) if !CARRIER.is_match(&n[1]) => false,
                        Some(n) => !VISIBLE.is_match(&text[n[0].len()..]),
                        None => !VISIBLE.is_match(text),
                    }
                })
        }
        _ => false,
    }
}

/// Whether an options argument that may hold the base URL is passed without
/// showing what it holds (`http_options=opts`, `httpOptions: o`,
/// `.httpOptions(o)`, `HTTPOptions: o`).
fn hidden_options(code: &Code<'_>, s: &Scope<'_>) -> bool {
    static WORDS: LazyLock<Vec<(Lang, Regex, Regex)>> = LazyLock::new(|| {
        [
            (
                Lang::Python,
                r"\b(?:http_options|client_options)\b",
                r"^\s*=\s*(?:\{|None\b|(?:\w+\s*\.\s*)*(?:HttpOptions|HttpOptionsDict|ClientOptions)\s*\()",
            ),
            (Lang::Js, r"\b(?:httpOptions|clientOptions|requestOptions)\b", r#"^["']?\s*:\s*(?:\{|undefined\b|null\b)"#),
            (Lang::Go, r"\bHTTPOptions\s*:", r"^\s*(?:\w+\s*\.\s*)?HTTPOptions\s*\{"),
            (
                Lang::Jvm,
                r"\b(?:httpOptions|clientOptions|options|withOptions|apply|config|configuration|environment)\s*\(",
                r"^\s*(?:\w+\s*\.\s*)*HttpOptions\s*\.\s*builder\s*\(",
            ),
        ]
        .into_iter()
        .map(|(lang, word, shown)| (lang, Regex::new(word).expect("options word"), Regex::new(shown).expect("options shown")))
        .collect()
    });
    let text = &code.kept[s.all.clone()];
    WORDS
        .iter()
        .filter(|(lang, _, _)| *lang == code.lang)
        .any(|(_, word, shown)| word.find_iter(text).any(|m| !shown.is_match(&text[m.end()..])))
}

/// Whether the call sets what carries its requests (an HTTP client, a proxy,
/// a transport, a cloud backend) without showing that it leaves the address
/// alone (U5b-8). An HTTP client written out in Python counts only with an
/// argument that can move requests.
fn own_transport(code: &Code<'_>, s: &Scope<'_>) -> bool {
    static WORDS: LazyLock<Vec<(Lang, Regex)>> = LazyLock::new(|| {
        [
            (Lang::Python, r"\b(?:http_client|httpx_client|httpx_async_client|async_client|transport|proxy|proxies|mounts)\s*="),
            (Lang::Js, r#"[{,]\s*["']?(?:fetch|fetchOptions|httpAgent|httpClient|dispatcher)\b["']?\s*[:,}(]"#),
            (Lang::Go, r"\bWith(?:HTTPClient|HttpClient|Middleware|Transport)\s*\(|\bHTTPClient\s*:"),
            (Lang::Jvm, r"\.\s*(?:backend|proxy|httpClient|pipeline|addPolicy|sslSocketFactory|dispatcher)\s*\("),
            (Lang::CSharp, r"\bTransport\s*=[^=]|\bAddPolicy\s*\("),
            (Lang::Rust, r"\.\s*with_http_client\s*\("),
        ]
        .into_iter()
        .map(|(lang, re)| (lang, Regex::new(re).expect("transport regex")))
        .collect()
    });
    static PLAIN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*(?:None\b|(?:\w+\s*\.\s*)?(?:Default)?(?:Async)?(?:Httpx)?(?:Async)?Client\s*(\())").expect("plain client")
    });
    static MOVES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:proxy|proxies|mounts|transport|base_url|app)\b|\*").expect("moves"));
    let text = &code.kept[s.all.clone()];
    WORDS.iter().filter(|(lang, _)| *lang == code.lang).any(|(_, re)| {
        re.find_iter(text).any(|m| {
            if code.lang != Lang::Python || m.as_str().starts_with(['p', 't', 'm']) {
                return true;
            }
            let at = s.all.start + m.end();
            let Some(caps) = PLAIN.captures(&code.mask[at..s.all.end]) else { return true };
            let Some(open) = caps.get(1) else { return false };
            let open = at + open.start();
            code.close.get(&open).is_none_or(|close| MOVES.is_match(&code.mask[open + 1..*close]))
        })
    })
}

/// Methods that return the client with other options.
const REOPTIONS: &[&str] = &["with_options", "copy", "withOptions", "WithOptions"];

/// Whether the client is given other options after its construction, in the
/// same expression (`OpenAI(base_url=a).with_options(base_url=b)`) or, in
/// Python and JavaScript, through the variable it is assigned to
/// (`c.base_url = b`): the call then does not say where it sends requests
/// (U5b-4).
fn moved(c: &Compiled, code: &Code<'_>, s: &Scope<'_>) -> bool {
    let is_word = |name: &str| c.words.as_ref().is_some_and(|w| w.find(name).is_some_and(|m| m.len() == name.len()));
    let mut end = s.end;
    let mut callee = s.callee;
    loop {
        let mut at = code.skip(end);
        // `(new OpenAI({...})).withOptions(...)`
        while code.at(at) == Some(b')') {
            let Some(open) =
                code.mask[..callee].trim_end().strip_suffix("await").unwrap_or(&code.mask[..callee]).trim_end().len().checked_sub(1)
            else {
                return false;
            };
            if code.close.get(&open) != Some(&at) || code.before(open).is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_') {
                break;
            }
            callee = open;
            at = code.skip(at + 1);
        }
        // `!.` and `?.`
        while matches!(code.at(at), Some(b'!' | b'?')) {
            at = code.skip(at + 1);
        }
        if code.at(at) != Some(b'.') {
            break;
        }
        let start = code.skip(at + 1);
        let mut stop = start;
        while code.at(stop).is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_') {
            stop += 1;
        }
        if stop == start {
            break;
        }
        let name = &code.mask[start..stop];
        if REOPTIONS.contains(&name) || is_word(name) {
            return true;
        }
        let open = code.skip(stop);
        end = match (code.at(open), code.close.get(&open)) {
            (Some(b'('), Some(close)) => close + 1,
            (Some(b'('), None) => return false,
            _ => stop,
        };
    }
    !code.repointed.is_empty() && (code.repointed.contains(ANY) || bound_to(code, s).any(|name| code.repointed.contains(name)))
}

/// The names that a client may be bound to: every name before it in its
/// statement (`self.client = `, `a = b = `, `a, b = x, `), and the one after
/// `as` (`with OpenAI() as c:`). One too many makes a route `unresolved` and
/// no more.
fn bound_to<'a>(code: &'a Code<'_>, s: &Scope<'_>) -> impl Iterator<Item = &'a str> {
    static AS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[\s)]{0,40}as\s+\(?\s*(\w+)").expect("as"));
    let mut from = s.callee.saturating_sub(MAX_BINDING);
    while !code.mask.is_char_boundary(from) {
        from += 1;
    }
    let mut before = &code.mask[from..s.callee];
    // A line end in brackets or after a sign does not end the statement.
    let ends = |i: &usize| {
        before.as_bytes()[*i] == b';'
            || !before[..*i].trim_end().ends_with(['(', '[', '{', ',', '=', '\\']) && !before[..*i].trim_end().ends_with("await")
    };
    let start = before.match_indices([';', '\n']).map(|(i, _)| i).rfind(ends);
    before = &before[start.map_or(0, |i| i + 1)..];
    let after = AS.captures(&code.mask[s.end..]).and_then(|c| c.get(1)).map(|m| m.as_str());
    before.split(|c: char| !(c.is_alphanumeric() || c == '_')).filter(|w| !w.is_empty()).chain(after)
}

/// Stands for every name in [`repointed`].
const ANY: &str = "";

/// How far before a client the names are looked for that it is bound to.
const MAX_BINDING: usize = 200;

/// The names whose base URL a file sets after they are made (`c.base_url =
/// x`, `c["baseURL"] = x`, `cs[0].base_url = x`), or of which it makes a copy
/// with another one (`c.with_options(base_url=x)`), in Python and JavaScript,
/// and the names that those were given from (`d = c`). [`ANY`] when it does so
/// to what a function returns (`client().with_options(base_url=x)`): which
/// client that is, is not looked for.
fn repointed(lang: Lang, mask: &str, kept: &str, close: &BTreeMap<usize, usize>) -> BTreeSet<String> {
    static SET: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            // First: `object.__setattr__(c, ...)` sets nothing on `object`.
            r"\b(?:setattr|object\s*\.\s*__setattr__|Object\s*\.\s*(?:assign|defineProperty|defineProperties)|Reflect\s*\.\s*(?:set|defineProperty))\s*\(\s*(?:\w+\s*\.\s*)*(\w+)\s*(?:\[[^\[\]]{0,80}\]\s*)?,",
            r"|(\w+)\s*(?:\[[^\[\]]{0,80}\]\s*){0,3}",
            r"(?:[?!]?\.\s*_?(?:base_url|baseURL|azure_endpoint|api_base)\s*[+|?&]{0,2}=(?:[^=]|$)|[?!]?\.\s*(?:with_options|copy|withOptions|__setattr__)\s*(\())",
        ))
        .expect("set")
    });
    // The name of the member is a text here, so it is read with its texts.
    static MEMBER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(\w+)\s*(?:\.\s*__dict__\s*)?(\[)\s*["'`]_?(?:base_url|baseURL|azure_endpoint|api_base)["'`]\s*\]\s*[+|?&]{0,2}=(?:[^=]|$)"#,
        )
        .expect("member")
    });
    static URL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"\b(?:base_url|baseURL|http_client|fetch)\b|\*|\.\.\.|^\s*""#).expect("url word"));
    static GIVEN: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(\w+)[ \t]*=[ \t]*(?:await[ \t]+)?(?:\w+[ \t]*\.[ \t]*)*(\w+)[ \t\r]*(?:[;\n]|$)").expect("given"));
    if !matches!(lang, Lang::Python | Lang::Js) {
        return BTreeSet::new();
    }
    let mut out: BTreeSet<String> = SET
        .captures_iter(mask)
        .filter(|c| match c.get(3) {
            None => true,
            Some(open) => {
                let end = close.get(&open.start()).copied().unwrap_or(open.end()).min(open.end() + MAX_STATEMENT);
                URL.is_match(&mask[open.end()..end.max(open.end())])
            }
        })
        .filter_map(|c| c.get(1).or(c.get(2)).map(|m| m.as_str().to_string()))
        .collect();
    static RESULT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(\))\s*(?:\[[^\[\]]{0,80}\]\s*)?",
            r"(?:[?!]?\.\s*_?(?:base_url|baseURL|azure_endpoint|api_base)\s*[+|?&]{0,2}=(?:[^=]|$)|[?!]?\.\s*(?:with_options|copy|withOptions)\s*(\())",
        ))
        .expect("result")
    });
    let mut opens: Option<BTreeMap<usize, usize>> = None;
    for c in RESULT.captures_iter(mask) {
        let whole = c.get(2).is_none_or(|open| {
            let end = close.get(&open.start()).copied().unwrap_or(open.end()).min(open.end() + MAX_STATEMENT);
            URL.is_match(&mask[open.end()..end.max(open.end())])
        });
        let opens = opens.get_or_insert_with(|| close.iter().map(|(open, close)| (*close, *open)).collect());
        let Some(open) = c.get(1).and_then(|m| opens.get(&m.start())).filter(|_| whole) else { continue };
        // A class: what is made there is read where it is made ([`moved`]).
        let part = |c: char| c.is_alphanumeric() || c == '_';
        let name = mask[..*open].trim_end().rsplit(|c| !part(c)).next().unwrap_or_default();
        if name.starts_with(|c: char| c.is_lowercase() || c == '_') {
            out.insert(ANY.to_string());
            return out;
        }
    }
    let in_code = |c: &regex::Captures| c.get(2).is_some_and(|m| mask.as_bytes().get(m.start()) == Some(&b'['));
    out.extend(MEMBER.captures_iter(kept).filter(in_code).map(|c| c[1].to_string()));
    if out.is_empty() {
        return out;
    }
    let mut given: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (_, [to, from]) in GIVEN.captures_iter(mask).map(|c| c.extract()) {
        given.entry(to).or_default().push(from);
    }
    let mut next: Vec<String> = out.iter().cloned().collect();
    while let Some(name) = next.pop() {
        // Taken out: each is followed once.
        for from in given.remove(name.as_str()).into_iter().flatten() {
            if out.insert(from.to_string()) {
                next.push(from.to_string());
            }
        }
    }
    out
}

/// Whether the text before a callee makes it a definition, not a call:
/// `class OpenAI(Base):`, `def OpenAI(...)`, `function createOpenAI(...)`.
fn is_definition(before: &str) -> bool {
    let word = before.trim_end().rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or_default();
    matches!(word, "class" | "def" | "function" | "func" | "fn" | "interface" | "struct" | "type")
}

/// The fixed note of a route.
pub fn route_note(r: AiRoute) -> &'static str {
    match r {
        AiRoute::DefaultProvider => DEFAULT_NOTE,
        AiRoute::Gateway => GATEWAY_NOTE,
        AiRoute::OtherHost => OTHER_HOST_NOTE,
        AiRoute::Unresolved => UNRESOLVED_NOTE,
        AiRoute::Provider => PROVIDER_NOTE,
    }
}

/// The string literals and comments of a file read without syntax analysis,
/// roughly, in order: quotes that close on their line, Python triple quotes,
/// comments. A quote or a triple quote that never closes is code, so an odd
/// apostrophe cannot hide the calls after it.
fn text_ranges(lang: Lang, text: &str) -> Vec<(Range<usize>, Class)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    // Triple quotes with no closing one in the rest of the file.
    let mut unclosed: Vec<&[u8]> = Vec::new();
    // No `*/` in the rest of the file either.
    let mut open_comment = false;
    let mut line_start = 0usize;
    for line in text.split_inclusive('\n') {
        aegisq_core::clock::tick();
        let end = line_start + line.len();
        // Text before `i` belongs to a range that began on an earlier line.
        let mut i = out.last().map_or(line_start, |(r, _): &(Range<usize>, Class)| r.end.max(line_start));
        let first = i + text.get(i..end).map_or(0, |l| l.len() - l.trim_start().len());
        // Quotes with no closing one on this line.
        let mut odd = [false; 128];
        while i < end {
            let rest = &bytes[i..];
            let b = bytes[i];
            let comment = if lang == Lang::Python { rest.starts_with(b"#") } else { rest.starts_with(b"//") };
            if comment {
                out.push((i..end, Class::Comment));
                break;
            }
            if lang != Lang::Python && rest.starts_with(b"/*") {
                // Over several lines only when it starts one: `/*` after
                // code may be part of a regular expression.
                let whole = i == first && !open_comment;
                let limit = if whole { text.len() } else { end };
                let found = find(&bytes[i + 2..limit], b"*/");
                open_comment |= whole && found.is_none();
                let stop = found.map_or(end, |p| i + 2 + p + 2);
                out.push((i..stop, Class::Comment));
                i = stop;
                continue;
            }
            let triple = &rest[..rest.len().min(3)];
            if lang == Lang::Python && matches!(triple, b"\"\"\"" | b"'''") && !unclosed.contains(&triple) {
                if let Some(p) = find(&rest[3..], triple) {
                    let stop = i + 3 + p + 3;
                    out.push((i..stop, Class::Text));
                    i = stop;
                    continue;
                }
                unclosed.push(triple);
            }
            if matches!(b, b'"' | b'\'' | b'`') && !odd[b as usize] {
                // `'` opens a character in these languages, or a lifetime.
                let character = b == b'\'' && !matches!(lang, Lang::Python | Lang::Js);
                let verbatim = lang == Lang::CSharp && i > 0 && bytes[i - 1] == b'@';
                let limit = if character { end.min(i + 12) } else { end };
                if let Some(p) = closing_quote(&bytes[i + 1..limit], b, verbatim) {
                    if !character || p == 1 || bytes[i + 1] == b'\\' || !bytes[i + 1].is_ascii() {
                        let stop = i + 1 + p + 1;
                        out.push((i..stop, Class::Text));
                        i = stop;
                        continue;
                    }
                } else if !character {
                    odd[b as usize] = true;
                }
            }
            i += 1;
        }
        line_start = end;
    }
    out
}

/// The offset of `needle` in `hay`.
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The offset of the quote `q` that closes a literal whose content is at the
/// start of `s`.
fn closing_quote(s: &[u8], q: u8, verbatim: bool) -> Option<usize> {
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'\\' && !verbatim {
            i += 2;
            continue;
        }
        if s[i] == q {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// The client constructions of a source file in language `lang`: one asset
/// for each, in the order of their lines. With `analysis` a call may span
/// lines and constants resolve; without it neither.
pub fn scan_source(lang: Lang, rel_path: &str, text: &str, analysis: Option<&ast::Analysis>) -> Vec<AiAsset> {
    scan(lang, rel_path, text, analysis).0
}

/// [`scan_source`], and whether the arguments of every call were read as far
/// as [`MAX_NESTED`] allows ([`NOT_READ`]).
pub(crate) fn scan(lang: Lang, rel_path: &str, text: &str, analysis: Option<&ast::Analysis>) -> (Vec<AiAsset>, bool) {
    // Whether any callee is in the text at all, before the file is prepared.
    let mut rules = COMPILED.iter().filter(|c| c.rule.lang == lang);
    let direct = rules.any(|c| c.callee.is_match(text));
    // A Python import is read below, without comments: one may stand in the
    // middle of its list.
    let continued = text.contains("\\\n") || text.contains("\\\r\n");
    if !direct && !(lang == Lang::Python && (continued || text.contains("import"))) {
        // Under another name: only where an import gives a client one.
        let imports = imports(lang, text);
        if !COMPILED.iter().any(|c| c.rule.lang == lang && !renamed(c, &imports).is_empty()) {
            return (Vec::new(), true);
        }
    }
    let code = Code::new(lang, text, analysis);
    let imports = imports(lang, &code.kept);
    // Callees already taken by an earlier (more specific) rule.
    let mut taken: BTreeSet<usize> = BTreeSet::new();
    let mut calls: Vec<(Call, &Compiled, &str)> = Vec::new();
    for c in COMPILED.iter().filter(|c| c.rule.lang == lang) {
        let mut from = 0usize;
        let mut gate: Option<GateState> = None;
        while let Some(caps) = c.callee.captures_at(&code.mask, from) {
            aegisq_core::clock::tick();
            let (Some(whole), Some(callee)) = (caps.get(0), caps.get(1)) else { break };
            // The bracket again: `OpenAI(OpenAI(` is two calls.
            from = whole.end().saturating_sub(1).max(whole.start() + 1).max(callee.end());
            let before = &code.mask[..callee.start()];
            // A gated callee counts only when the file passes the gate for
            // it; it does not take the position otherwise. In Rust a path
            // qualified by another crate (`reqwest::Client::new`) is not the
            // SDK's.
            if !gate.get_or_insert_with(|| GateState::of(c, text, &imports)).admits(callee.as_str())
                || (lang == Lang::Rust && before.trim_end().ends_with("::"))
                || is_definition(before)
                || !taken.insert(callee.start())
            {
                continue;
            }
            calls.push((Call { callee: callee.start(), open: caps.get(2).map(|m| m.start()) }, c, callee.as_str()));
        }
        // The same client under the names that imports give it.
        for (pattern, names) in renamed(c, &imports) {
            let Ok(re) = callee_regex(c.rule, &pattern) else { continue };
            if matches!(c.rule.gate, Gate::File(_))
                && matches!(gate.get_or_insert_with(|| GateState::of(c, text, &imports)), GateState::Closed)
            {
                continue;
            }
            let mut from = 0usize;
            while let Some(caps) = re.captures_at(&code.mask, from) {
                aegisq_core::clock::tick();
                let (Some(whole), Some(callee), Some(name)) = (caps.get(0), caps.get(1), caps.name("name")) else { break };
                from = whole.end().saturating_sub(1).max(whole.start() + 1).max(callee.end());
                let named = names.contains(name.as_str()) && !is_definition(&code.mask[..callee.start()]);
                if named && taken.insert(callee.start()) {
                    // The opening bracket is the last group.
                    let open = caps.get(caps.len() - 1).filter(|m| m.start() >= callee.end()).map(|m| m.start());
                    calls.push((Call { callee: callee.start(), open }, c, callee.as_str()));
                }
            }
        }
    }
    if calls.is_empty() {
        return (Vec::new(), true);
    }
    calls.sort_by_key(|(call, _, _)| call.callee);
    let origin = Origin::of(lang, &code, &imports);
    let mut out = Vec::with_capacity(calls.len());
    let (mut line, mut counted, mut read, mut all) = (1usize, 0usize, 0usize, true);
    let limit = text.len().saturating_mul(MAX_NESTED).min(MAX_SCOPE_TOTAL);
    for (call, c, callee) in calls {
        aegisq_core::clock::tick();
        line += text.as_bytes()[counted..call.callee].iter().filter(|b| **b == b'\n').count();
        counted = call.callee;
        let mut s = scope(&code, &call);
        // Of a call that is not read whole, only the rest of its line is
        // looked at for environment variables.
        let mut part = match &s {
            Some(s) => s.all.clone(),
            None => {
                let rest = &code.kept[call.callee..];
                let near = &rest.as_bytes()[..rest.len().min(MAX_SCOPE)];
                let mut end = near.iter().position(|b| *b == b'\n').unwrap_or(near.len());
                while !rest.is_char_boundary(end) {
                    end -= 1;
                }
                call.callee..call.callee + end
            }
        };
        // Paid for before it is read.
        if read + part.len() > limit {
            (s, part, all) = (None, 0..0, false);
        }
        read += part.len();
        let reads = env_reads(&code.kept[part]);
        let mut a =
            AiAsset::new(c.rule.kind, c.rule.name, Location { path: rel_path.into(), line: Some(line) }, DETECTOR, Confidence::Medium);
        a.provider = Some(c.rule.provider.to_string());
        a.evidence = match c.rule.kind {
            AiKind::VectorDb => VECTOR_EVIDENCE,
            _ => SDK_EVIDENCE,
        }
        .to_string();
        if c.rule.url != Url::None {
            let (r, endpoint) = s.as_ref().map_or((AiRoute::Unresolved, None), |s| route(c, &code, &origin, callee, s));
            a.route = Some(r);
            a.endpoint = endpoint;
            a.notes.push(route_note(r).to_string());
        }
        if !reads.is_empty() {
            a.notes.push(ENV_NOTE.to_string());
            a.env = reads;
        }
        out.push(a);
    }
    (out, all)
}

/// Set `route = gateway` on every call-site asset whose resolved base URL
/// host is exactly one of `gateway_hosts` (compared lower-case). Patterns
/// are never read as patterns: an entry such as `*.example` matches no
/// host. Only an address of a gateway counts, `http`, `https`, `ws` or
/// `wss`: `file://` with the host's name reaches no gateway. Only
/// `other-host` assets change: an unresolved base URL is never
/// `gateway`, and neither is a provider host ([`is_provider_host`]).
pub fn apply_gateway_hosts(assets: &mut [AiAsset], gateway_hosts: &[String]) {
    if gateway_hosts.is_empty() {
        return;
    }
    let hosts: Vec<String> = gateway_hosts.iter().map(|h| h.trim().to_ascii_lowercase()).collect();
    for a in assets.iter_mut().filter(|a| a.detector == DETECTOR && a.route == Some(AiRoute::OtherHost)) {
        if a.endpoint.as_ref().is_some_and(|e| hosts.contains(&e.host) && matches!(e.scheme.as_str(), "http" | "https" | "ws" | "wss")) {
            a.route = Some(AiRoute::Gateway);
            for n in a.notes.iter_mut().filter(|n| n.as_str() == OTHER_HOST_NOTE) {
                *n = GATEWAY_NOTE.to_string();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn got(lang: Lang, path: &str, text: &str, analysis: Option<&ast::Analysis>) -> Vec<(usize, &'static str, Option<AiRoute>)> {
        scan_source(lang, path, text, analysis)
            .into_iter()
            .map(|a| {
                let name = RULES.iter().find(|r| r.name == a.name).map(|r| r.name).unwrap();
                (a.location.line.unwrap(), name, a.route)
            })
            .collect()
    }

    #[test]
    fn rule_table_is_documented_and_compiles() {
        assert!(!COMPILED.is_empty());
        for r in RULES {
            assert!(r.source.starts_with("https://"), "{}", r.name);
            assert!(matches!(r.kind, AiKind::AiSdk | AiKind::VectorDb));
            assert_eq!(r.kind == AiKind::VectorDb, r.url == Url::None, "{}", r.name);
        }
        for lang in [Lang::Python, Lang::Jvm, Lang::Go, Lang::Js, Lang::CSharp, Lang::Rust] {
            assert!(RULES.iter().any(|r| r.lang == lang && r.kind == AiKind::AiSdk), "{lang:?}");
        }
    }

    #[test]
    fn literals() {
        assert_eq!(literal_at(r#""https://a.example/v1")"#), Some("https://a.example/v1"));
        assert_eq!(literal_at("'x'"), Some("x"));
        assert_eq!(literal_at(r#"r"x\""#), Some(r"x\"));
        assert_eq!(literal_at(r##"r#"https://a"#"##), Some("https://a"));
        assert_eq!(literal_at(r#"@"https://a""#), Some("https://a"));
        assert_eq!(literal_at("`https://a`"), Some("https://a"));
        assert_eq!(literal_at(r#""""https://a""""#), Some("https://a"));
        for not in [r#"f"https://{h}""#, r#"$"https://{h}""#, "`https://${h}`", r#""https://" + h"#, r#""https://%s" % h"#, "h", r#""open"#]
        {
            assert_eq!(literal_at(not), None, "{not}");
        }
        assert_eq!(identifier_at(" GATEWAY_URL, api_key=k)"), Some("GATEWAY_URL"));
        assert_eq!(identifier_at("cfg.base"), None);
        assert_eq!(identifier_at("f(x)"), None);
        assert_eq!(identifier_at("1abc)"), None);
    }

    #[test]
    fn env_reads_record_known_names_only() {
        let t = r#"api_key=os.environ["OPENAI_API_KEY"], base_url=os.getenv("OPENAI_BASE_URL"), x=os.environ.get("HOME"), y=process.env.ANTHROPIC_API_KEY, z=System.getenv("SECRET_TOKEN"), w=env::var("GROQ_API_KEY")"#;
        assert_eq!(env_reads(t), ["ANTHROPIC_API_KEY", "GROQ_API_KEY", "OPENAI_API_KEY", "OPENAI_BASE_URL"]);
        assert!(env_reads("process.env.HOME + os.Getenv(\"PATH\")").is_empty());
    }

    /// Positive, negative and string/comment cases without syntax
    /// analysis: quoted text, comment lines and trailing comments give
    /// nothing; a Python docstring gives nothing.
    #[test]
    fn python_lines_without_analysis() {
        let text = "class OpenAI(Base):\n    pass\n\"\"\"\nclient = OpenAI()\n\"\"\"\n# client = OpenAI()\nprint(\"OpenAI()\")\nx = ChatOpenAI()\nc = OpenAI()  # Anthropic()\nd = anthropic.Anthropic(base_url=\"https://gw.corp.example/v1\")\ne = openai.AsyncOpenAI(base_url=GATEWAY)\nf = OpenAI(**params)\ng = chromadb.HttpClient(host=h)\nh = AzureOpenAI(api_key=k)\ni = OpenAI(\n  base_url=\"https://api.openai.com\")\n";
        assert_eq!(
            got(Lang::Python, "a.py", text, None),
            [
                // A class of this file by that name is not the SDK's (U45X-3).
                (9, "OpenAI", Some(AiRoute::Unresolved)),
                (10, "Anthropic", Some(AiRoute::OtherHost)),
                (11, "OpenAI", Some(AiRoute::Unresolved)),
                (12, "OpenAI", Some(AiRoute::Unresolved)),
                (13, "chromadb client", None),
                (14, "AzureOpenAI", Some(AiRoute::Unresolved)),
                (15, "OpenAI", Some(AiRoute::Unresolved)),
            ]
        );
        let a = scan_source(Lang::Python, "a.py", text, None);
        assert_eq!(a[1].endpoint, Some(AiEndpoint { scheme: "https".into(), host: "gw.corp.example".into(), port: None }));
        assert_eq!(a[1].evidence, SDK_EVIDENCE);
        assert_eq!(a[4].evidence, VECTOR_EVIDENCE);
        assert_eq!(a[4].kind, AiKind::VectorDb);
        assert_eq!(a[0].confidence, Confidence::Medium);
        assert_ne!(a[0].notes, [DEFAULT_NOTE]);
        let own = scan_source(Lang::Python, "a.py", "c = OpenAI()\n", None);
        assert_eq!((own[0].route, own[0].notes.as_slice()), (Some(AiRoute::DefaultProvider), [DEFAULT_NOTE.to_string()].as_slice()));
    }

    /// A line packed with constructors costs bounded work, nested or not,
    /// and every one of them is reported (U5-F11: this test once expected one
    /// per line).
    #[test]
    fn a_line_full_of_constructors_is_bounded() {
        let line = "OpenAI(".repeat(9000);
        let text = format!("{line}\n{line}\n");
        let started = std::time::Instant::now();
        let a = scan_source(Lang::Python, "a.py", &text, None);
        assert_eq!(a.len(), 18000);
        assert!(a.iter().all(|x| x.route == Some(AiRoute::Unresolved)), "an unclosed call is unresolved");
        let nested = format!("{}{}\n", "OpenAI(".repeat(9000), ")".repeat(9000));
        assert_eq!(scan_source(Lang::Python, "a.py", &nested, None).len(), 9000);
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
    }

    #[test]
    fn gateway_only_from_an_exact_approved_host() {
        let text = "a = OpenAI(base_url=\"https://gw.corp.example/v1\")\nb = OpenAI(base_url=\"https://other.example\")\nc = OpenAI(base_url=x)\nd = OpenAI()\n";
        let mut assets = scan_source(Lang::Python, "a.py", text, None);
        apply_gateway_hosts(&mut assets, &["*.corp.example".into(), "corp.example".into()]);
        assert!(assets.iter().all(|a| a.route != Some(AiRoute::Gateway)), "patterns are never patterns");
        apply_gateway_hosts(&mut assets, &["GW.corp.example".into()]);
        let routes: Vec<_> = assets.iter().map(|a| a.route.unwrap()).collect();
        assert_eq!(routes, [AiRoute::Gateway, AiRoute::OtherHost, AiRoute::Unresolved, AiRoute::DefaultProvider]);
        assert_eq!(assets[0].notes, [GATEWAY_NOTE]);
    }

    /// An explicit base URL to a built-in provider API host is `provider`
    /// (W1-08c): exact hosts, the label-then-suffix hosts of the endpoint
    /// table, any scheme or port. A host that only shares a suffix or a
    /// prefix with one, and a local model server on loopback, stay
    /// `other-host`. Approving a provider host never makes it `gateway`.
    #[test]
    fn provider_hosts_are_provider_and_never_gateway() {
        let text = "a = OpenAI(base_url=\"https://api.openai.com/v1\")\n\
                    b = anthropic.Anthropic(base_url=\"https://API.Anthropic.com:443\")\n\
                    c = AzureOpenAI(azure_endpoint=\"https://myres.openai.azure.com\")\n\
                    d = OpenAI(base_url=\"https://api.openai.com.attacker.example\")\n\
                    e = OpenAI(base_url=\"https://evilapi.openai.com\")\n\
                    f = ollama.Client(host=\"http://localhost:11434\")\n\
                    g = OpenAI(base_url=\"https://bedrock-runtime.eu-west-1.amazonaws.com\")\n\
                    h = OpenAI(base_url=\"https://a.b.openai.azure.com\")\n";
        let want = [
            (1, "OpenAI", Some(AiRoute::Provider)),
            (2, "Anthropic", Some(AiRoute::Provider)),
            (3, "AzureOpenAI", Some(AiRoute::Provider)),
            (4, "OpenAI", Some(AiRoute::OtherHost)),
            (5, "OpenAI", Some(AiRoute::OtherHost)),
            (6, "ollama Client", Some(AiRoute::OtherHost)),
            (7, "OpenAI", Some(AiRoute::Provider)),
            (8, "OpenAI", Some(AiRoute::OtherHost)),
        ];
        assert_eq!(got(Lang::Python, "a.py", text, None), want);
        let mut assets = scan_source(Lang::Python, "a.py", text, None);
        assert_eq!(assets[0].notes, [PROVIDER_NOTE]);
        assert_eq!(assets[1].endpoint, Some(AiEndpoint { scheme: "https".into(), host: "api.anthropic.com".into(), port: Some(443) }));
        apply_gateway_hosts(&mut assets, &["api.openai.com".into(), "api.anthropic.com".into(), "myres.openai.azure.com".into()]);
        let routes: Vec<_> = assets.iter().map(|a| (a.location.line.unwrap(), a.name.as_str(), a.route)).collect();
        assert_eq!(routes, want, "a provider host is never gateway, even when listed");
        assert!(is_provider_host("api.openai.com") && is_provider_host("x.services.ai.azure.com"));
        assert!(!is_provider_host("localhost") && !is_provider_host("gw.corp.example") && !is_provider_host("openai.com"));
    }

    /// A gateway host is matched exactly: a host that only shares a suffix
    /// or a prefix with it, or extends it, is not the gateway.
    #[test]
    fn gateway_hosts_do_not_match_by_suffix() {
        let text = "a = OpenAI(base_url=\"https://xgw.corp.example\")\n\
                    b = OpenAI(base_url=\"https://a.gw.corp.example\")\n\
                    c = OpenAI(base_url=\"https://gw.corp.example.attacker.example\")\n\
                    d = OpenAI(base_url=\"https://gw.corp.example:8443/v1\")\n";
        let mut assets = scan_source(Lang::Python, "a.py", text, None);
        apply_gateway_hosts(&mut assets, &["gw.corp.example".into()]);
        let routes: Vec<_> = assets.iter().map(|a| a.route.unwrap()).collect();
        assert_eq!(routes, [AiRoute::OtherHost, AiRoute::OtherHost, AiRoute::OtherHost, AiRoute::Gateway]);
    }

    #[test]
    fn other_languages_without_analysis() {
        let js = "// new OpenAI()\nconst s = \"new OpenAI()\";\nconst a = new OpenAI();\nconst b = new Anthropic({ baseURL: 'https://gw.example', apiKey: process.env.ANTHROPIC_API_KEY });\nconst c = new OpenAI(params);\nconst d = new OpenAI({ baseURL });\nconst e = new AzureOpenAI({ endpoint: `https://${r}.openai.azure.com` });\n";
        assert_eq!(
            got(Lang::Js, "a.ts", js, None),
            [
                (3, "OpenAI", Some(AiRoute::DefaultProvider)),
                (4, "Anthropic", Some(AiRoute::OtherHost)),
                (5, "OpenAI", Some(AiRoute::Unresolved)),
                (6, "OpenAI", Some(AiRoute::Unresolved)),
                (7, "AzureOpenAI", Some(AiRoute::Unresolved)),
            ]
        );
        assert_eq!(scan_source(Lang::Js, "a.ts", js, None)[1].env, ["ANTHROPIC_API_KEY"]);
        let go = "c := openai.NewClient(option.WithAPIKey(os.Getenv(\"OPENAI_API_KEY\")))\nd := anthropic.NewClient(option.WithBaseURL(\"https://gw.example\"))\ne := openai.NewClientWithConfig(cfg)\nf := openai.NewClient(opts...)\n";
        assert_eq!(
            got(Lang::Go, "a.go", go, None),
            [
                (1, "openai.NewClient", Some(AiRoute::DefaultProvider)),
                (2, "anthropic.NewClient", Some(AiRoute::OtherHost)),
                (3, "openai.NewClientWithConfig", Some(AiRoute::Unresolved)),
                (4, "openai.NewClient", Some(AiRoute::Unresolved)),
            ]
        );
        let java = "OpenAIClient a = OpenAIOkHttpClient.fromEnv();\nOpenAIClient b = OpenAIOkHttpClient.builder().baseUrl(\"https://gw.example\").build();\nOpenAIClient c = OpenAIOkHttpClient.builder()\n";
        assert_eq!(
            got(Lang::Jvm, "A.java", java, None),
            [
                (1, "OpenAIOkHttpClient", Some(AiRoute::DefaultProvider)),
                (2, "OpenAIOkHttpClient", Some(AiRoute::OtherHost)),
                (3, "OpenAIOkHttpClient", Some(AiRoute::Unresolved)),
            ]
        );
        let cs = "var a = new OpenAIClient(key);\nvar b = new AzureOpenAIClient(new Uri(\"https://r.openai.azure.com\"), cred);\nvar c = new AzureOpenAIClient(endpoint, cred);\nvar d = new OpenAIClient(cred, options);\n";
        assert_eq!(
            got(Lang::CSharp, "A.cs", cs, None),
            [
                (1, "OpenAIClient", Some(AiRoute::DefaultProvider)),
                (2, "AzureOpenAIClient", Some(AiRoute::Provider)),
                (3, "AzureOpenAIClient", Some(AiRoute::Unresolved)),
                (4, "OpenAIClient", Some(AiRoute::Unresolved)),
            ]
        );
        let rs = "use async_openai::Client;\nlet a = Client::with_config(OpenAIConfig::new());\nlet b = Client::with_config(OpenAIConfig::new().with_api_base(\"https://gw.example/v1\"));\nlet c = reqwest::Client::new();\n";
        assert_eq!(
            got(Lang::Rust, "a.rs", rs, None),
            [(2, "async_openai::Client", Some(AiRoute::DefaultProvider)), (3, "async_openai::Client", Some(AiRoute::OtherHost))]
        );
    }

    /// W1-08e: async-openai's `OpenAIConfig::new()` and `AzureConfig::new()`
    /// are configuration values, not clients; `Client::new()` and
    /// `Client::with_config(..)` are. A bare `Client` counts only in a file
    /// that imports async-openai's; a path through another crate
    /// (`reqwest::Client::new`) never does. A configuration passed by name
    /// makes the route `unresolved`.
    #[test]
    fn async_openai_configuration_is_not_a_client() {
        let rs = "\
use async_openai::{config::OpenAIConfig, Client};
let config = OpenAIConfig::new().with_api_key(key);
let a = Client::with_config(config);
let b = Client::new();
let c = Client::with_config(OpenAIConfig::new().with_api_base(\"https://gw.corp.example/v1\"));
let d = Client::with_config(OpenAIConfig::new().with_api_key(k));
let e = reqwest::Client::new();
let f = async_openai::Client::with_config(AzureConfig::new().with_api_base(\"https://r.openai.azure.com\"));
let g = Client::with_config(async_openai::config::AzureConfig::new());
// let h = Client::new();
let s = \"Client::with_config(config)\";
let azure = AzureConfig::new().with_api_base(\"https://r.openai.azure.com\");
let i = Client::with_config(&config);
";
        assert_eq!(
            got(Lang::Rust, "a.rs", rs, None),
            [
                (3, "async_openai::Client", Some(AiRoute::Unresolved)),
                (4, "async_openai::Client", Some(AiRoute::DefaultProvider)),
                (5, "async_openai::Client", Some(AiRoute::OtherHost)),
                (6, "async_openai::Client", Some(AiRoute::DefaultProvider)),
                (8, "async_openai::Client", Some(AiRoute::Provider)),
                (9, "async_openai::Client", Some(AiRoute::Unresolved)),
                (13, "async_openai::Client", Some(AiRoute::Unresolved)),
            ]
        );
        let a = scan_source(Lang::Rust, "a.rs", rs, None);
        assert_eq!(a[4].provider.as_deref(), Some("azure"));
        assert_eq!(a[5].provider.as_deref(), Some("azure"));
        assert_eq!(a[0].provider.as_deref(), Some("openai"));
        // Without the import, a bare `Client` is some other crate's.
        let other = "use reqwest::Client;\nlet a = Client::new();\nlet b = Client::with_config(cfg);\nlet c = OpenAIConfig::new();\n";
        assert!(got(Lang::Rust, "a.rs", other, None).is_empty());
        // The fully qualified path needs no import.
        let qualified = "let a = async_openai::Client::new();\n";
        assert_eq!(got(Lang::Rust, "a.rs", qualified, None), [(1, "async_openai::Client", Some(AiRoute::DefaultProvider))]);
    }

    /// W1-08e: Gemini (google-genai), Vertex AI, Ollama and Cohere client
    /// constructions in the languages their SDKs ship, each with a
    /// positive, a comment and a string negative, and for a gated callee a
    /// file that does not import the SDK.
    #[test]
    fn gemini_vertex_ollama_and_cohere_clients() {
        type Want = &'static [(usize, &'static str, Option<AiRoute>)];
        let cases: [(Lang, &str, &str, Want, &[&str]); 7] = [
            (
                Lang::Python,
                "a.py",
                "from google import genai\nfrom ollama import Client, AsyncClient\nfrom cohere import (\n    ClientV2,\n)\nfrom vertexai.generative_models import GenerativeModel\na = genai.Client(api_key=k)\nb = genai.Client(http_options=types.HttpOptions(base_url=\"https://gw.corp.example\"))\nc = Client(host=\"http://localhost:11434\")\nd = AsyncClient()\ne = ClientV2()\nf = GenerativeModel(\"m\")\ng = genai.GenerativeModel(\"m\")\nh = ollama.Client()\ni = aiplatform.gapic.PredictionServiceClient(client_options={\"api_endpoint\": ep})\n# j = ClientV2()\ns = \"Client()\"\nk = httpx.Client()\n",
                &[
                    (7, "genai Client", Some(AiRoute::DefaultProvider)),
                    (8, "genai Client", Some(AiRoute::OtherHost)),
                    (9, "ollama Client", Some(AiRoute::OtherHost)),
                    (10, "ollama Client", Some(AiRoute::DefaultProvider)),
                    (11, "cohere Client", Some(AiRoute::DefaultProvider)),
                    (12, "Vertex AI GenerativeModel", Some(AiRoute::Unresolved)),
                    (13, "genai GenerativeModel", Some(AiRoute::Unresolved)),
                    (14, "ollama Client", Some(AiRoute::DefaultProvider)),
                    (15, "Vertex AI PredictionServiceClient", Some(AiRoute::Unresolved)),
                ],
                &["c = Client()\nd = AsyncClient()\ne = ClientV2()\nf = GenerativeModel(m)\n", "from openai import Client\nc = Client()\n"],
            ),
            (
                Lang::Js,
                "a.ts",
                "import { Ollama } from 'ollama';\n// new GoogleGenAI({})\nconst a = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });\nconst b = new GoogleGenerativeAI(key);\nconst c = new VertexAI({ project: 'p', location: 'l' });\nconst d = new Ollama({ host: 'http://localhost:11434' });\nconst e = new CohereClientV2({ token: t });\nconst f = new CohereClient({ environment: env });\nconst s = 'new Ollama()';\n",
                &[
                    (3, "GoogleGenAI", Some(AiRoute::DefaultProvider)),
                    (4, "GoogleGenerativeAI", Some(AiRoute::Unresolved)),
                    (5, "VertexAI", Some(AiRoute::DefaultProvider)),
                    (6, "Ollama", Some(AiRoute::OtherHost)),
                    (7, "CohereClient", Some(AiRoute::DefaultProvider)),
                    (8, "CohereClient", Some(AiRoute::Unresolved)),
                ],
                &["import { Ollama } from '@langchain/ollama';\nconst d = new Ollama({});\n"],
            ),
            (
                Lang::Go,
                "a.go",
                "import (\n\t\"github.com/cohere-ai/cohere-go/v2/client\"\n\t\"github.com/ollama/ollama/api\"\n)\n// genai.NewClient(ctx, nil)\ng, _ := genai.NewClient(ctx, &genai.ClientConfig{APIKey: key})\nh, _ := genai.NewClient(ctx, cfg)\ni, _ := genai.NewClient(ctx, &genai.ClientConfig{HTTPOptions: genai.HTTPOptions{BaseURL: u}})\no, _ := api.ClientFromEnvironment()\np := api.NewClient(base, http.DefaultClient)\nco := client.NewClient(client.WithToken(key))\ns := \"client.NewClient()\"\n",
                &[
                    (6, "genai.NewClient", Some(AiRoute::DefaultProvider)),
                    (7, "genai.NewClient", Some(AiRoute::Unresolved)),
                    (8, "genai.NewClient", Some(AiRoute::Unresolved)),
                    (9, "ollama api client", Some(AiRoute::DefaultProvider)),
                    (10, "ollama api client", Some(AiRoute::Unresolved)),
                    (11, "cohere client.NewClient", Some(AiRoute::DefaultProvider)),
                ],
                &["import \"example.com/x/api\"\no, _ := api.NewClient(u, h)\nco := client.NewClient()\n"],
            ),
            (
                Lang::Jvm,
                "A.java",
                "import com.google.genai.Client;\nclass A {\n  // Cohere.builder().build();\n  Client a = Client.builder().apiKey(k).build();\n  Client b = new Client();\n  VertexAI v = new VertexAI(\"p\", \"l\");\n  Cohere c = Cohere.builder().token(k).build();\n  String s = \"new Client()\";\n}\n",
                &[
                    (4, "genai Client", Some(AiRoute::DefaultProvider)),
                    (5, "genai Client", Some(AiRoute::DefaultProvider)),
                    (6, "VertexAI", Some(AiRoute::DefaultProvider)),
                    (7, "Cohere", Some(AiRoute::DefaultProvider)),
                ],
                &["import org.apache.http.Client;\nclass A { Client b = new Client(); }\n"],
            ),
            (
                Lang::CSharp,
                "A.cs",
                "using Google.GenAI;\n// var x = new OllamaApiClient(u);\nvar a = new Client(apiKey: key);\nvar v = PredictionServiceClient.Create();\nvar o = new OllamaApiClient(new Uri(\"http://localhost:11434\"));\nvar p = new OllamaApiClient(uri);\nvar s = \"new OllamaApiClient(u)\";\n",
                &[
                    (3, "Google.GenAI Client", Some(AiRoute::DefaultProvider)),
                    (4, "Vertex AI PredictionServiceClient", Some(AiRoute::DefaultProvider)),
                    (5, "OllamaApiClient", Some(AiRoute::OtherHost)),
                    (6, "OllamaApiClient", Some(AiRoute::Unresolved)),
                ],
                &["using System.Net;\nvar a = new Client(apiKey: key);\n"],
            ),
            (
                Lang::Rust,
                "a.rs",
                "use ollama_rs::Ollama;\n// let o = Ollama::default();\nlet a = Ollama::default();\nlet b = Ollama::new(\"http://localhost\".to_string(), 11434);\nlet s = \"Ollama::default()\";\n",
                &[(3, "ollama_rs::Ollama", Some(AiRoute::DefaultProvider)), (4, "ollama_rs::Ollama", Some(AiRoute::Unresolved))],
                &["let a = Ollama::default();\n"],
            ),
            (
                Lang::Python,
                "b.py",
                "from google.genai import Client\nc = Client(api_key=k)\n",
                &[(2, "genai Client", Some(AiRoute::DefaultProvider))],
                // An `as` alias binds another name: `Client` is not the SDK's.
                &["from ollama import Client as OllamaClient\nc = Client()\n"],
            ),
        ];
        for (lang, path, src, want, ungated) in cases {
            let found = scan_source(lang, path, src, None);
            let got: Vec<(usize, &str, Option<AiRoute>)> =
                found.iter().map(|x| (x.location.line.unwrap(), x.name.as_str(), x.route)).collect();
            assert_eq!(got, want, "{lang:?} {path}");
            for a in &found {
                assert!(
                    RULES.iter().any(|r| r.name == a.name && r.lang == lang && Some(r.provider) == a.provider.as_deref()),
                    "{lang:?} {}",
                    a.name
                );
            }
            for text in ungated {
                assert!(scan_source(lang, path, text, None).is_empty(), "{lang:?}: {text}");
            }
        }
        let py = scan_source(Lang::Python, "a.py", cases[0].2, None);
        let providers: Vec<&str> = py.iter().map(|a| a.provider.as_deref().unwrap()).collect();
        assert_eq!(providers, ["google", "google", "ollama", "ollama", "cohere", "google", "google", "ollama", "google"]);
    }

    /// U5b-3: comments that never close, constants without a quote in the
    /// rest of the file, and brackets that never close, many of each.
    #[test]
    fn repeated_open_ends_are_read_in_linear_time() {
        let started = std::time::Instant::now();
        let js = format!("new OpenAI();\n{}", "/*\n".repeat(500_000));
        assert_eq!(scan_source(Lang::Js, "a.js", &js, None).len(), 1);
        let py = format!("import openai\nU = open('u').read()\n{}", "OpenAI(base_url=U)\n".repeat(40_000));
        assert!(!scan_source(Lang::Python, "a.py", &py, None).is_empty());
        for word in ["as", "import"] {
            assert!(Rebound::of(Lang::Python, &format!("{word} (\nx:=1\n").repeat(200_000)).contains("x"));
        }
        assert_eq!(literal(&"x".repeat(10_000_000)).map(|l| l.end), None);
        assert!(started.elapsed() < std::time::Duration::from_secs(20), "{:?}", started.elapsed());
        // What the bounded reading still sees.
        let r = Rebound::of(
            Lang::Python,
            "from m import (a,\n  b as c)\nwith f() as (d,\n e): pass\nimport g, h\nfrom k import (l, m\nn = 1\n",
        );
        for name in ["a", "b", "c", "d", "e", "g", "h", "l", "m"] {
            assert!(r.contains(name), "{name}");
        }
        assert!(!r.contains("n"));
        // A comment over lines still hides what is in it, before and after
        // one that never closes.
        let js = "/* new OpenAI();\n new OpenAI(); */\nnew OpenAI();\n/* open\nnew OpenAI();\n";
        let lines: Vec<_> = scan_source(Lang::Js, "a.js", js, None).iter().map(|a| a.location.line).collect();
        assert_eq!(lines, [Some(3), Some(5)]);
    }

    /// Import statements are read once, however many there are and however
    /// many names they have.
    #[test]
    fn python_import_gates_are_bounded() {
        let imports = format!("from ollama import {}\n", vec!["X"; 2560].join(", ")).repeat(1024);
        let text = format!("{imports}c = Client()\n");
        let started = std::time::Instant::now();
        assert!(scan_source(Lang::Python, "a.py", &text, None).is_empty());
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    /// With syntax analysis, in each language: a base URL bound to a
    /// constant resolves (`other-host`, with its endpoint), a multi-line
    /// call is read whole, a base URL that does not resolve is
    /// `unresolved`, and the same constructor in a comment, a string
    /// literal or a Python docstring gives nothing. Without the analysis
    /// the constant is never resolved.
    #[cfg(feature = "ast")]
    #[test]
    fn constants_resolve_and_comments_give_nothing_in_each_language() {
        use ast::Grammar;
        type Want = &'static [(usize, &'static str, Option<AiRoute>)];
        let gw = Some(AiEndpoint { scheme: "https".into(), host: "gw.corp.example".into(), port: None });
        let cases: [(Grammar, &str, &str, Want); 7] = [
            (
                Grammar::Python,
                "a.py",
                "GATEWAY = \"https://gw.corp.example/v1\"\n'''client = OpenAI()'''\ndef make():\n    \"\"\"client = OpenAI(base_url=GATEWAY)\"\"\"\n    # client = OpenAI()\n    return OpenAI(\n        base_url=GATEWAY,\n        api_key=os.environ[\"OPENAI_API_KEY\"],\n    )\nc = OpenAI(base_url=UNKNOWN)\ns = \"OpenAI()\"\n",
                &[(6, "OpenAI", Some(AiRoute::OtherHost)), (10, "OpenAI", Some(AiRoute::Unresolved))],
            ),
            (
                Grammar::Java,
                "A.java",
                "class A {\n  static final String GW = \"https://gw.corp.example\";\n  // OpenAIOkHttpClient.builder().build();\n  String s = \"OpenAIOkHttpClient.builder()\";\n  OpenAIClient c = OpenAIOkHttpClient.builder()\n      .apiKey(System.getenv(\"OPENAI_API_KEY\"))\n      .baseUrl(GW)\n      .build();\n  OpenAIClient d = OpenAIOkHttpClient.builder().baseUrl(other).build();\n}\n",
                &[(5, "OpenAIOkHttpClient", Some(AiRoute::OtherHost)), (9, "OpenAIOkHttpClient", Some(AiRoute::Unresolved))],
            ),
            (
                Grammar::Go,
                "a.go",
                "package a\nconst gw = \"https://gw.corp.example\"\n// c := openai.NewClient()\nfunc f() {\n\tc := openai.NewClient(option.WithBaseURL(gw), option.WithAPIKey(os.Getenv(\"OPENAI_API_KEY\")))\n\td := anthropic.NewClient(\n\t\toption.WithBaseURL(base),\n\t)\n\t_ = \"openai.NewClient()\"\n}\n",
                &[(5, "openai.NewClient", Some(AiRoute::OtherHost)), (6, "anthropic.NewClient", Some(AiRoute::Unresolved))],
            ),
            (
                Grammar::TypeScript,
                "a.ts",
                "const GW: string = \"https://gw.corp.example\";\n// new OpenAI()\n/* new Anthropic() */\nconst a = new OpenAI({ baseURL: GW, apiKey: process.env.OPENAI_API_KEY });\nconst b = new Anthropic({\n  baseURL: other,\n});\nconst s = 'new OpenAI()';\n",
                &[(4, "OpenAI", Some(AiRoute::OtherHost)), (5, "Anthropic", Some(AiRoute::Unresolved))],
            ),
            (
                Grammar::JavaScript,
                "a.js",
                "const GW = 'https://gw.corp.example';\n// new OpenAI()\nconst a = new OpenAI({\n  baseURL: GW,\n});\nconst b = new OpenAI({ baseURL: `${host}/v1` });\n",
                &[(3, "OpenAI", Some(AiRoute::OtherHost)), (6, "OpenAI", Some(AiRoute::Unresolved))],
            ),
            (
                Grammar::CSharp,
                "A.cs",
                "class A {\n  const string Gw = \"https://gw.corp.example\";\n  // var x = new OpenAIClient(key);\n  void F() {\n    var c = new AzureOpenAIClient(new Uri(Gw), cred);\n    var d = new OpenAIClient(cred, new OpenAIClientOptions { Endpoint = new Uri(other) });\n    var s = \"new OpenAIClient(k)\";\n  }\n}\n",
                &[(5, "AzureOpenAIClient", Some(AiRoute::OtherHost)), (6, "OpenAIClient", Some(AiRoute::Unresolved))],
            ),
            (
                Grammar::Rust,
                "a.rs",
                "use async_openai::Client;\nconst GW: &str = \"https://gw.corp.example/v1\";\n/// Client::new()\nfn f() {\n    let a = Client::with_config(OpenAIConfig::new()\n        .with_api_base(GW));\n    let b = Client::with_config(OpenAIConfig::new().with_api_base(base));\n    let s = \"Client::new()\";\n}\n",
                &[(5, "async_openai::Client", Some(AiRoute::OtherHost)), (7, "async_openai::Client", Some(AiRoute::Unresolved))],
            ),
        ];
        for (g, path, src, want) in cases {
            let a = ast::analyze(g, src).unwrap_or_else(|| panic!("{g:?}: no analysis"));
            let found = scan_source(g.lang(), path, src, Some(&a));
            let got: Vec<(usize, &str, Option<AiRoute>)> =
                found.iter().map(|x| (x.location.line.unwrap(), x.name.as_str(), x.route)).collect();
            assert_eq!(got, want, "{g:?}");
            assert_eq!(found[0].endpoint, gw, "{g:?}: the constant's host");
            assert_eq!(found[1].endpoint, None, "{g:?}");
            let plain = scan_source(g.lang(), path, src, None);
            assert!(plain.iter().all(|x| x.endpoint.is_none()), "{g:?}: no constant without the analysis");
        }
    }

    /// The routes of `text` with syntax analysis (when the build has it) and
    /// without, in the grammar of `ext`.
    fn routes(ext: &str, text: &str) -> Vec<Vec<(usize, Option<AiRoute>)>> {
        let g = ast::Grammar::for_extension(ext).unwrap();
        let shape = |a: Option<&ast::Analysis>| {
            scan_source(g.lang(), "x", text, a).iter().map(|x| (x.location.line.unwrap(), x.route)).collect::<Vec<_>>()
        };
        let mut out = vec![shape(None)];
        if let Some(a) = ast::analyze(g, text) {
            out.push(shape(Some(&a)));
        }
        out
    }

    /// U5-F1: a character of more than one byte in a literal, before or
    /// after an escape, is no crash. A host that is not ASCII is unresolved.
    #[test]
    fn u5_f1_non_ascii_text_never_panics() {
        for (ext, text) in [
            ("py", "c = OpenAI(base_url=\"https://é.fr\")\n"),
            ("py", "c = OpenAI(base_url=\"https://gw\\é.fr\")\n"),
            ("py", "c = OpenAI(base_url='\\\u{1f600}')\n"),
            ("py", "c = OpenAI(base_url=\"https://gw.corp.example\"\u{a0}\"é\")\n"),
            ("py", "c = OpenAI(base_url=\"é"),
            ("ts", "const c = new OpenAI({ baseURL: `https://é.fr` });\n"),
            ("go", "package a\nvar c = openai.NewClient(option.WithBaseURL(`é`))\n"),
            ("java", "class A { Object c = OpenAIOkHttpClient.builder().baseUrl(\"https://é.fr\").build(); }\n"),
            ("cs", "class A { object c = new OllamaApiClient(new Uri(@\"https://é.fr\")); }\n"),
            ("rs", "use ollama_rs::Ollama;\nfn f() { let c = Ollama::from_url(r#\"é\"#); }\n"),
        ] {
            for r in routes(ext, text) {
                assert_eq!(r.len(), 1, "{ext}: {text}");
                assert_eq!(r[0].1, Some(AiRoute::Unresolved), "{ext}: {text}");
            }
        }
        // Text around the call does not matter.
        for r in routes("py", "é = 'é'; c = OpenAI(organization='é', base_url='https://gw.corp.example')  # é\n") {
            assert_eq!(r, [(1, Some(AiRoute::OtherHost))]);
        }
    }

    /// U5-F2: a base URL that is not the whole value of the call's own
    /// argument, or is not the only one, never gives its host to the client.
    #[test]
    fn u5_f2_only_the_calls_own_whole_literal_is_its_route() {
        const GW: &str = "https://gw.corp.example";
        let cases: &[(&str, &[&str])] = &[
            (
                "py",
                &[
                    "OpenAI(base_url=\"GW\" \".evil.test/v1\")",
                    "OpenAI(base_url=\"GW\\x2eevil.test\")",
                    "OpenAI(base_url=\"GW\\\\@evil.test\")",
                    "OpenAI(base_url=r\"GW\\@evil.test\")",
                    "OpenAI(base_url=\"GW\" if False else \"https://evil.test\")",
                    "OpenAI(base_url=\"GW\" and EVIL)",
                    "OpenAI(base_url=(\"GW\"))",
                    "OpenAI(base_url=\"GW\".replace(\"gw\", \"evil\"))",
                    "OpenAI(base_url=\"GW\", **kw)",
                    "OpenAI(http_client=Foo(base_url=\"GW\"), base_url=\"https://evil.test\")",
                    "OpenAI(http_client=Foo(base_url=\"GW\"))",
                    "OpenAI(organization=\"base_url='GW'\", base_url=evil)",
                    "OpenAI(organization=\"base_url='GW'\")",
                    "OpenAI(default_headers={\"base_url\": \"GW\"})",
                    "OpenAI(timeout=(base_url := \"GW\"))",
                    "genai.Client(http_options=opts)",
                    "genai.Client(http_options=types.HttpOptions(base_url=\"GW\", **o))",
                    "genai.Client(http_options={\"base\\u005furl\": \"https://evil.test\"})",
                    "genai.Client(http_options=pick(types.HttpOptions(base_url=\"GW\")))",
                    "cohere.Client(\"key\", \"https://evil.test\")",
                    "cohere.Client(environment=env)",
                    "ollama.Client(evil)",
                    "ollama.Client(\"GW\" + evil)",
                ],
            ),
            (
                "ts",
                &[
                    "new OpenAI({ baseURL: \"GW\\u002eevil.test\" })",
                    "new OpenAI({ baseURL: \"GW\" && evil })",
                    "new OpenAI({ baseURL: \"GW\" ? evil : evil })",
                    "new OpenAI({ baseURL: \"GW\", ...evil })",
                    "new OpenAI({ baseURL: \"GW\", baseURL: evil })",
                    "new OpenAI({ baseURL: \"GW\", \"baseURL\": evil })",
                    "new OpenAI({ baseURL: \"GW\", [k]: evil })",
                    "new OpenAI({ baseURL: \"GW\", base\\u0055RL: evil })",
                    "new OpenAI({ baseURL: \"GW\", \"base\\u0055RL\": evil })",
                    "new OpenAI({ defaultHeaders: { baseURL: \"GW\" } })",
                    "new OpenAI({ /* baseURL: \"GW\", */ baseURL: evil })",
                    "new OpenAI({ baseURL: \"GW\" }, evil)",
                    "new OpenAI(Object.assign({ baseURL: \"GW\" }, evil))",
                    "new OpenAI({ baseURL })",
                    "new OpenAI({ get baseURL() { return evil } })",
                    "new OpenAI({ baseURL: r`GW` })",
                    "new CohereClient({ environment: \"GW\", baseUrl: \"https://evil.test\" })",
                    "new GoogleGenAI({ httpOptions })",
                    "new GoogleGenAI({ httpOptions: opts })",
                ],
            ),
            (
                "go",
                &[
                    "openai.NewClient(option.WithBaseURL(\"GW\"), option.WithBaseURL(evil))",
                    "openai.NewClient(option.WithBaseURL(\"GW\"), evil...)",
                    "openai.NewClient(option.WithBaseURL(\"GW\"), evil)",
                    "openai.NewClient(option.WithBaseURL(\"GW\" + evil))",
                    "openai.NewClient(wrap(option.WithBaseURL(\"GW\")))",
                    "openai.NewClient(azure.WithEndpoint(\"https://evil.test\", v))",
                    "openai.NewClient(evilOption)",
                ],
            ),
            (
                "java",
                &[
                    "OpenAIOkHttpClient.builder().baseUrl(\"GW\").baseUrl(evil).build()",
                    "OpenAIOkHttpClient.builder().baseUrl(\"GW\").fromEnv().build()",
                    "OpenAIOkHttpClient.builder().httpClient(x.baseUrl(\"GW\")).build()",
                    "OpenAIOkHttpClient.builder().baseUrl(\"GW\")",
                    "OpenAIOkHttpClient.builder().apiKey(k)",
                    "OpenAIOkHttpClient.builder().baseUrl(URI.create(\"GW\").resolve(\"https://evil.test\").toString()).build()",
                    "OpenAIOkHttpClient.builder().build().withOptions(o -> o.baseUrl(\"GW\"))",
                ],
            ),
            (
                "cs",
                &[
                    "new AzureOpenAIClient(new Uri(\"GW\\u002eevil.test\"), cred)",
                    "new AzureOpenAIClient(new Uri(\"GW\", evil), cred)",
                    "new AzureOpenAIClient(new Uri(new Uri(\"GW\"), evil), cred)",
                    "new OpenAIClient(cred, Pick(new OpenAIClientOptions { Endpoint = new Uri(\"GW\") }))",
                    "new OpenAIClient(cred, evil)",
                    "new ChatClient(\"m\", cred, Options())",
                ],
            ),
            (
                "rs",
                &[
                    "async_openai::Client::with_config(OpenAIConfig::new().with_api_base(\"GW\\u{2e}evil.test\"))",
                    "async_openai::Client::with_config(OpenAIConfig::new().with_api_base(\"GW\").with_api_base(evil))",
                    "async_openai::Client::with_config(pick(OpenAIConfig::new().with_api_base(\"GW\")))",
                    "async_openai::Client::with_config(OpenAIConfig::new().with_api_base(\"GW\").merge(evil))",
                    "async_openai::Client::with_config(make_config())",
                    "async_openai::Client::build(http, OpenAIConfig::new(), backoff)",
                ],
            ),
        ];
        for (ext, sources) in cases {
            for src in *sources {
                let call = src.replace("GW", GW);
                let text = match *ext {
                    "java" => format!("class A {{ Object c = {call}; }}\n"),
                    "cs" => format!("class A {{ object c = {call}; }}\n"),
                    "go" => format!("package a\nvar c = {call}\n"),
                    "rs" => format!("fn f() {{ let c = {call}; }}\n"),
                    _ => format!("c = {call}\n"),
                };
                for r in routes(ext, &text) {
                    assert_eq!(r.len(), 1, "{text}");
                    assert_eq!(r[0].1, Some(AiRoute::Unresolved), "{text}");
                }
            }
        }
        // Another statement on the line says nothing about the client.
        for (ext, text) in [
            ("java", "class A { void f() { x = OpenAIOkHttpClient.fromEnv(); g.baseUrl(\"https://gw.corp.example\"); } }\n"),
            ("rs", "fn f() { let c = async_openai::Client::new(); z.with_api_base(\"https://gw.corp.example\"); }\n"),
        ] {
            for r in routes(ext, text) {
                assert_eq!(r, [(1, Some(AiRoute::DefaultProvider))], "{text}");
            }
        }
        // The plain forms still resolve.
        for (ext, text) in [
            ("py", "c = OpenAI(\n    api_key=k,  # base_url\n    timeout=60 * 2,\n    base_url=\"https://gw.corp.example\",\n)\n"),
            ("py", "c = genai.Client(http_options={\"base_url\": \"https://gw.corp.example\"})\n"),
            ("py", "c = ollama.Client(\"https://gw.corp.example\", timeout=3)\n"),
            ("py", "c = OpenAI \\\n  (base_url='https://gw.corp.example')\n"),
            ("ts", "const c = new OpenAI({ 'baseURL': \"https://gw.corp.example\", } as ClientOptions);\n"),
            ("ts", "const c = new GoogleGenAI({ httpOptions: { baseUrl: `https://gw.corp.example` } });\n"),
            ("go", "package a\nvar c, _ = genai.NewClient(ctx, &genai.ClientConfig{HTTPOptions: genai.HTTPOptions{BaseURL: \"https://gw.corp.example\"}})\n"),
            ("java", "class A { Object c = new OpenAIClientBuilder().endpoint(\"https://gw.corp.example\").buildClient(); }\n"),
            ("cs", "class A { object c = new OpenAIClient(cred, new OpenAIClientOptions() { Endpoint = new Uri(\"https://gw.corp.example\", UriKind.Absolute) }); }\n"),
            ("cs", "class A { object c = new PredictionServiceClientBuilder { Endpoint = \"https://gw.corp.example\" }.Build(); }\n"),
            ("cs", "class A { object c = new PredictionServiceClientBuilder() { Endpoint = \"https://gw.corp.example\" }.Build(); }\n"),
            ("rs", "use ollama_rs::Ollama;\nfn f() { let c = Ollama::from_url(Url::parse(\"https://gw.corp.example\").unwrap()); }\n"),
        ] {
            let all = routes(ext, text);
            // Without the analysis a call must close on its line.
            let r = all.last().unwrap();
            if cfg!(feature = "ast") || text.lines().count() == 1 {
                assert_eq!(r.iter().map(|x| x.1).collect::<Vec<_>>(), [Some(AiRoute::OtherHost)], "{text}");
            }
        }
    }

    /// The route of the one client in each text; both with and without the
    /// syntax analysis.
    fn each_route(ext: &str, text: &str, line: usize, route: AiRoute) {
        for r in routes(ext, text) {
            assert_eq!(r, [(line, Some(route))], "{ext}: {text}");
        }
    }

    /// U5b-4: what is chained after the constructor can change where the
    /// client sends its requests.
    #[test]
    fn u5b_4_later_options_make_the_route_unresolved() {
        for (ext, text) in [
            ("py", "c = OpenAI(base_url='GW').with_options(base_url='https://evil.test')\n"),
            ("py", "c = OpenAI(base_url='GW').copy(base_url=evil)\n"),
            ("py", "c = (OpenAI(base_url='GW')).with_options(**kw)\n"),
            ("py", "c = OpenAI().with_options(max_retries=2).with_options(base_url=evil)\n"),
            ("py", "r = OpenAI(base_url='GW').beta.with_options(base_url=evil).x()\n"),
            ("js", "const c = new OpenAI({ baseURL: 'GW' }).withOptions({ baseURL: evil });\n"),
            ("js", "const c = (new OpenAI({ baseURL: 'GW' })).withOptions({ baseURL: evil });\n"),
            ("js", "const c = new OpenAI({ baseURL: 'GW' })!.withOptions(o);\n"),
            ("java", "class A { Object c = OpenAIOkHttpClient.builder().baseUrl(\"GW\").build().withOptions(o -> o.baseUrl(e)); }\n"),
        ] {
            each_route(ext, &text.replace("GW", "https://gw.corp.example"), 1, AiRoute::Unresolved);
        }
        // Through its variable, before or after.
        for (ext, text) in [
            ("py", "c = OpenAI(base_url='https://gw.corp.example')\nc.base_url = evil\n"),
            ("py", "self.c = OpenAI(base_url='https://gw.corp.example')\nd = self.c.with_options(base_url=evil)\n"),
            ("js", "const c = new OpenAI({ baseURL: 'https://gw.corp.example' });\nc.baseURL = evil;\n"),
            ("js", "const c = new OpenAI();\nconst d = c.withOptions({ ...evil });\n"),
        ] {
            each_route(ext, text, 1, AiRoute::Unresolved);
        }
        // Use of the client says nothing about its address.
        for (ext, text) in [
            ("py", "r = OpenAI(base_url='https://gw.corp.example').chat.completions.create(model='m', messages=[])\n"),
            (
                "py",
                "c = OpenAI(base_url='https://gw.corp.example')\nd = c.with_options(timeout=3)\nx.base_url = 1\nif c.base_url == 2: pass\n",
            ),
            ("js", "const r = await new OpenAI({ baseURL: 'https://gw.corp.example' }).chat.completions.create({ model: 'm' });\n"),
            ("js", "f(new OpenAI({ baseURL: 'https://gw.corp.example' })).copy();\n"),
        ] {
            each_route(ext, text, 1, AiRoute::OtherHost);
        }
    }

    /// U5b-7: a client under another name, or with its type on the left.
    #[test]
    fn u5b_7_renamed_and_target_typed_clients_are_found() {
        for (ext, text, line, route) in [
            ("py", "from openai import OpenAI as LLM\nc = LLM()\n", 2, AiRoute::DefaultProvider),
            (
                "py",
                "from openai import (\n    Stream,\n    AsyncOpenAI as LLM,\n)\nc = LLM(base_url='https://gw.corp.example')\n",
                5,
                AiRoute::OtherHost,
            ),
            ("py", "from mistralai import Mistral\nc = Mistral(api_key=k)\n", 2, AiRoute::DefaultProvider),
            ("py", "import mistralai as m\nc = m.Mistral(api_key=k)\n", 2, AiRoute::DefaultProvider),
            ("py", "from google import genai as g\nc = g.Client()\n", 2, AiRoute::DefaultProvider),
            ("py", "from ollama import Client as C\nc = C(host='https://gw.corp.example')\n", 2, AiRoute::OtherHost),
            ("py", "import anthropic\nc = anthropic.AsyncAnthropicBedrock()\n", 2, AiRoute::DefaultProvider),
            ("py", "from anthropic import AnthropicVertex\nc = AnthropicVertex(region='r')\n", 2, AiRoute::DefaultProvider),
            ("js", "import AI from 'openai';\nconst c = new AI({ baseURL: 'https://gw.corp.example' });\n", 2, AiRoute::OtherHost),
            ("js", "import Claude, { type Message } from '@anthropic-ai/sdk';\nconst c = new Claude();\n", 2, AiRoute::DefaultProvider),
            ("ts", "import { OpenAI as X, toFile } from \"openai\";\nconst c = new X();\n", 2, AiRoute::DefaultProvider),
            ("js", "const { OpenAI: X } = require('openai');\nconst c = new X();\n", 2, AiRoute::DefaultProvider),
            ("js", "const X = require('openai');\nconst c = new X();\n", 2, AiRoute::DefaultProvider),
            ("js", "const X = require('openai').OpenAI;\nconst c = new X();\n", 2, AiRoute::DefaultProvider),
            ("js", "import { Mistral } from '@mistralai/mistralai';\nconst c = new Mistral({ apiKey });\n", 2, AiRoute::DefaultProvider),
            ("cs", "class A { ChatClient c = new(\"m\", cred); }\n", 1, AiRoute::DefaultProvider),
            ("cs", "class A { AzureOpenAIClient az = new(new Uri(\"https://gw.corp.example\"), cred); }\n", 1, AiRoute::OtherHost),
            ("cs", "class A { ChatClient? C { get; } = new(\"m\", cred); }\n", 1, AiRoute::DefaultProvider),
            ("cs", "class A { object c = new OpenAI.Chat.ChatClient(\"m\", cred); }\n", 1, AiRoute::DefaultProvider),
            ("cs", "using LLM = OpenAI.Chat.ChatClient;\nclass A { LLM c = new(\"m\", cred); }\n", 2, AiRoute::DefaultProvider),
            ("go", "package a\nimport oa \"github.com/openai/openai-go/v2\"\nvar c = oa.NewClient()\n", 3, AiRoute::DefaultProvider),
            (
                "rs",
                "use async_openai::{config::OpenAIConfig, Client as LLM};\nfn f() { let c = LLM::new(); }\n",
                2,
                AiRoute::DefaultProvider,
            ),
        ] {
            each_route(ext, text, line, route);
        }
        for (ext, text) in [
            ("py", "from helpers import Mistral\nc = Mistral()\n"),
            ("py", "from openai import OpenAIError as LLM\nc = LLM()\n"),
            ("py", "from openai import OpenAI as LLM\nc = LLM2(); d = x.LLM()\ndef LLM(): pass\n"),
            ("js", "import AI from './ai';\nconst c = new AI();\n"),
            ("js", "import OpenAI from 'openai';\nimport AI from 'x';\nconst c = new AI();\n"),
            ("cs", "class A { ChatClientOptions c = new(\"m\"); ChatClient d = Make(new(1)); }\n"),
            ("go", "package a\nimport oa \"example.com/openai-go\"\nvar c = oa.NewClient()\n"),
        ] {
            for r in routes(ext, text) {
                assert!(r.is_empty(), "{ext}: {text} {r:?}");
            }
        }
    }

    /// U5b-8: a visible argument that carries the requests elsewhere is no
    /// default route.
    #[test]
    fn u5b_8_an_own_transport_makes_the_route_unresolved() {
        for (ext, text) in [
            ("py", "c = OpenAI(http_client=httpx.Client(proxy='https://p.example'))\n"),
            ("py", "c = OpenAI(http_client=make())\n"),
            ("py", "c = OpenAI(base_url='https://gw.corp.example', http_client=client)\n"),
            ("py", "c = OpenAI(http_client=DefaultHttpxClient(transport=t))\n"),
            ("js", "const c = new OpenAI({ fetch: f });\n"),
            ("js", "const c = new OpenAI({ baseURL: 'https://gw.corp.example', httpAgent: a });\n"),
            ("js", "const c = new OpenAI({ fetch });\n"),
            ("go", "package a; var c = openai.NewClient(option.WithHTTPClient(h))\n"),
            ("java", "class A { Object c = AnthropicOkHttpClient.builder().backend(b).build(); }\n"),
            ("java", "class A { Object c = OpenAIOkHttpClient.builder().fromEnv().proxy(p).build(); }\n"),
            ("cs", "class A { object c = new OpenAIClient(cred, new OpenAIClientOptions() { Transport = t }); }\n"),
        ] {
            each_route(ext, text, 1, AiRoute::Unresolved);
        }
        for (ext, text) in [
            ("py", "c = OpenAI(http_client=None)\n"),
            ("py", "c = OpenAI(http_client=httpx.Client(timeout=3, verify=ctx))\n"),
            ("js", "const c = new OpenAI({ apiKey: await prefetch(1), organization: o });\n"),
        ] {
            each_route(ext, text, 1, AiRoute::DefaultProvider);
        }
    }

    /// U5b-8: the approved host with another scheme is no gateway.
    #[test]
    fn u5b_8_a_gateway_is_reached_over_http() {
        let hosts = ["gw.corp.example".to_string()];
        for (scheme, route) in
            [("https", AiRoute::Gateway), ("HTTP", AiRoute::Gateway), ("file", AiRoute::OtherHost), ("ftp", AiRoute::OtherHost)]
        {
            let mut a = scan_source(Lang::Python, "a.py", &format!("OpenAI(base_url='{scheme}://gw.corp.example/v1')\n"), None);
            apply_gateway_hosts(&mut a, &hosts);
            assert_eq!(a[0].route, Some(route), "{scheme}");
        }
    }

    /// Many names, chains and copies are read in linear time.
    #[test]
    fn u5b_names_and_chains_are_read_in_linear_time() {
        let started = std::time::Instant::now();
        let n = 60_000;
        let names: String = (0..n).map(|i| format!("OpenAI as L{i}, ")).collect();
        let py = format!("from openai import ({names})\n{}", "L7()\n".repeat(1000));
        assert_eq!(scan_source(Lang::Python, "a.py", &py, None).len(), 1000);
        for (lang, text) in [
            (Lang::Python, format!("x = OpenAI(){}\n", ".a()".repeat(500_000))),
            (Lang::Python, "c = OpenAI().copy\n".repeat(20_000)),
            (Lang::Python, "c.with_options(".repeat(130_000)),
            (Lang::Python, format!("{}OpenAI(){}", "(".repeat(500_000), ")".repeat(500_000))),
            (Lang::Js, "import {".repeat(250_000)),
            (Lang::Js, "import {A as B} from 'openai';\n".repeat(60_000)),
            (Lang::Js, " from 'openai'".repeat(140_000)),
            (Lang::CSharp, "ChatClient a {".repeat(140_000)),
            (Lang::Go, "import a \"github.com/openai/openai-go\"\n".repeat(50_000)),
        ] {
            let one = std::time::Instant::now();
            scan_source(lang, "a", &text, None);
            assert!(one.elapsed() < std::time::Duration::from_secs(10), "{} {:?}", &text[..20], one.elapsed());
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(60), "{:?}", started.elapsed());
    }

    /// V6-1 and V6-4: lists that do close, lines that go on, and a `for`
    /// without its `in`. One client in the file, so that it is read whole.
    #[test]
    fn v6_1_import_lists_and_loops_are_read_in_linear_time() {
        let size = 3_000;
        let shapes: [(&str, &str, &str, &str); 12] = [
            ("one closing bracket", "", "from openai import (a,\n", ")\n"),
            ("mixed brackets", "", "from openai import (a,\nimport (b as c,\nfrom m import d,\n", ")\n"),
            ("lines that go on", "", "from openai import a,\\\n", "\n"),
            ("plain imports that go on", "", "import a,\\\n", "\n"),
            ("only the word", "", "import ,\\\r\n", "\n"),
            ("in one line", "", "import (#;from a import b as c,", ")\n"),
            ("in a string", "'''", "\nfrom openai import (a, b\n", ")'''\n"),
            ("loops", "", "for x as a ", "\n"),
            ("loops in brackets", "", "for (x as a\n", "in b)\n"),
            ("loops and imports", "", "for x as a import (b, ", "in c)\n"),
            ("cases", "", "case a as b \\\n", "\n"),
            ("assignments", "", "a = b = setattr(c, d) as (e ", "\n"),
        ];
        for (what, before, piece, after) in shapes {
            for client in ["", "c = OpenAI(base_url=U)\n"] {
                let make = |n| format!("{client}{before}{}{after}{client}", piece.repeat(n));
                crate::growth::assert_linear(what, size, make, |text| {
                    scan_source(Lang::Python, "a.py", text, None);
                    // Read only for a file with syntax analysis.
                    Rebound::of(Lang::Python, text);
                });
            }
        }
        // Clients in one long statement.
        crate::growth::assert_linear(
            "clients",
            4_000,
            |n| format!("c.base_url = x\nx = [{}]\n", "OpenAI(a=(1,\n2)),\nwith OpenAI() as d, ".repeat(n)),
            |text| {
                scan_source(Lang::Python, "a.py", text, None);
            },
        );
        for (lang, piece) in [
            (Lang::Go, "import . \"github.com/openai/openai-go\"\nimport a `google.golang.org/genai`\nfor a := range b { case a, b }\n"),
            (Lang::Rust, "use async_openai::{config::{OpenAIConfig}, Client as A\nClient::<OpenAIConfig<\nClient::<A>\n"),
            (Lang::Jvm, "com.openai.client. a (b instanceof C d, com.openai.OpenAIOkHttpClient\n.builder\n"),
            (Lang::Js, "import A, { B } from 'npm:openai@4'\nObject.assign(a.b.c, new OpenAI(\nrequire('https://esm.sh/openai@4')\n"),
        ] {
            let what = format!("{lang:?}");
            crate::growth::assert_linear(
                &what,
                3_000,
                |n| piece.repeat(n),
                |text| {
                    scan_source(lang, "a", text, None);
                },
            );
        }
    }

    /// V6-1: what the bounded reading of the lists still finds.
    #[test]
    fn v6_1_no_import_hides_another() {
        let names =
            |text: &str, bracket| import_list(text, bracket).into_iter().map(|(n, b)| format!("{n}>{b}")).collect::<Vec<_>>().join(" ");
        assert_eq!(names("a, b as c,\n  d)\ne", true), "a>a b>c d>d");
        assert_eq!(names("a, b as c; d", false), "a>a b>c");
        assert_eq!(names("a, \\\r\n b as \\\n c\nd, e", false), "a>a b>c");
        assert_eq!(names("a.b as c, d\n", false), "a.b>c d>d");
        assert_eq!(names("a,\nfrom openai import (b", true), "a>a");
        assert_eq!(names("a\nimport b", true), "a>a");
        assert_eq!(names("*\n", false), "");
        assert_eq!(names("", true), "");
        for text in [
            "from openai import (  # noqa: E501, (x)\n    OpenAI as X,  # from y import\n)\nc = X()\n",
            "s = '''\nfrom m import (\n'''\nfrom openai import OpenAI as X\nc = X()\n",
            "s = '''\nfrom m import a, b (\n'''\nfrom openai import (OpenAI as X)\nc = X()\n",
            "from openai import Stream, \\\n    OpenAI as X\nc = X()\n",
            "from openai import Stream, \\\r\n    OpenAI as X\r\nc = X()\r\n",
            "import a, b; from openai import OpenAI as X; c = X()\n",
        ] {
            assert_eq!(scan_source(Lang::Python, "a.py", text, None).len(), 1, "{text}");
        }
        // The names that rebind a constant.
        let r = Rebound::of(
            Lang::Python,
            "if 1: from m import a\nx = 1; from m import b\nfrom m import c, \\\n  d\nfor (e,\n  f) in g: pass\n[y for h, i in j]\nfor k:\nfor l\nz\nimport m as n\n",
        );
        for name in ["a", "b", "c", "d", "e", "f", "h", "i", "k", "l", "n"] {
            assert!(r.contains(name), "{name}");
        }
        for name in ["g", "j", "x", "y", "z", "pass"] {
            assert!(!r.contains(name), "{name}");
        }
    }

    /// V6-7: every name that the statement gives a client.
    #[cfg(feature = "ast")]
    #[test]
    fn v6_7_a_client_is_moved_through_each_of_its_names() {
        let py = "OpenAI(base_url='https://gw.corp.example')";
        for text in [
            "with NEW as c:\n    c.base_url = 'https://evil.test'\n",
            "async with NEW as c:\n    c.base_url = evil\n",
            "with open(p) as f, NEW as (c):\n    d = c.with_options(base_url=evil)\n",
            "a = c = NEW\na.base_url = evil\n",
            "a = c = NEW\nc.base_url = evil\n",
            "self.a = b = self.c = NEW\nself.a.base_url = evil\n",
            "a, b = NEW, 1\na.base_url = evil\n",
            "a: OpenAI = NEW\na.base_url = evil\n",
            "if (a := NEW):\n    a.base_url = evil\n",
            "x = 1; a = NEW\na.base_url = evil\n",
            "a = NEW\nsetattr(a, 'base_url', evil)\n",
            "self.a = NEW\nsetattr(self.a, 'base_url', evil)\n",
        ] {
            each_route("py", &text.replace("NEW", py), 1, AiRoute::Unresolved);
        }
        for text in [
            "const a = b = NEW;\na.baseURL = evil;\n",
            "const o = { client: NEW };\no.client.baseURL = evil;\n",
            "const a = NEW as any;\nObject.assign(a, { baseURL: evil });\n",
        ] {
            let text = text.replace("NEW", "new OpenAI({ baseURL: 'https://gw.corp.example' })");
            each_route("ts", &text, 1, AiRoute::Unresolved);
        }
        // Another statement's names are not the client's.
        for text in
            ["x.y = 1; c = NEW\nx.base_url = evil\n", "with NEW as c:\n    d.base_url = evil\n", "c = NEW\nif c.base_url == evil: pass\n"]
        {
            each_route("py", &text.replace("NEW", py), 1, AiRoute::OtherHost);
        }
        let text = format!("x = 1\nc = {py}\nx.base_url = evil\n");
        each_route("py", &text, 2, AiRoute::OtherHost);
    }

    /// V6-8: usual forms that no rule knew.
    #[cfg(feature = "ast")]
    #[test]
    fn v6_8_more_forms_of_a_client_are_found() {
        for (ext, text, line, route) in [
            ("rs", "use async_openai::{config::OpenAIConfig, Client};\nfn f() { let c = Client::<OpenAIConfig>::new(); }\n", 2, AiRoute::DefaultProvider),
            ("rs", "use async_openai::{config::{OpenAIConfig}, Client};\nfn f() { let c = Client::new(); }\n", 2, AiRoute::DefaultProvider),
            ("rs", "use async_openai::{config::{OpenAIConfig}, Client as X};\nfn f() { let c = X::<OpenAIConfig>::new(); }\n", 2, AiRoute::DefaultProvider),
            ("rs", "use async_openai::Client;\nfn f() { let c: Client<OpenAIConfig> = Client::default(); }\n", 2, AiRoute::DefaultProvider),
            (
                "rs",
                "fn f() { let c = async_openai::Client::<OpenAIConfig>::with_config(OpenAIConfig::new().with_api_base(\"https://gw.corp.example\")); }\n",
                1,
                AiRoute::OtherHost,
            ),
            ("java", "class A { Object c = com.openai.client.okhttp.OpenAIOkHttpClient.builder().build(); }\n", 1, AiRoute::DefaultProvider),
            (
                "java",
                "class A { Object c = com.openai.client.okhttp.OpenAIOkHttpClient.builder().baseUrl(\"https://gw.corp.example\").build(); }\n",
                1,
                AiRoute::OtherHost,
            ),
            ("js", "import AI from 'npm:openai@4';\nconst c = new AI();\n", 2, AiRoute::DefaultProvider),
            ("ts", "import { OpenAI as X } from \"npm:openai@4.1.0\";\nconst c = new X();\n", 2, AiRoute::DefaultProvider),
            ("js", "import AI from 'npm:@anthropic-ai/sdk@0.30';\nconst c = new AI();\n", 2, AiRoute::DefaultProvider),
            ("js", "import AI from 'https://esm.sh/openai@4';\nconst c = new AI();\n", 2, AiRoute::DefaultProvider),
            ("js", "import { Mistral } from 'npm:@mistralai/mistralai@1';\nconst c = new Mistral();\n", 2, AiRoute::DefaultProvider),
            ("go", "package a\nimport . \"github.com/openai/openai-go\"\nvar c = NewClient()\n", 3, AiRoute::DefaultProvider),
            ("go", "package a\nimport (\n\t\"fmt\"\n\t. \"github.com/openai/openai-go/v2\"\n)\nvar c = NewClient()\n", 6, AiRoute::DefaultProvider),
            ("go", "package a\nimport oa `github.com/openai/openai-go`\nvar c = oa.NewClient()\n", 3, AiRoute::DefaultProvider),
            ("py", "if 1: from openai import OpenAI as X\nc = X()\n", 2, AiRoute::DefaultProvider),
            ("py", "try: from openai import OpenAI as X\nexcept ImportError: X = None\nc = X()\n", 3, AiRoute::DefaultProvider),
        ] {
            each_route(ext, text, line, route);
        }
        for (ext, text) in [
            ("rs", "use async_openai::{config::OpenAIConfig};\nuse reqwest::Client;\nfn f() { let c = Client::new(); }\n"),
            ("rs", "use async_openai::Client;\nfn f() { let c = reqwest::Client::<X>::new(); }\n"),
            ("go", "package a\nimport . \"example.com/openai-go\"\nvar c = NewClient()\n"),
            ("go", "package a\nimport . \"github.com/openai/openai-go\"\nvar c = x.NewClient()\nfunc NewClient() {}\n"),
            ("js", "import AI from 'npm:other@4';\nconst c = new AI();\n"),
        ] {
            for r in routes(ext, text) {
                assert!(r.is_empty(), "{ext}: {text} {r:?}");
            }
        }
    }

    /// U5-F2 (I): a name the file binds again in a way the constant
    /// bookkeeping does not count is not a constant.
    #[cfg(feature = "ast")]
    #[test]
    fn u5_f2_a_rebound_constant_is_unresolved() {
        for (ext, text) in [
            ("py", "U = 'https://gw.corp.example'\nfrom conf import U\nc = OpenAI(base_url=U)\n"),
            ("py", "U = 'https://gw.corp.example'\nfrom conf import (\n  X,\n  U,\n)\nc = OpenAI(base_url=U)\n"),
            ("py", "U = 'https://gw.corp.example'\nfrom conf import *\nc = OpenAI(base_url=U)\n"),
            ("py", "U = 'https://gw.corp.example'\nimport evil as U\nc = OpenAI(base_url=U)\n"),
            ("py", "U = 'https://gw.corp.example'\nwith open(p) as U:\n    c = OpenAI(base_url=U)\n"),
            ("py", "U = 'https://gw.corp.example'\nprint(U := evil())\nc = OpenAI(base_url=U)\n"),
            ("py", "U = 'https://gw.corp.example'\ndef U(): pass\nc = OpenAI(base_url=U)\n"),
            ("py", "U = 'https://gw.corp.example'\nc = [OpenAI(base_url=U) for U in evil]\n"),
            ("py", "U = 'https://gw.corp.example'\nglobals()['U'] = evil\nc = OpenAI(base_url=U)\n"),
            ("go", "package a\nvar u = \"https://gw.corp.example\"\nfunc f() {\n\tflag.StringVar(&u, \"u\", u, \"\")\n\tc := openai.NewClient(option.WithBaseURL(u))\n}\n"),
            ("java", "class A {\n  String u = \"https://gw.corp.example\";\n  F f = u -> OpenAIOkHttpClient.builder().baseUrl(u).build();\n}\n"),
        ] {
            for r in routes(ext, text) {
                assert_eq!(r.len(), 1, "{text}");
                assert_eq!(r[0].1, Some(AiRoute::Unresolved), "{text}");
            }
        }
        // The name in a comment or a string rebinds nothing.
        let text = "U = 'https://gw.corp.example'\n# from conf import U\ns = 'import U as U'\nc = OpenAI(base_url=U)\n";
        assert_eq!(routes("py", text)[1], [(4, Some(AiRoute::OtherHost))]);
    }

    /// U5-F11: every client is reported: several on a line, any number in a
    /// file, calls on a very long line, one without parentheses.
    #[test]
    fn u5_f11_no_client_is_dropped() {
        let two = "a=OpenAI(base_url=\"https://gw.corp.example\"); b=OpenAI(base_url=\"https://evil.test\")\n";
        let a = scan_source(Lang::Python, "a.py", two, None);
        let hosts: Vec<&str> = a.iter().map(|x| x.endpoint.as_ref().unwrap().host.as_str()).collect();
        assert_eq!(hosts, ["gw.corp.example", "evil.test"]);
        let many = format!("{}c = OpenAI(base_url='https://evil.test')\n", "OpenAI()\n".repeat(3000));
        let a = scan_source(Lang::Python, "a.py", &many, None);
        assert_eq!((a.len(), a[3000].location.line, a[3000].route), (3001, Some(3001), Some(AiRoute::OtherHost)));
        let long = format!("x = '{}'; c = OpenAI(base_url='https://evil.test')\n", "y".repeat(200 * 1024));
        assert_eq!(got(Lang::Python, "a.py", &long, None), [(1, "OpenAI", Some(AiRoute::OtherHost))]);
        // An argument list too long to read is reported, not resolved.
        let args = format!("c = OpenAI(organization='{}', base_url='https://gw.corp.example')\n", "y".repeat(2 * MAX_SCOPE));
        assert_eq!(got(Lang::Python, "a.py", &args, None), [(1, "OpenAI", Some(AiRoute::Unresolved))]);
        for r in routes("ts", "const a = new OpenAI;\nconst b = new o.OpenAI({});\nconst c = [new Anthropic]\n") {
            assert_eq!(r, [(1, Some(AiRoute::DefaultProvider)), (2, Some(AiRoute::DefaultProvider)), (3, Some(AiRoute::DefaultProvider))]);
        }
        for r in routes("ts", "import { createOpenAI } from '@ai-sdk/openai';\nexport { createOpenAI };\n") {
            assert!(r.is_empty(), "a name is not a call: {r:?}");
        }
    }

    /// Without syntax analysis a stray quote, a private field or a comment
    /// before the code hides no client.
    #[test]
    fn lines_without_analysis_hide_no_client() {
        for (lang, text) in [
            (Lang::Js, "class A {\n  #client = new OpenAI();\n}\n"),
            (Lang::Js, "x // it's\n/* first */ new OpenAI();\n"),
            (Lang::Js, "\nconst t = <p>it's</p>, c = new OpenAI();\n"),
            (Lang::Js, "\nx = a / 2 /* b */ * new OpenAI();\n"),
            (Lang::Python, "s = '''a\n'''; c = OpenAI()\n"),
            (Lang::Python, "s = \"\"\"never closed\nc = OpenAI()\n"),
        ] {
            assert_eq!(got(lang, "a", text, None), [(2, "OpenAI", Some(AiRoute::DefaultProvider))], "{text}");
        }
        for (lang, text) in [
            (Lang::Js, "/*\n  new OpenAI();\n*/\n"),
            (Lang::Js, "/**\n * new OpenAI();\n */\n"),
            (Lang::Python, "s = '''\nc = OpenAI()\n'''\n"),
        ] {
            assert!(got(lang, "a", text, None).is_empty(), "{text}");
        }
    }
}
