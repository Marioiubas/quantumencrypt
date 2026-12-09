//! AI SDK and vector database client call sites (docs/design/aibom.md 2.2,
//! AI-06; PLAN_2.0 W1-08): experimental, behind `aegisq scan --ai`,
//! UNREVIEWED.
//!
//! **What.** A construction of a known client ([`RULES`]: `OpenAI(...)`,
//! `new Anthropic({...})`, `openai.NewClient(...)`,
//! `OpenAIOkHttpClient.builder()`, `new AzureOpenAIClient(...)`,
//! `OpenAIConfig::new()`, `chromadb.HttpClient(...)`...) in Python, Java,
//! Go, TypeScript/JavaScript, C# and Rust source. For an SDK client the
//! asset also says where the client sends its requests ([`AiRoute`]), and
//! which known AI environment variables the call reads ([`ENV_NAMES`], the
//! name only).
//!
//! **Where.** Only in code: a match that starts in a comment, a string
//! literal or a docstring gives nothing. With syntax analysis
//! ([`ast::Analysis`]) a multi-line call is read as its rendered logical
//! line, and an identifier passed as the base URL resolves through the
//! file's constants one level deep, as the crypto rules resolve constants.
//! Without it (no grammar, `--no-syntax`, a build without tree-sitter) the
//! physical line is read, quoted text and comment lines skipped; an
//! identifier is then never resolved.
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
//! | anything else: a variable, an expression, an environment read, an interpolated string, a relative URL, a configuration object or `**kwargs` the call does not show, a call that is not closed on the line without syntax analysis | `unresolved` |
//!
//! `gateway` is set only by [`apply_gateway_hosts`] from an exact host list
//! the caller supplies; the rules alone never produce it, and an unresolved
//! base URL is never `gateway`. A provider host is never `gateway` either,
//! even when the caller lists it: code that names a provider host calls
//! the provider directly (docs/design/aibom.md section 6).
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
use std::sync::LazyLock;

/// At most this many call-site assets per file.
pub const MAX_PER_FILE: usize = 1000;
/// Lines longer than this are not read.
const MAX_LINE: usize = 64 * 1024;
/// At most this many callee matches are looked at per logical line.
const MAX_MATCHES_PER_LINE: usize = 256;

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
    /// `WithBaseURL(`), by the language's syntax ([`marker_re`]).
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
    /// Where the client and its arguments are documented.
    pub source: &'static str,
}

const fn sdk(lang: Lang, re: &'static str, provider: &'static str, name: &'static str, url: Url, source: &'static str) -> ClientRule {
    ClientRule { lang, re, kind: AiKind::AiSdk, provider, name, url, no_default: false, source }
}

const fn azure(lang: Lang, re: &'static str, name: &'static str, url: Url, source: &'static str) -> ClientRule {
    ClientRule { lang, re, kind: AiKind::AiSdk, provider: "azure", name, url, no_default: true, source }
}

const fn vector(lang: Lang, re: &'static str, provider: &'static str, name: &'static str, source: &'static str) -> ClientRule {
    ClientRule { lang, re, kind: AiKind::VectorDb, provider, name, url: Url::None, no_default: false, source }
}

const PY_BASE: Url = Url::Named(&["base_url"]);
const JS_BASE: Url = Url::Named(&["baseURL"]);

/// The rule table. More specific rules come first: at one position the
/// first rule that matches wins.
pub static RULES: &[ClientRule] = &[
    // Python
    azure(
        Lang::Python,
        r"(?:openai\.)?(?:Async)?AzureOpenAI",
        "AzureOpenAI",
        Url::Named(&["azure_endpoint", "base_url"]),
        "https://github.com/openai/openai-python#microsoft-azure-openai",
    ),
    sdk(Lang::Python, r"(?:openai\.)?(?:Async)?OpenAI", "openai", "OpenAI", PY_BASE, "https://github.com/openai/openai-python"),
    sdk(
        Lang::Python,
        r"(?:anthropic\.)?(?:Async)?Anthropic",
        "anthropic",
        "Anthropic",
        PY_BASE,
        "https://github.com/anthropics/anthropic-sdk-python",
    ),
    sdk(Lang::Python, r"(?:groq\.)?(?:Async)?Groq", "groq", "Groq", PY_BASE, "https://github.com/groq/groq-python"),
    sdk(
        Lang::Python,
        r"mistralai\.Mistral",
        "mistral",
        "Mistral",
        Url::Named(&["server_url"]),
        "https://github.com/mistralai/client-python",
    ),
    sdk(Lang::Python, r"cohere\.(?:Async)?Client(?:V2)?", "cohere", "cohere Client", PY_BASE, "https://github.com/cohere-ai/cohere-python"),
    sdk(
        Lang::Python,
        r"ollama\.(?:Async)?Client",
        "ollama",
        "ollama Client",
        Url::Named(&["host"]),
        "https://github.com/ollama/ollama-python",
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
        r"new\s+AzureOpenAI",
        "AzureOpenAI",
        Url::Named(&["endpoint", "baseURL"]),
        "https://github.com/openai/openai-node#microsoft-azure-openai",
    ),
    sdk(Lang::Js, r"new\s+OpenAI", "openai", "OpenAI", JS_BASE, "https://github.com/openai/openai-node"),
    sdk(Lang::Js, r"new\s+Anthropic", "anthropic", "Anthropic", JS_BASE, "https://github.com/anthropics/anthropic-sdk-typescript"),
    sdk(Lang::Js, r"new\s+Groq", "groq", "Groq", JS_BASE, "https://github.com/groq/groq-typescript"),
    sdk(Lang::Js, r"createOpenAI", "openai", "createOpenAI", JS_BASE, "https://ai-sdk.dev/providers/ai-sdk-providers/openai"),
    sdk(Lang::Js, r"createAnthropic", "anthropic", "createAnthropic", JS_BASE, "https://ai-sdk.dev/providers/ai-sdk-providers/anthropic"),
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
    // C#
    azure(
        Lang::CSharp,
        r"new\s+AzureOpenAIClient",
        "AzureOpenAIClient",
        Url::FirstOr(&["Endpoint"]),
        "https://learn.microsoft.com/dotnet/api/overview/azure/ai.openai-readme",
    ),
    sdk(
        Lang::CSharp,
        r"new\s+OpenAIClient",
        "openai",
        "OpenAIClient",
        Url::Named(&["Endpoint"]),
        "https://github.com/openai/openai-dotnet",
    ),
    sdk(Lang::CSharp, r"new\s+ChatClient", "openai", "ChatClient", Url::Named(&["Endpoint"]), "https://github.com/openai/openai-dotnet"),
    // Rust
    azure(Lang::Rust, r"AzureConfig\s*::\s*new", "AzureConfig", Url::Named(&["with_api_base"]), "https://github.com/64bit/async-openai"),
    sdk(
        Lang::Rust,
        r"OpenAIConfig\s*::\s*new",
        "openai",
        "OpenAIConfig",
        Url::Named(&["with_api_base"]),
        "https://github.com/64bit/async-openai",
    ),
    sdk(
        Lang::Rust,
        r"async_openai\s*::\s*Client\s*::\s*new",
        "openai",
        "async_openai::Client",
        Url::Named(&["with_api_base"]),
        "https://github.com/64bit/async-openai",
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
    markers: Vec<Regex>,
    mentions: Vec<Regex>,
}

/// The regex of a named base URL argument in a language: its value starts
/// at the end of the match.
fn marker_re(lang: Lang, word: &str) -> String {
    let w = regex::escape(word);
    match lang {
        Lang::Python => format!(r"\b{w}\s*=\s*"),
        Lang::Js => format!(r#"(?:\b{w}|["']{w}["'])\s*:\s*"#),
        Lang::CSharp => format!(r"\b{w}\s*=\s*"),
        _ => format!(r"\b{w}\s*\(\s*"),
    }
}

static COMPILED: LazyLock<Vec<Compiled>> = LazyLock::new(|| {
    RULES
        .iter()
        .map(|rule| {
            let words: &[&str] = match rule.url {
                Url::None => &[],
                Url::Named(w) | Url::FirstOr(w) => w,
            };
            Compiled {
                rule,
                callee: Regex::new(&format!(r"(?:^|[^A-Za-z0-9_.$])({})\s*\(", rule.re)).expect("callee regex"),
                markers: words.iter().map(|w| Regex::new(&marker_re(rule.lang, w)).expect("marker regex")).collect(),
                mentions: words.iter().map(|w| Regex::new(&format!(r"\b{}\b", regex::escape(w))).expect("mention regex")).collect(),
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

/// One piece of code to match: a physical line or a rendered call.
struct Logical<'a> {
    text: &'a str,
    /// Whether a callee match at this offset is in code.
    in_code: &'a dyn Fn(usize) -> bool,
    /// Whether the text is a rendered call, which holds the whole call
    /// (and, for a builder chain, the whole chain).
    rendered: bool,
}

/// The argument text of a call whose `(` ends at `open` (exclusive): up to
/// the matching `)`, quote-aware. `None` when the call is not closed in
/// `text`.
fn arguments(text: &str, open: usize) -> Option<&str> {
    let bytes = text.as_bytes();
    let mut depth = 1usize;
    let mut quote: Option<u8> = None;
    let mut i = open;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == b'\\' {
                    i += 1;
                } else if b == q {
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' | b'`' => quote = Some(b),
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return text.get(open..i);
                    }
                }
                _ => {}
            },
        }
        i += 1;
    }
    None
}

/// The end of the first argument of `args` (a top-level `,` or the end).
fn first_argument(args: &str) -> &str {
    let bytes = args.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == b'\\' {
                    i += 1;
                } else if b == q {
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' | b'`' => quote = Some(b),
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => return &args[..i],
                _ => {}
            },
        }
        i += 1;
    }
    args
}

/// A string literal at the start of `s`: its content, or `None` when `s`
/// does not start with a plain literal (an interpolated string, a
/// concatenation and an unterminated literal are not plain).
fn literal_at(s: &str) -> Option<&str> {
    let s = s.trim_start();
    // Prefixes: Python (r, b, u, f), C# (@, $), Rust (r#, b).
    let prefix_len = s.find(['"', '\'', '`']).filter(|&p| p <= 3)?;
    let prefix = &s[..prefix_len];
    if !prefix.chars().all(|c| matches!(c, 'r' | 'R' | 'b' | 'B' | 'u' | 'U' | 'f' | 'F' | '@' | '$' | '#')) {
        return None;
    }
    if prefix.contains(['f', 'F', '$']) {
        return None;
    }
    let rest = &s[prefix_len..];
    let hashes = prefix.chars().filter(|c| *c == '#').count();
    let q = rest.as_bytes()[0];
    let triple = rest.len() >= 6 && rest.as_bytes()[1] == q && rest.as_bytes()[2] == q;
    let open = if triple { 3 } else { 1 };
    let body = &rest[open..];
    let close: String = std::iter::repeat_n(q as char, open).chain(std::iter::repeat_n('#', hashes)).collect();
    let raw = prefix.contains(['r', 'R', '@']);
    let mut i = 0;
    let bytes = body.as_bytes();
    while i < bytes.len() {
        if !raw && bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if body[i..].starts_with(&close) {
            let content = &body[..i];
            // A template literal with a placeholder is not plain.
            if q == b'`' && content.contains("${") {
                return None;
            }
            // Concatenation or a method on the literal: not the whole value.
            let after = body[i + close.len()..].trim_start();
            if after.starts_with(['+', '.', '%', '[']) && !after.starts_with("...") {
                return None;
            }
            return Some(content);
        }
        i += 1;
    }
    None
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

/// Unwrap a URL constructor around a value: `new Uri(...)` (C#),
/// `URI.create(...)` (Java), `url.Parse(...)` (Go), `Url::parse(...)`.
fn unwrap_url_constructor(s: &str) -> &str {
    static WRAP: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*(?:new\s+(?:System\.)?Uri|URI\.create|url\.Parse|Url\s*::\s*parse)\s*\(").expect("wrap"));
    match WRAP.find(s) {
        Some(m) => &s[m.end()..],
        None => s,
    }
}

/// The resolved base URL value: an endpoint, or `None` when it does not
/// resolve to an absolute URL with a valid host.
fn resolve_value(value: &str, analysis: Option<&ast::Analysis>) -> Option<AiEndpoint> {
    let value = unwrap_url_constructor(value);
    if let Some(content) = literal_at(value) {
        return normalise(content.trim());
    }
    let id = identifier_at(value)?;
    let (bound, _) = analysis?.constant(id)?;
    normalise(literal_at(bound)?.trim())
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

/// The route of a call, from the text the base URL marker is looked for
/// in (`scope`), and the endpoint when the base URL resolves.
fn route(c: &Compiled, scope: Option<&str>, args: Option<&str>, analysis: Option<&ast::Analysis>) -> (AiRoute, Option<AiEndpoint>) {
    let Some(scope) = scope else { return (AiRoute::Unresolved, None) };
    for m in &c.markers {
        if let Some(found) = m.find(scope) {
            return match resolve_value(&scope[found.end()..], analysis) {
                Some(e) => explicit(e),
                None => (AiRoute::Unresolved, None),
            };
        }
    }
    if let (Url::FirstOr(_), Some(args)) = (c.rule.url, args) {
        let first = first_argument(args);
        if !first.trim().is_empty() {
            return match resolve_value(first, analysis) {
                Some(e) => explicit(e),
                None => (AiRoute::Unresolved, None),
            };
        }
    }
    // The argument is named but not in a form we read (`{ baseURL }`).
    if c.mentions.iter().any(|m| m.is_match(scope)) || c.rule.no_default || opaque(c.rule.lang, args.unwrap_or(scope)) {
        return (AiRoute::Unresolved, None);
    }
    (AiRoute::DefaultProvider, None)
}

/// Whether the arguments of a call may hold a base URL the call does not
/// show: `**kwargs`, a spread, an options object passed by name.
fn opaque(lang: Lang, args: &str) -> bool {
    let a = args.trim();
    match lang {
        Lang::Python => a.contains('*'),
        Lang::Js => a.contains("...") || (!a.is_empty() && !a.starts_with('{')),
        Lang::Go => a.contains("..."),
        Lang::CSharp => {
            static OPTIONS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)options\b").expect("options"));
            OPTIONS.is_match(a)
        }
        _ => false,
    }
}

struct Collector<'a> {
    path: &'a str,
    analysis: Option<&'a ast::Analysis>,
    out: Vec<AiAsset>,
    seen: std::collections::BTreeSet<(usize, &'static str)>,
}

impl Collector<'_> {
    /// Every client construction in `l`, at 1-based `line`.
    fn logical(&mut self, line: usize, lang: Lang, l: &Logical<'_>) {
        // Callee starts already taken by an earlier (more specific) rule.
        let mut taken: std::collections::BTreeSet<usize> = Default::default();
        let mut budget = MAX_MATCHES_PER_LINE;
        for c in COMPILED.iter().filter(|c| c.rule.lang == lang) {
            for caps in c.callee.captures_iter(l.text) {
                // Bounded work per logical line, whatever the line holds.
                if budget == 0 || self.out.len() >= MAX_PER_FILE {
                    return;
                }
                budget -= 1;
                let (Some(callee), Some(whole)) = (caps.get(1), caps.get(0)) else { continue };
                if !(l.in_code)(callee.start()) || !taken.insert(callee.start()) || is_definition(&l.text[..callee.start()]) {
                    continue;
                }
                if !self.seen.insert((line, c.rule.name)) {
                    continue;
                }
                let args = arguments(l.text, whole.end());
                // Builder chains (Java, Rust) carry the base URL after the
                // constructor: read up to the end of the logical line.
                let tail = &l.text[whole.end()..];
                let builder = matches!(lang, Lang::Jvm | Lang::Rust);
                let complete = l.rendered || (args.is_some() && (!builder || ends_statement(tail)));
                let scope = if builder { Some(tail) } else { args };
                let reads = env_reads(scope.unwrap_or(tail));
                let mut a = AiAsset::new(
                    c.rule.kind,
                    c.rule.name,
                    Location { path: self.path.into(), line: Some(line) },
                    DETECTOR,
                    Confidence::Medium,
                );
                a.provider = Some(c.rule.provider.to_string());
                a.evidence = match c.rule.kind {
                    AiKind::VectorDb => VECTOR_EVIDENCE,
                    _ => SDK_EVIDENCE,
                }
                .to_string();
                if c.rule.url != Url::None {
                    let (r, endpoint) = route(c, scope.filter(|_| complete), args.filter(|_| complete), self.analysis);
                    a.route = Some(r);
                    a.endpoint = endpoint;
                    a.notes.push(route_note(r).to_string());
                }
                if !reads.is_empty() {
                    a.notes.push(ENV_NOTE.to_string());
                    a.env = reads;
                }
                self.out.push(a);
            }
        }
    }
}

/// For a builder chain read on one physical line (`tail` follows the
/// constructor's `(`): whether the statement ends on the line, with a `;`
/// after the constructor's `)`. A chain continued on the next line, or an
/// expression without `;`, may set a base URL the line does not show.
fn ends_statement(tail: &str) -> bool {
    let t = tail.trim_end();
    let mut depth: i64 = 1;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in t.chars() {
        match quote {
            Some(q) => {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == q {
                    quote = None;
                }
            }
            None => match ch {
                '"' | '\'' | '`' => quote = Some(ch),
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth -= 1,
                _ => {}
            },
        }
    }
    depth <= 0 && quote.is_none() && t.ends_with(';')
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

static QUOTED_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\\n]|\\.)*`"#).expect("quoted regex"));

fn is_comment_line(line: &str) -> bool {
    let t = line.trim_start();
    ["#", "//", "/*", "*"].iter().any(|m| t.starts_with(m))
}

/// The client call sites of a source file in language `lang`. With
/// `analysis`, rendered calls first, then physical lines for calls that
/// were not rendered; without it, physical lines only.
pub fn scan_source(lang: Lang, rel_path: &str, text: &str, analysis: Option<&ast::Analysis>) -> Vec<AiAsset> {
    let mut c = Collector { path: rel_path, analysis, out: Vec::new(), seen: Default::default() };
    if !COMPILED.iter().any(|c| c.rule.lang == lang) {
        return c.out;
    }
    if let Some(a) = analysis {
        for (row, calls) in &a.calls {
            // The longest rendering at a line holds the whole chain.
            let mut calls: Vec<&ast::CallText> = calls.iter().collect();
            calls.sort_by_key(|ct| std::cmp::Reverse(ct.text.len()));
            for ct in calls {
                let accepts = |o: usize| ct.accepts(o);
                c.logical(row + 1, lang, &Logical { text: &ct.text, in_code: &accepts, rendered: true });
            }
        }
    }
    let mut offset = 0usize;
    let mut in_triple: Option<&str> = None;
    for (i, line) in text.split_inclusive('\n').enumerate() {
        let start = offset;
        offset += line.len();
        let body = line.trim_end_matches(['\n', '\r']);
        if body.len() > MAX_LINE {
            continue;
        }
        match analysis {
            Some(a) => {
                let in_code = |o: usize| !a.is_inert(start + o);
                c.logical(i + 1, lang, &Logical { text: body, in_code: &in_code, rendered: false });
            }
            None => {
                // Python docstrings and other triple-quoted text, roughly:
                // lines between an odd count of triple quotes are skipped.
                if lang == Lang::Python {
                    let toggles = |q: &str| body.matches(q).count() % 2 == 1;
                    match in_triple {
                        Some(q) => {
                            if toggles(q) {
                                in_triple = None;
                            }
                            continue;
                        }
                        None => {
                            if let Some(q) = ["\"\"\"", "'''"].into_iter().find(|q| toggles(q)) {
                                in_triple = Some(q);
                                continue;
                            }
                        }
                    }
                }
                if is_comment_line(body) {
                    continue;
                }
                let quoted: Vec<std::ops::Range<usize>> = QUOTED_RE.find_iter(body).map(|m| m.range()).collect();
                let comment = comment_start(lang, body, &quoted);
                let in_code = |o: usize| o < comment && !quoted.iter().any(|r| r.contains(&o));
                c.logical(i + 1, lang, &Logical { text: body, in_code: &in_code, rendered: false });
            }
        }
    }
    c.out.sort_by(|a, b| (a.location.line, &a.name).cmp(&(b.location.line, &b.name)));
    c.out
}

/// Where a trailing comment starts on a line read without analysis.
fn comment_start(lang: Lang, line: &str, quoted: &[std::ops::Range<usize>]) -> usize {
    let marker = if lang == Lang::Python { "#" } else { "//" };
    line.match_indices(marker).map(|(i, _)| i).find(|i| !quoted.iter().any(|r| r.contains(i))).unwrap_or(line.len())
}

/// Set `route = gateway` on every call-site asset whose resolved base URL
/// host is exactly one of `gateway_hosts` (compared lower-case). Patterns
/// are never read as patterns: an entry such as `*.example` matches no
/// host. Only `other-host` assets change: an unresolved base URL is never
/// `gateway`, and neither is a provider host ([`is_provider_host`]).
pub fn apply_gateway_hosts(assets: &mut [AiAsset], gateway_hosts: &[String]) {
    if gateway_hosts.is_empty() {
        return;
    }
    let hosts: Vec<String> = gateway_hosts.iter().map(|h| h.trim().to_ascii_lowercase()).collect();
    for a in assets.iter_mut().filter(|a| a.detector == DETECTOR && a.route == Some(AiRoute::OtherHost)) {
        if a.endpoint.as_ref().is_some_and(|e| hosts.contains(&e.host)) {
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
                (9, "OpenAI", Some(AiRoute::DefaultProvider)),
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
        assert_eq!(a[0].notes, [DEFAULT_NOTE]);
    }

    /// A line packed with constructors costs bounded work: one asset per
    /// client name and line, at most [`MAX_MATCHES_PER_LINE`] matches read.
    #[test]
    fn a_line_full_of_constructors_is_bounded() {
        let line = "OpenAI(".repeat(9000);
        let text = format!("{line}\n{line}\n");
        let started = std::time::Instant::now();
        let a = scan_source(Lang::Python, "a.py", &text, None);
        assert_eq!(a.len(), 2);
        assert!(a.iter().all(|x| x.route == Some(AiRoute::Unresolved)), "an unclosed call is unresolved");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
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
        let rs = "let a = Client::with_config(OpenAIConfig::new());\nlet b = OpenAIConfig::new().with_api_base(\"https://gw.example/v1\");\nlet c = reqwest::Client::new();\n";
        assert_eq!(
            got(Lang::Rust, "a.rs", rs, None),
            [(1, "OpenAIConfig", Some(AiRoute::DefaultProvider)), (2, "OpenAIConfig", Some(AiRoute::OtherHost))]
        );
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
                "const GW: &str = \"https://gw.corp.example/v1\";\n/// OpenAIConfig::new()\nfn f() {\n    let a = OpenAIConfig::new()\n        .with_api_base(GW);\n    let b = OpenAIConfig::new().with_api_base(base);\n    let s = \"OpenAIConfig::new()\";\n}\n",
                &[(4, "OpenAIConfig", Some(AiRoute::OtherHost)), (6, "OpenAIConfig", Some(AiRoute::Unresolved))],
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
}
