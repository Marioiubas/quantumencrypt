//! AI endpoints and model identifiers (docs/design/aibom.md 2.3 and 3.3,
//! AI-04): experimental, behind `aegisq scan --ai`, UNREVIEWED.
//!
//! **Where.** In source files, only inside string literals: with syntax
//! analysis, the literals the grammar reports ([`ast::Analysis`]), so a URL
//! in a comment gives nothing; without it (no grammar for the language,
//! `--no-syntax`, or a build without tree-sitter), quoted text on lines that
//! do not start with a comment marker. In configuration files (YAML, TOML,
//! JSON, INI, properties, XML, `.env`), on lines that are not comments by
//! the format's own markers (`Comments`). In the code cells of a Jupyter
//! notebook as in source ([`super::scan_notebook`]). In no other file.
//!
//! **What.** An endpoint is reported only when its host is in the table
//! ([`HOSTS`]: exact hosts, and a few patterns with a fixed suffix such as
//! `<resource>.openai.azure.com`); AIBOM never guesses that an unknown host
//! is an AI service. A bare host counts only when it is the whole literal
//! or configuration value, up to a path (`api.openai.com/v1`). Model identifiers ([`MODEL_RE`]) count only when
//! they are the whole literal or value, at low confidence (medium on a line
//! that names a model key).
//!
//! **Normalisation first.** Every URL goes through [`normalise`] before any
//! field is built: scheme, lower-cased host and explicit port only.
//! Userinfo, path, query and fragment are dropped and never reach an asset;
//! a URL that does not normalise gives nothing. Evidence is a fixed string
//! per rule.

use crate::ast;
use aegisq_core::untrusted::safe_identifier;
use aegisq_core::{AiAsset, AiEndpoint, AiKind, Confidence, Location};
use regex::Regex;
use std::ops::Range;
use std::sync::LazyLock;

/// URLs longer than this are not normalised.
pub const MAX_URL: usize = 2048;
/// At most this many endpoint and model assets per file.
pub const MAX_PER_FILE: usize = 1000;

pub const SOURCE_ENDPOINT_EVIDENCE: &str = "AI endpoint host in a string literal";
pub const CONFIG_ENDPOINT_EVIDENCE: &str = "AI endpoint host in configuration";
pub const SOURCE_MODEL_EVIDENCE: &str = "AI model identifier in a string literal";
pub const CONFIG_MODEL_EVIDENCE: &str = "AI model identifier in configuration";
/// The note of an endpoint reached over plain `http` on a host that is not
/// loopback.
pub const PLAIN_HTTP_NOTE: &str = "plain http to an AI endpoint that is not on the loopback interface";
/// The note of every model identifier.
pub const MODEL_NOTE: &str = "model identifiers are heuristic; excluded from default policy gates";

/// Normalise a URL to scheme, lower-cased host and explicit port. Userinfo,
/// path, query and fragment are dropped. `None` for anything that is not
/// `scheme://host[:port]...` with a scheme of letters, digits, `+ . -` (at
/// most 16), a host of DNS labels (`[a-z0-9-]`, 1 to 63 bytes each, at most
/// 253 in all, one trailing dot dropped) or a bracketed IPv6 literal, and a
/// port from 1 to 65535. Percent-encoded or non-ASCII hosts are refused, and
/// so is a `\` before the path (`https://a\@b/`: browsers and Node connect to
/// `a`, Python to `b`), and a host that holds an API key or token by its form: the host is all
/// of a URL that is reported (U5-F4).
pub fn normalise(url: &str) -> Option<AiEndpoint> {
    if url.len() > MAX_URL {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    let valid_scheme = !scheme.is_empty()
        && scheme.len() <= 16
        && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'));
    if !valid_scheme {
        return None;
    }
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    if authority.contains('\\') {
        return None;
    }
    // Userinfo ends at the last `@` of the authority.
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let (host, port) = split_host_port(hostport)?;
    // Lower-cased a key no longer works, but most of it would still show.
    if [hostport, &host].iter().any(|h| safe_identifier(h, MAX_URL) != **h || super::credentials::value_pattern(h).is_some()) {
        return None;
    }
    Some(AiEndpoint { scheme: scheme.to_ascii_lowercase(), host, port })
}

/// Split and check `host[:port]` (or `[v6]:port`).
fn split_host_port(hostport: &str) -> Option<(String, Option<u16>)> {
    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let (inner, after) = v6.split_once(']')?;
        let valid = !inner.is_empty()
            && inner.len() <= 45
            && inner.contains(':')
            && inner.chars().all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'));
        if !valid {
            return None;
        }
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':')?),
        };
        (format!("[{}]", inner.to_ascii_lowercase()), port)
    } else {
        let (h, p) = match hostport.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        };
        (valid_host(h)?, p)
    };
    let port = match port {
        None | Some("") => None,
        Some(p) if p.len() <= 5 && p.chars().all(|c| c.is_ascii_digit()) => Some(p.parse::<u16>().ok().filter(|p| *p != 0)?),
        Some(_) => return None,
    };
    Some((host, port))
}

/// A DNS host name, lower-cased, without its trailing dot.
fn valid_host(h: &str) -> Option<String> {
    let h = h.strip_suffix('.').unwrap_or(h).to_ascii_lowercase();
    let ok = !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    ok.then_some(h)
}

#[derive(Debug, Clone, Copy)]
enum HostMatch {
    /// The host equals the entry.
    Exact(&'static str),
    /// One DNS label, then the suffix (`<label>.openai.azure.com`).
    LabelThen(&'static str),
    /// The prefix, one label, then the suffix
    /// (`bedrock-runtime.<region>.amazonaws.com`).
    Around(&'static str, &'static str),
    /// A loopback host on this port.
    Loopback(u16),
}

/// One endpoint rule.
#[derive(Debug)]
pub struct HostRule {
    matching: HostMatch,
    pub provider: &'static str,
    pub confidence: Confidence,
    /// Where the host is documented.
    pub source: &'static str,
}

const fn exact(host: &'static str, provider: &'static str, source: &'static str) -> HostRule {
    HostRule { matching: HostMatch::Exact(host), provider, confidence: Confidence::High, source }
}

/// The endpoint table.
pub static HOSTS: &[HostRule] = &[
    exact("api.openai.com", "openai", "https://platform.openai.com/docs/api-reference/introduction"),
    exact("api.anthropic.com", "anthropic", "https://docs.anthropic.com/en/api/overview"),
    exact("generativelanguage.googleapis.com", "google", "https://ai.google.dev/api"),
    exact("aiplatform.googleapis.com", "google", "https://cloud.google.com/vertex-ai/docs/reference/rest"),
    exact("api.mistral.ai", "mistral", "https://docs.mistral.ai/api/"),
    exact("api.cohere.com", "cohere", "https://docs.cohere.com/reference/about"),
    exact("api.cohere.ai", "cohere", "https://docs.cohere.com/reference/about"),
    exact("api.groq.com", "groq", "https://console.groq.com/docs/api-reference"),
    exact("api-inference.huggingface.co", "huggingface", "https://huggingface.co/docs/api-inference/index"),
    exact("router.huggingface.co", "huggingface", "https://huggingface.co/docs/inference-providers/index"),
    exact("api.replicate.com", "replicate", "https://replicate.com/docs/reference/http"),
    exact("api.together.xyz", "together", "https://docs.together.ai/reference"),
    exact("api.deepseek.com", "deepseek", "https://api-docs.deepseek.com/"),
    exact("api.x.ai", "xai", "https://docs.x.ai/docs/api-reference"),
    exact("api.perplexity.ai", "perplexity", "https://docs.perplexity.ai/api-reference"),
    exact("api.fireworks.ai", "fireworks", "https://docs.fireworks.ai/api-reference/introduction"),
    HostRule {
        matching: HostMatch::Exact("openrouter.ai"),
        provider: "openrouter",
        confidence: Confidence::Medium,
        source: "https://openrouter.ai/docs/api-reference/overview",
    },
    HostRule {
        matching: HostMatch::LabelThen(".openai.azure.com"),
        provider: "azure",
        confidence: Confidence::High,
        source: "https://learn.microsoft.com/azure/ai-services/openai/reference",
    },
    HostRule {
        matching: HostMatch::LabelThen(".services.ai.azure.com"),
        provider: "azure",
        confidence: Confidence::High,
        source: "https://learn.microsoft.com/azure/ai-foundry/model-inference/reference/reference-model-inference-api",
    },
    HostRule {
        matching: HostMatch::Around("bedrock-runtime.", ".amazonaws.com"),
        provider: "aws",
        confidence: Confidence::High,
        source: "https://docs.aws.amazon.com/general/latest/gr/bedrock.html",
    },
    HostRule {
        matching: HostMatch::Around("bedrock-runtime-fips.", ".amazonaws.com"),
        provider: "aws",
        confidence: Confidence::High,
        source: "https://docs.aws.amazon.com/general/latest/gr/bedrock.html",
    },
    HostRule {
        matching: HostMatch::LabelThen("-aiplatform.googleapis.com"),
        provider: "google",
        confidence: Confidence::High,
        source: "https://cloud.google.com/vertex-ai/docs/reference/rest",
    },
    HostRule {
        matching: HostMatch::Loopback(11434),
        provider: "ollama",
        confidence: Confidence::Low,
        source: "https://github.com/ollama/ollama/blob/main/docs/api.md",
    },
];

fn is_label(l: &str) -> bool {
    !l.is_empty() && !l.contains('.') && !l.starts_with('-') && !l.ends_with('-')
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

/// The rule for a normalised host and port, if any.
pub fn lookup(host: &str, port: Option<u16>) -> Option<&'static HostRule> {
    HOSTS.iter().find(|r| match r.matching {
        HostMatch::Exact(h) => host == h,
        HostMatch::LabelThen(suffix) => host.strip_suffix(suffix).is_some_and(is_label),
        HostMatch::Around(prefix, suffix) => host.strip_prefix(prefix).and_then(|m| m.strip_suffix(suffix)).is_some_and(is_label),
        HostMatch::Loopback(p) => port == Some(p) && is_loopback(host),
    })
}

/// A URL candidate: a scheme, `://`, then anything up to a delimiter.
static URL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"[A-Za-z][A-Za-z0-9+.-]{0,15}://[^\s"'`<>\\]{1,2048}"#).expect("url regex"));

/// Model identifiers by family, the whole literal or value only.
pub static MODEL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(?:",
        r"(?P<openai>gpt-(?:4o|[3-9](?:\.[0-9]{1,2})?|oss|image|realtime|audio)(?:-[a-z0-9.]+){0,4}|o[134](?:-mini|-preview|-pro)?(?:-[0-9]{4}-[0-9]{2}-[0-9]{2})?|chatgpt-4o-latest|text-embedding-(?:3-small|3-large|ada-002))",
        r"|(?P<anthropic>claude-[a-z0-9]+(?:[-.@][a-z0-9]+){0,6})",
        r"|(?P<google>gemini-[0-9](?:\.[0-9])?(?:-[a-z0-9.]+){0,5})",
        r"|(?P<mistral>(?:mistral|codestral|pixtral|ministral|open-mistral|open-mixtral)-[a-z0-9]+(?:-[a-z0-9.]+){0,4})",
        r"|(?P<cohere>command-r(?:-plus)?(?:-[0-9]{2}-[0-9]{4})?|command-a-[0-9]{2}-[0-9]{4})",
        r"|(?P<meta>llama-?[0-9](?:\.[0-9])?(?:-[a-z0-9.]+){0,5})",
        r")$"
    ))
    .expect("model regex")
});

/// The provider of a model identifier, if it is one.
pub fn model_provider(id: &str) -> Option<&'static str> {
    if id.len() > 64 {
        return None;
    }
    let c = MODEL_RE.captures(id)?;
    ["openai", "anthropic", "google", "mistral", "cohere", "meta"].into_iter().find(|g| c.name(g).is_some())
}

/// How a span was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Context {
    /// A string literal of a source file.
    Source,
    /// A value of a configuration file.
    Config,
}

/// Whether a file is read as configuration by the endpoint rules.
pub fn is_config(file_name: &str, ext: Option<&str>) -> bool {
    super::credentials::is_dotenv(file_name)
        || matches!(
            ext,
            Some("yaml" | "yml" | "toml" | "json" | "jsonc" | "ini" | "cfg" | "conf" | "properties" | "xml" | "env" | "tfvars")
        )
}

struct Collector<'a> {
    path: &'a str,
    /// An asset was left out for [`MAX_PER_FILE`].
    truncated: bool,
    out: Vec<AiAsset>,
    seen: std::collections::BTreeSet<(usize, AiKind, String)>,
}

impl<'a> Collector<'a> {
    fn new(path: &'a str) -> Self {
        Collector { path, truncated: false, out: Vec::new(), seen: Default::default() }
    }

    /// Whether more than [`MAX_PER_FILE`] assets were found: the scan stops.
    fn full(&self) -> bool {
        self.truncated
    }

    /// The assets, with a warning when some were left out.
    fn finish(self, warnings: &mut Vec<String>) -> Vec<AiAsset> {
        if self.truncated {
            warnings.push(format!("more than {MAX_PER_FILE} AI endpoints and models; the rest are not reported"));
        }
        self.out
    }

    fn push(&mut self, a: AiAsset) {
        let key = (a.location.line.unwrap_or(0), a.kind, a.name.clone());
        if self.seen.contains(&key) {
            return;
        }
        if self.out.len() >= MAX_PER_FILE {
            self.truncated = true;
            return;
        }
        self.seen.insert(key);
        self.out.push(a);
    }

    fn endpoint(&mut self, line: usize, ctx: Context, host: &str, endpoint: Option<AiEndpoint>, rule: &HostRule) {
        let mut a = AiAsset::new(
            AiKind::AiEndpoint,
            host,
            Location { path: self.path.into(), line: Some(line) },
            detector(ctx, "endpoint"),
            rule.confidence,
        );
        a.provider = Some(rule.provider.to_string());
        a.evidence = match ctx {
            Context::Source => SOURCE_ENDPOINT_EVIDENCE,
            Context::Config => CONFIG_ENDPOINT_EVIDENCE,
        }
        .to_string();
        if endpoint.as_ref().is_some_and(|e| e.scheme == "http" && !is_loopback(&e.host)) {
            a.notes.push(PLAIN_HTTP_NOTE.to_string());
        }
        a.endpoint = endpoint;
        self.push(a);
    }

    /// Every URL in `span`, then the span as a bare host or model
    /// identifier when it is nothing else. Under a credential-like key
    /// (`credential_key`) or in an MCP client configuration, the value may
    /// be a secret: URLs are still normalised (only scheme, host and port
    /// are kept), but the value is never taken as a bare host or a model
    /// identifier, which would copy it whole (PR-ai-discovery-4).
    fn span(&mut self, line: usize, ctx: Context, span: &str, model_key: bool, credential_key: bool) {
        let mut any_url = false;
        for m in URL_RE.find_iter(span) {
            aegisq_core::clock::tick();
            any_url = true;
            let Some(e) = normalise(m.as_str()) else { continue };
            if let Some(rule) = lookup(&e.host, e.port) {
                let host = e.host.clone();
                self.endpoint(line, ctx, &host, Some(e), rule);
            }
        }
        let v = span.trim();
        if any_url || credential_key || v.is_empty() || v.len() > 260 {
            return;
        }
        // Also with a path and no scheme (`api.openai.com/v1`): only a host of
        // the table is reported, and never the path.
        let bare = v.strip_prefix("//").unwrap_or(v);
        let authority = if bare.contains(char::is_whitespace) { bare } else { bare.split(['/', '?']).next().unwrap_or(bare) };
        if let Some((host, port)) = split_host_port(authority) {
            if let Some(rule) = lookup(&host, port) {
                self.endpoint(line, ctx, &host, None, rule);
                return;
            }
        }
        if let Some(provider) = model_provider(v) {
            let confidence = if model_key { Confidence::Medium } else { Confidence::Low };
            let mut a =
                AiAsset::new(AiKind::AiModel, v, Location { path: self.path.into(), line: Some(line) }, detector(ctx, "model"), confidence);
            a.provider = Some(provider.to_string());
            a.evidence = match ctx {
                Context::Source => SOURCE_MODEL_EVIDENCE,
                Context::Config => CONFIG_MODEL_EVIDENCE,
            }
            .to_string();
            a.notes.push(MODEL_NOTE.to_string());
            self.push(a);
        }
    }
}

fn detector(ctx: Context, what: &str) -> &'static str {
    match (ctx, what) {
        (Context::Source, "endpoint") => "ai.endpoint.source",
        (Context::Config, "endpoint") => "ai.endpoint.config",
        (Context::Source, _) => "ai.model.source",
        (Context::Config, _) => "ai.model.config",
    }
}

/// Whether a line names a model key (`model=`, `"model":`, `MODEL_ID:`).
/// Case-insensitive, without copying the line.
fn names_model_key(line: &str) -> bool {
    line.as_bytes().windows(5).any(|w| w.eq_ignore_ascii_case(b"model"))
}

/// The key a value is assigned to, from the text before it on its line:
/// `NAME = `, `NAME: `, `"name": `, `name := `, `name => `. `None` when
/// the value is not assigned (a call argument, a list item).
fn assigned_key(before: &str) -> Option<&str> {
    let t = before.trim_end();
    let t = ["=>", ":=", "=", ":"].iter().find_map(|op| t.strip_suffix(op))?;
    let t = t.trim_end().trim_end_matches(['"', '\'', '`']);
    // The key starts after the last character that cannot be part of it;
    // step over that whole character, which may be several bytes long.
    let start = t
        .char_indices()
        .rev()
        .find(|&(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
        .map_or(0, |(i, c)| i + c.len_utf8());
    let key = &t[start..];
    (!key.is_empty()).then_some(key)
}

/// Whether the text before a value assigns it to a credential-like key
/// (`ADMIN_PASSWORD = `, `"api_key": `).
fn under_credential_key(before: &str) -> bool {
    assigned_key(before).is_some_and(super::credentials::credential_like_name)
}

/// The content of a string literal's source text: the prefix letters
/// (`b`, `r`, `f`, `@`, `$`...), quotes and raw-string hashes removed.
fn literal_content(lit: &str) -> &str {
    let start = lit.find(['"', '\'', '`']).unwrap_or(0);
    lit[start..].trim_start_matches(['"', '\'', '`']).trim_end_matches('#').trim_end_matches(['"', '\'', '`'])
}

/// The quoted segments of a line, with their quotes, for files without
/// syntax analysis: `"`, `'` or `` ` `` up to the next one that no backslash
/// escapes. The line is read once from left to right: when a quote has no end,
/// no later one of its kind has, and none is looked for again (U45A-7).
fn quoted(line: &str) -> Vec<Range<usize>> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut open = [false; 128];
    let mut i = 0;
    while i < bytes.len() {
        let q = bytes[i];
        i += 1;
        if !matches!(q, b'"' | b'\'' | b'`') || open[usize::from(q)] {
            continue;
        }
        let mut end = i;
        while end < bytes.len() && bytes[end] != q {
            end += if bytes[end] == b'\\' { 2 } else { 1 };
        }
        if end < bytes.len() {
            out.push(i - 1..end + 1);
            i = end + 1;
        } else {
            open[usize::from(q)] = true;
        }
    }
    out
}

/// What starts a comment line in one kind of file. A marker of another
/// format is content: in YAML `'` starts a quoted key and `--` an argument
/// of a folded command, and in C `#define` holds a value.
struct Comments {
    line: &'static [&'static str],
    /// `/* ... */`, with its inner lines starting with `* `.
    block: bool,
    /// `<!-- ... -->`.
    markup: bool,
}

impl Comments {
    fn of_config(rel_path: &str) -> Comments {
        let name = rel_path.rsplit(['/', '!']).next().unwrap_or(rel_path);
        let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
        let (line, block, markup): (&'static [&'static str], bool, bool) = match ext.as_str() {
            "json" | "jsonc" => (&["//"], true, false),
            "xml" => (&[], false, true),
            "ini" | "cfg" => (&["#", ";"], false, false),
            "conf" => (&["#", ";", "//"], true, false),
            "properties" => (&["#", "!"], false, false),
            "tfvars" => (&["#", "//"], true, false),
            // YAML, TOML, `.env` and its variants.
            _ => (&["#"], false, false),
        };
        Comments { line, block, markup }
    }

    fn of_source(rel_path: &str) -> Comments {
        use crate::source::Lang;
        let ext = rel_path.rsplit('/').next().and_then(|n| n.rsplit_once('.')).map(|(_, e)| e);
        match ext.and_then(Lang::from_extension) {
            Some(Lang::Python | Lang::Ruby) => Comments { line: &["#"], block: false, markup: false },
            Some(Lang::Php) => Comments { line: &["#", "//"], block: true, markup: false },
            _ => Comments { line: &["//"], block: true, markup: false },
        }
    }

    /// Whether the whole line is a comment.
    fn is_line(&self, line: &str) -> bool {
        let t = line.trim_start();
        // A block that ends on its line leaves what follows it.
        let whole = |end: &str| t.find(end).is_none_or(|p| t[p + end.len()..].trim().is_empty());
        self.line.iter().any(|m| t.starts_with(m))
            || (self.block && t.starts_with("/*") && whole("*/"))
            || (self.block && (t == "*" || t.starts_with("* ") || t.starts_with("*/")) && whole("*/"))
            || (self.markup && t.starts_with("<!--") && whole("-->"))
    }

    /// Whether ` #` ends a line's content.
    fn hash(&self) -> bool {
        self.line.contains(&"#")
    }
}

static ANY_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?s).+").expect("any"));

/// The endpoint and model assets of a source file: in the string literals
/// of `analysis` when there is one, else in quoted text of lines that are
/// not comments. More than [`MAX_PER_FILE`] assets is a warning.
pub fn scan_source(rel_path: &str, text: &str, analysis: Option<&ast::Analysis>, warnings: &mut Vec<String>) -> Vec<AiAsset> {
    match analysis {
        Some(a) => scan_literals(rel_path, text, a.string_literal_matches(text, &ANY_RE), warnings),
        None => {
            let mut c = Collector::new(rel_path);
            let comments = Comments::of_source(rel_path);
            for (i, line) in text.lines().enumerate() {
                if c.full() {
                    break;
                }
                if comments.is_line(line) {
                    continue;
                }
                let model_key = names_model_key(line);
                for m in quoted(line) {
                    let credential_key = under_credential_key(&line[..m.start]);
                    c.span(i + 1, Context::Source, &line[m.start + 1..m.end - 1], model_key, credential_key);
                }
            }
            c.finish(warnings)
        }
    }
}

/// The endpoint and model assets of the string literals at `literals`
/// (byte ranges of `text`, in order). Linear in the text and the number of
/// literals (PR-ai-discovery-3): lines are found through an index of line
/// starts, each line's model-key check is made once and reused for every
/// literal on it, and the walk stops at [`MAX_PER_FILE`] assets. The key a
/// literal is assigned to is looked for right before it, so a long line (a
/// minified bundle) costs no more.
fn scan_literals(rel_path: &str, text: &str, literals: Vec<Range<usize>>, warnings: &mut Vec<String>) -> Vec<AiAsset> {
    let lines = super::credentials::Lines::new(text);
    let mut c = Collector::new(rel_path);
    // (line number, its model-key check)
    let mut cached: Option<(usize, bool)> = None;
    for r in literals {
        if c.full() {
            break;
        }
        let Some(lit) = text.get(r.clone()) else { continue };
        let line_no = lines.line(r.start);
        let (start, end) = lines.span(line_no, text.len());
        let model_key = match cached {
            Some((l, m)) if l == line_no => m,
            _ => {
                let m = text.get(start..end).is_some_and(names_model_key);
                cached = Some((line_no, m));
                m
            }
        };
        let credential_key = text.get(start..r.start).is_some_and(under_credential_key);
        c.span(line_no, Context::Source, literal_content(lit), model_key, credential_key);
    }
    c.finish(warnings)
}

/// The endpoint and model assets of a configuration file: on each line
/// that is not a comment ([`Comments`]), URLs anywhere (before a ` #`
/// comment, in formats that have it), and the
/// quoted segments and the value after `=` or `:` as a whole. With
/// `bare_values` false (an MCP client configuration, whose `env` and
/// `headers` values may be secrets), only URLs are read. More than
/// [`MAX_PER_FILE`] assets is a warning.
pub fn scan_config(rel_path: &str, text: &str, bare_values: bool, warnings: &mut Vec<String>) -> Vec<AiAsset> {
    let mut c = Collector::new(rel_path);
    let comments = Comments::of_config(rel_path);
    for (i, raw) in text.lines().enumerate() {
        aegisq_core::clock::tick();
        if c.full() {
            break;
        }
        if comments.is_line(raw) {
            continue;
        }
        let quoted = quoted(raw);
        // A ` #` inside quotes starts no comment (`"title": "Issue #5"`).
        let comment = raw.match_indices(" #").map(|(p, _)| p).find(|p| {
            let next = quoted.partition_point(|q| q.start <= *p);
            comments.hash() && (next == 0 || quoted[next - 1].end <= *p)
        });
        let line = &raw[..comment.unwrap_or(raw.len())];
        let model_key = names_model_key(line);
        let mut spans: Vec<(&str, bool)> = quoted
            .iter()
            .filter(|m| m.end <= line.len())
            .map(|m| (&line[m.start + 1..m.end - 1], !bare_values || under_credential_key(&line[..m.start])))
            .collect();
        if spans.is_empty() {
            let (key, value) = match (line.find('='), line.find(": ")) {
                (Some(e), Some(c)) => (&line[..e.min(c) + 1], &line[e.min(c) + 1..]),
                (Some(e), None) => (&line[..e + 1], &line[e + 1..]),
                (None, Some(c)) => (&line[..c + 1], &line[c + 1..]),
                (None, None) => ("", line.trim_start().strip_prefix("- ").unwrap_or(line)),
            };
            spans.push((value.trim().trim_end_matches(','), !bare_values || under_credential_key(key)));
        }
        for (s, credential_key) in spans {
            c.span(i + 1, Context::Config, s, model_key, credential_key);
        }
    }
    c.finish(warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ep(s: &str, h: &str, p: Option<u16>) -> Option<AiEndpoint> {
        Some(AiEndpoint { scheme: s.into(), host: h.into(), port: p })
    }

    #[test]
    fn normalise_keeps_scheme_host_and_port_only() {
        assert_eq!(normalise("https://api.openai.com/v1/chat?x=1#f"), ep("https", "api.openai.com", None));
        assert_eq!(normalise("HTTPS://user:pa:ss@API.OpenAI.com.:8443/v1"), ep("https", "api.openai.com", Some(8443)));
        assert_eq!(normalise("http://a@b@localhost:11434"), ep("http", "localhost", Some(11434)));
        assert_eq!(normalise("http://[::1]:11434/api"), ep("http", "[::1]", Some(11434)));
        assert_eq!(normalise("wss://h.example:443?q"), ep("wss", "h.example", Some(443)));
        assert_eq!(normalise("https://h.example:/x"), ep("https", "h.example", None));
        // Clients do not agree on the host (XS-2); behind it there is no doubt.
        for doubt in [r"https://a.example\@b.example/", r"https://a.example\/x", r"https:\\a.example/", r"https://\a.example"] {
            assert_eq!(normalise(doubt), None, "{doubt}");
        }
        assert_eq!(normalise(r"https://a.example/x\@b.example"), ep("https", "a.example", None));
        for bad in [
            "api.openai.com",
            "://api.openai.com",
            "1http://h",
            "https://",
            "https://h:0",
            "https://h:65536",
            "https://h:12a",
            "https://h%2eexample",
            "https://ex ample.com",
            "https://-h.example",
            "https://h..example",
            "https://[zz]:1",
            "https://[::1",
            "https://ünï.example",
            "a-very-long-scheme-name://h",
        ] {
            assert_eq!(normalise(bad), None, "{bad}");
        }
        assert_eq!(normalise(&format!("https://h/{}", "a".repeat(MAX_URL))), None);
        let long_label = format!("https://{}.example", "a".repeat(64));
        assert_eq!(normalise(&long_label), None);
    }

    #[test]
    fn host_table() {
        assert_eq!(lookup("api.openai.com", None).unwrap().provider, "openai");
        assert_eq!(lookup("my-res.openai.azure.com", None).unwrap().provider, "azure");
        assert!(lookup("a.b.openai.azure.com", None).is_none());
        assert!(lookup("openai.azure.com", None).is_none());
        assert_eq!(lookup("bedrock-runtime.eu-west-1.amazonaws.com", Some(443)).unwrap().provider, "aws");
        assert!(lookup("bedrock.eu-west-1.amazonaws.com", None).is_none());
        assert_eq!(lookup("us-central1-aiplatform.googleapis.com", None).unwrap().provider, "google");
        assert_eq!(lookup("localhost", Some(11434)).unwrap().provider, "ollama");
        assert!(lookup("localhost", Some(8080)).is_none());
        assert!(lookup("api.openai.com.evil.example", None).is_none());
        assert!(lookup("example.com", None).is_none());
        for r in HOSTS {
            assert!(r.source.starts_with("https://"));
        }
    }

    #[test]
    fn models() {
        for (id, p) in [
            ("gpt-4o", "openai"),
            ("gpt-4o-mini-2024-07-18", "openai"),
            ("o3-mini", "openai"),
            ("claude-sonnet-4-5", "anthropic"),
            ("claude-3-5-haiku-20241022", "anthropic"),
            ("gemini-2.5-pro", "google"),
            ("mistral-large-latest", "mistral"),
            ("command-r-plus", "cohere"),
            ("llama-3.1-70b", "meta"),
        ] {
            assert_eq!(model_provider(id), Some(p), "{id}");
        }
        for not in ["gpt", "GPT-4", "gpt-4 is great", "claude", "o2", "my-gpt-4o", "gemini", "x-claude-3"] {
            assert_eq!(model_provider(not), None, "{not}");
        }
    }

    fn names(v: &[AiAsset]) -> Vec<(AiKind, &str, Option<usize>)> {
        v.iter().map(|a| (a.kind, a.name.as_str(), a.location.line)).collect()
    }

    #[test]
    fn source_without_analysis_reads_quotes_on_code_lines() {
        let text = "# https://api.anthropic.com/v1\nclient = OpenAI(base_url=\"https://api.openai.com/v1\")  # https://api.mistral.ai\nhost = 'api.groq.com'\nother = \"https://example.com/api.openai.com\"\nm = \"gpt-4o\"\nprint(\"use gpt-4o for this\")\n";
        let got = scan_source("app.rb", text, None, &mut Vec::new());
        assert_eq!(
            names(&got),
            [
                (AiKind::AiEndpoint, "api.openai.com", Some(2)),
                (AiKind::AiEndpoint, "api.groq.com", Some(3)),
                (AiKind::AiModel, "gpt-4o", Some(5))
            ]
        );
        assert_eq!(got[0].endpoint, ep("https", "api.openai.com", None));
        assert_eq!(got[0].evidence, SOURCE_ENDPOINT_EVIDENCE);
        assert_eq!(got[1].endpoint, None);
        assert_eq!(got[2].confidence, Confidence::Low);
        assert_eq!(got[2].notes, [MODEL_NOTE]);
    }

    #[cfg(feature = "ast")]
    #[test]
    fn source_with_analysis_reads_string_literals_only() {
        let text = "# https://api.anthropic.com/v1\nclient = OpenAI(base_url=\"https://api.openai.com/v1\")  # https://api.mistral.ai\nx = 1  # model=\"gpt-4o\"\nmodel = \"\"\"claude-sonnet-4-5\"\"\"\nu = f\"http://{h}:11434\"\n";
        let a = ast::analyze(ast::Grammar::Python, text).expect("analysis");
        let got = scan_source("app.py", text, Some(&a), &mut Vec::new());
        assert_eq!(names(&got), [(AiKind::AiEndpoint, "api.openai.com", Some(2)), (AiKind::AiModel, "claude-sonnet-4-5", Some(4))]);
        assert_eq!(got[1].confidence, Confidence::Medium);
    }

    #[test]
    fn config_values_and_comments() {
        let text = "# base: https://api.anthropic.com\nbase_url: https://zqxu:zqxt@my-res.openai.azure.com/zqxp?api-version=zqxq # zqxc\nhost = api.mistral.ai\n\"endpoint\": \"http://bedrock-runtime.us-east-1.amazonaws.com\",\nmodel: claude-3-5-haiku-20241022\nname: not-gpt-4o\nOLLAMA=http://localhost:11434\n";
        let got = scan_config("config.yaml", text, true, &mut Vec::new());
        assert_eq!(
            names(&got),
            [
                (AiKind::AiEndpoint, "my-res.openai.azure.com", Some(2)),
                (AiKind::AiEndpoint, "api.mistral.ai", Some(3)),
                (AiKind::AiEndpoint, "bedrock-runtime.us-east-1.amazonaws.com", Some(4)),
                (AiKind::AiModel, "claude-3-5-haiku-20241022", Some(5)),
                (AiKind::AiEndpoint, "localhost", Some(7)),
            ]
        );
        assert_eq!(got[2].notes, [PLAIN_HTTP_NOTE]);
        assert!(got[4].notes.is_empty());
        assert_eq!(got[3].confidence, Confidence::Medium);
        let json = serde_json::to_string(&got).unwrap();
        assert!(!json.contains("zqx"), "{json}");
    }

    /// PR-ai-discovery-4: a model-shaped or host-shaped value under a
    /// credential-like key is a secret's place, never a model or a host.
    #[test]
    fn credential_like_keys_give_no_model_or_bare_host() {
        let config = "ADMIN_PASSWORD=llama3-zqxcorrecthorse\nmodel=llama3-8b\nSECRET_HOST: api.groq.com\n\"db_password\": \"gpt-4o-zqx\",\nbase: https://api.openai.com\n";
        let got = scan_config("x.env", config, true, &mut Vec::new());
        assert_eq!(names(&got), [(AiKind::AiModel, "llama3-8b", Some(2)), (AiKind::AiEndpoint, "api.openai.com", Some(5))]);
        let source =
            "ADMIN_PASSWORD = \"llama3-zqxcorrecthorse\"\nm = \"gpt-4o\"\ncfg = {\"api_key\": \"gpt-4o-zqx\"}\nuse(\"api.groq.com\")\n";
        let got = scan_source("a.rb", source, None, &mut Vec::new());
        assert_eq!(names(&got), [(AiKind::AiModel, "gpt-4o", Some(2)), (AiKind::AiEndpoint, "api.groq.com", Some(4))]);
        assert!(!serde_json::to_string(&got).unwrap().contains("zqx"));
        // MCP client configuration: URLs only.
        let mcp = "{\"mcpServers\": {\"s\": {\"command\": \"x\", \"env\": {\n  \"LOG\": \"gpt-4o-zqx\",\n  \"HOST\": \"api.groq.com\",\n  \"BASE\": \"https://api.openai.com/v1\"\n}}}}\n";
        assert_eq!(names(&scan_config(".mcp.json", mcp, false, &mut Vec::new())), [(AiKind::AiEndpoint, "api.openai.com", Some(4))]);
        assert_eq!(assigned_key("x = "), Some("x"));
        assert_eq!(assigned_key("  \"a.b-c\": "), Some("a.b-c"));
        assert_eq!(assigned_key("f("), None);
    }

    /// PR-ai-discovery-3: one long line of many literals, and many short
    /// lines, scan in linear time. The bound is far above the measured time
    /// (well under a second in a debug build) and far below the quadratic
    /// one (minutes).
    #[test]
    fn literal_scan_is_linear() {
        let one_line = format!("x = [{}]\n", "\"\", ".repeat(1024 * 1024 / 4));
        let many_lines = "\"\"\n".repeat(1024 * 1024 / 3);
        for text in [one_line, many_lines] {
            let literals: Vec<Range<usize>> = text.match_indices("\"\"").map(|(i, _)| i..i + 2).collect();
            let started = std::time::Instant::now();
            assert!(scan_literals("big.js", &text, literals, &mut Vec::new()).is_empty());
            let took = started.elapsed();
            assert!(took < std::time::Duration::from_secs(10), "{took:?}");
        }
        // The walk stops at the cap.
        let many = "\"gpt-4o\"\n".repeat(MAX_PER_FILE + 10);
        let literals: Vec<Range<usize>> = many.match_indices("\"gpt-4o\"").map(|(i, _)| i..i + 8).collect();
        assert_eq!(scan_literals("m.js", &many, literals, &mut Vec::new()).len(), MAX_PER_FILE);
    }

    /// The cap says so, and only when something was left out.
    #[test]
    fn what_the_cap_leaves_out_is_a_warning() {
        let line = |i: usize| format!("m{i}: gpt-4o\n");
        for (n, warnings) in [(MAX_PER_FILE, 0), (MAX_PER_FILE + 1, 1)] {
            let text: String = (0..n).map(line).collect();
            let mut w = Vec::new();
            assert_eq!(scan_config("m.yaml", &text, true, &mut w).len(), MAX_PER_FILE);
            assert_eq!(w.len(), warnings, "{w:?}");
        }
    }

    /// A line over 64 KiB was skipped in configuration and in source
    /// without analysis, and its keys were not looked at in the rest.
    #[test]
    fn a_long_line_is_read_like_any_other() {
        let pad = "\"x\", ".repeat(20_000);
        let json = format!(
            "{{\"pad\": [{pad}1], \"title\": \"Issue #5\", \"url\": \"https://api.openai.com/v1\", \"password\": \"gpt-4o-zqx\"}}\n"
        );
        for got in [
            scan_config("a.json", &json, true, &mut Vec::new()),
            scan_source("a.rb", &json, None, &mut Vec::new()),
            scan_literals("a.js", &json, quoted(&json), &mut Vec::new()),
        ] {
            assert_eq!(names(&got), [(AiKind::AiEndpoint, "api.openai.com", Some(1))]);
        }
        // Outside quotes, ` #` still starts a comment.
        assert!(scan_config("a.yaml", "a: \"b\" # https://api.openai.com\n", true, &mut Vec::new()).is_empty());
    }

    /// U45A-7: the quoted parts of a line are those that the pattern found,
    /// which this module used before, in one pass.
    #[test]
    fn quoted_parts_are_read_once() {
        let re = Regex::new(r#""(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\\n]|\\.)*`"#).unwrap();
        let pieces = ["\"", "'", "`", "\\", "a", "\u{e9}", "\u{3000}", "\\\"", " #", ": "];
        let mut n = 7u64;
        for _ in 0..20_000 {
            let mut line = String::new();
            for _ in 0..12 {
                n = n.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                line.push_str(pieces[(n >> 33) as usize % pieces.len()]);
            }
            assert_eq!(quoted(&line), re.find_iter(&line).map(|m| m.range()).collect::<Vec<_>>(), "{line}");
        }
        for (what, before, piece) in [
            ("escaped quotes", "x: \"", "mcpServers'x\\\""),
            ("three kinds", "x: ", "a'b\\`c\\\"d\\'"),
            ("no escapes", "x: `", "'a' \"b\\\" # "),
        ] {
            let make = |n| format!("{before}{}", piece.repeat(n));
            crate::growth::assert_linear(what, 8_000, make, |text| {
                scan_config("a.yaml", text, true, &mut Vec::new());
                scan_source("a.rb", text, None, &mut Vec::new());
            });
        }
    }

    /// U5b-7: a marker of another format hid lines of configuration and of
    /// source without syntax analysis.
    #[test]
    fn u5b_7_comment_markers_are_those_of_the_format() {
        const URL: &str = "https://api.openai.com/v1";
        for (path, line) in [
            ("a.yaml", format!("'OPENAI_BASE_URL': '{URL}'")),
            ("a.yaml", format!("      --api-base {URL}")),
            ("a.yaml", format!("*x: {URL}")),
            ("a.toml", format!("'base' = '{URL}'")),
            ("a.env", format!("%X={URL}")),
            ("a.xml", format!("<!-- a --><url>{URL}</url>")),
            ("a.xml", format!("<a>issue #5 {URL}</a>")),
            ("a.json", format!("/* a */ \"base\": \"{URL}\"")),
        ] {
            assert_eq!(scan_config(path, &line, true, &mut Vec::new()).len(), 1, "{path} {line}");
        }
        for (path, line) in [
            ("a.yaml", format!("  # base: {URL}")),
            ("a.toml", format!("base = 1 # {URL}")),
            ("a.ini", format!("; base = {URL}")),
            ("a.xml", format!("<!-- {URL} -->")),
            ("a.jsonc", format!("// {URL}")),
            ("a.jsonc", format!(" * {URL}")),
            ("a.properties", format!("! {URL}")),
            ("a.env", format!("#X={URL}")),
        ] {
            assert!(scan_config(path, &line, true, &mut Vec::new()).is_empty(), "{path} {line}");
        }
        for (path, line, n) in [
            ("a.c", format!("#define BASE \"{URL}\""), 1),
            ("a.c", format!("*p = \"{URL}\";"), 1),
            ("a.rb", format!("'{URL}',"), 1),
            ("a.c", format!(" * \"{URL}\""), 0),
            ("a.php", format!("# '{URL}'"), 0),
        ] {
            assert_eq!(scan_source(path, &line, None, &mut Vec::new()).len(), n, "{path} {line}");
        }
    }

    /// U5b-8: newer model names, and a host with a path and no scheme.
    #[test]
    fn u5b_8_model_versions_and_hosts_without_a_scheme() {
        for id in ["gpt-5.1", "gpt-5.1-codex-mini", "gpt-5", "gpt-3.5-turbo", "gpt-oss-120b"] {
            assert_eq!(model_provider(id), Some("openai"), "{id}");
        }
        for not in ["gpt-", "gpt-2", "gpt-5.", "gpt-5.1x", "gpt-x"] {
            assert_eq!(model_provider(not), None, "{not}");
        }
        let hosts = |v: &str| {
            let a = scan_config("a.yaml", &format!("h: \"{v}\"\n"), true, &mut Vec::new());
            a.into_iter().map(|a| (a.name, a.endpoint)).collect::<Vec<_>>()
        };
        for v in ["api.openai.com/v1", "api.openai.com:443/v1/zqx?k=zqx", "//api.openai.com/v1", "api.openai.com"] {
            assert_eq!(hosts(v), [("api.openai.com".to_string(), None)], "{v}");
        }
        for v in ["api.openai.com/v1 is down", "example.com/api.openai.com", "x/api.openai.com"] {
            assert!(hosts(v).is_empty(), "{v}");
        }
    }

    /// U5-F4: the host is all of a URL that is reported, so a key there is
    /// not a host.
    #[test]
    fn u5_f4_a_key_as_a_host_is_refused() {
        let body = "Q7mZ2vK9pL4xR8nW3tB6yH1cJ5dF0gS9";
        for prefix in ["sk-ant-", "sk-proj-", "sk-", "SK-ANT-", "glpat-"] {
            for url in [
                format!("https://{prefix}{body}"),
                format!("https://{prefix}{body}.openai.azure.com/x"),
                format!("https://a.{prefix}{body}:80"),
            ] {
                assert_eq!(normalise(&url), None, "{prefix}");
            }
        }
        for host in ["my-resource-0123456789abcdef.openai.azure.com", "d111111abcdef8.cloudfront.net", "sk-learn.example", "pypi.org"] {
            assert_eq!(normalise(&format!("https://{host}/x")).unwrap().host, host);
        }
    }

    #[cfg(feature = "ast")]
    #[test]
    fn literal_lines_and_keys_with_analysis() {
        let text = "a = 1\nADMIN_PASSWORD = \"llama3-zqxcorrecthorse\"\nclient(model=\"gpt-4o\", url=\"https://api.openai.com\")\n";
        let a = ast::analyze(ast::Grammar::Python, text).expect("analysis");
        let got = scan_source("app.py", text, Some(&a), &mut Vec::new());
        assert_eq!(names(&got), [(AiKind::AiModel, "gpt-4o", Some(3)), (AiKind::AiEndpoint, "api.openai.com", Some(3))]);
        assert_eq!(got[0].confidence, Confidence::Medium);
    }
}

/// Untrusted input: a multi-byte character just before an assignment must not
/// panic the key lookup (found by the W1-08d held-out corpus: a Python dict
/// with an ellipsis character as a key).
#[cfg(test)]
mod multibyte_key_tests {
    use super::*;

    #[test]
    fn assigned_key_with_multibyte_character_before_the_key() {
        assert_eq!(assigned_key("\"\u{2026}\": "), None);
        assert_eq!(assigned_key("\u{2026}api_key = "), Some("api_key"));
        assert_eq!(assigned_key("x\u{e9}\u{2026} := "), None);
        assert!(!under_credential_key("    \"\u{2026}\": "));
    }

    #[test]
    fn scan_source_with_multibyte_dictionary_key_does_not_panic() {
        let text = "PUNCT = {\n    \"\u{2026}\": \"_ellipsis_\",\n    \"\u{2014}\": \"_dash_\",\n}\n";
        assert!(scan_source("utils.py", text, None, &mut Vec::new()).is_empty());
    }
}
