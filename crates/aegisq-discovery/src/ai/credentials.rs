//! AI provider credentials in scanned files (docs/design/aibom.md 2.4 and
//! 3.4, AI-03): experimental, behind `aegisq scan --ai`, UNREVIEWED.
//!
//! Two signals:
//!
//! 1. **Value patterns**: a provider prefix and a length and alphabet shape
//!    ([`PATTERNS`]), anywhere in a text file, comments included (a key in a
//!    comment is still a committed key).
//! 2. **Key variables**: a literal assigned to a known AI key variable name
//!    ([`KEY_VARIABLES`]), such as `OPENAI_API_KEY = "…"`. In source files
//!    the value must be a quoted literal (so `OPENAI_API_KEY =
//!    os.getenv(...)` is not one); in configuration and `.env` files
//!    ([`parse_dotenv`]) it may be bare. A reference (`${VAR}`, `$VAR`,
//!    `{{ … }}`, `<…>`) is not a value.
//!
//! **The no-value rule.** What an asset records is the provider, the
//! pattern ID, the location, a confidence and fixed notes. Nothing from the
//! line reaches it: not the value, a prefix, a suffix, a length or a hash.
//! `evidence` is the pattern's fixed string. The value is read in memory
//! only to test it against the pattern and the placeholder heuristic
//! ([`looks_like_placeholder`]), and is then dropped. Placeholder and test
//! values stay in the report at low confidence: "it looks fake" is what an
//! attacker would write next to a real key.
//!
//! Credential assets are never suppressed by an inline `aegisq:ignore`
//! ([`crate::suppress::apply_ai`]).

use aegisq_core::untrusted::ai_keys;
use aegisq_core::{AiAsset, AiKind, Confidence, Location};
use regex::Regex;
use std::collections::btree_map::{BTreeMap, Entry};
use std::sync::LazyLock;

/// At most this many credential assets per file; the rest are dropped with
/// a warning, which the scan counts as a coverage failure.
pub const MAX_PER_FILE: usize = 1000;
/// `.env` lines longer than this are skipped, with a warning.
pub const MAX_DOTENV_LINE: usize = 16 * 1024;
/// At most this many `.env` entries are read per file; more is a warning.
pub const MAX_DOTENV_ENTRIES: usize = 10_000;
/// Characters of a value without quotes that decide its class. The keys of the
/// [`PATTERNS`] are found by themselves, wherever they stand.
const MAX_BARE: usize = 256;

/// The note of a value that looks like a placeholder or test value.
pub const PLACEHOLDER_NOTE: &str = "the value looks like a placeholder or test value; reported at low confidence, not dropped";
/// The note of a credential that stands for others on its line, the one of
/// the highest confidence.
pub const MORE_NOTE: &str = "the line holds more than one credential; only one is listed";
/// The note of a Google API key.
pub const GOOGLE_NOTE: &str = "Google API keys are not specific to AI services";
/// The evidence of the key-variable rule.
pub const VARIABLE_EVIDENCE: &str = "AI key variable assigned a literal value (value not recorded)";
/// The detector of the key-variable rule.
pub const VARIABLE_DETECTOR: &str = "ai.credential.key-variable";

/// One value pattern: a provider prefix and shape.
#[derive(Debug)]
pub struct Pattern {
    /// Stable pattern ID; also the asset's name.
    pub id: &'static str,
    pub provider: &'static str,
    /// The prefixes, from the list the output rules mask by
    /// ([`aegisq_core::untrusted::ai_keys`]).
    prefixes: &'static [&'static str],
    /// The shape of what follows, which the placeholder test reads. Compiled
    /// with a boundary before the prefix ([`PATTERN_RES`]).
    body: &'static str,
    pub confidence: Confidence,
    pub evidence: &'static str,
    note: Option<&'static str>,
    /// Where the prefix is documented.
    pub source: &'static str,
}

/// The value patterns. Anthropic and OpenAI project keys come before the
/// legacy `sk-` shape, whose body has no `-`, so the two never overlap.
pub static PATTERNS: &[Pattern] = &[
    Pattern {
        id: "anthropic-api-key",
        provider: "anthropic",
        prefixes: &[ai_keys::ANTHROPIC],
        body: r"[A-Za-z0-9_-]{20,}",
        confidence: Confidence::High,
        evidence: "Anthropic-style API key (value not recorded)",
        note: None,
        source: "https://docs.anthropic.com/en/api/getting-started",
    },
    Pattern {
        id: "openai-api-key",
        provider: "openai",
        prefixes: &ai_keys::OPENAI,
        body: r"[A-Za-z0-9_-]{20,}",
        confidence: Confidence::High,
        evidence: "OpenAI-style project, service-account or admin key (value not recorded)",
        note: None,
        source: "https://platform.openai.com/docs/api-reference/authentication",
    },
    Pattern {
        id: "openai-legacy-key",
        provider: "openai",
        prefixes: &[ai_keys::OPENAI_LEGACY],
        body: r"[A-Za-z0-9]{32,}",
        confidence: Confidence::Medium,
        evidence: "OpenAI-style legacy secret key (value not recorded)",
        note: None,
        source: "https://platform.openai.com/docs/api-reference/authentication",
    },
    Pattern {
        id: "huggingface-token",
        provider: "huggingface",
        prefixes: &[ai_keys::HUGGINGFACE],
        body: r"[A-Za-z0-9]{30,}",
        confidence: Confidence::High,
        evidence: "Hugging Face access token (value not recorded)",
        note: None,
        source: "https://huggingface.co/docs/hub/security-tokens",
    },
    Pattern {
        id: "groq-api-key",
        provider: "groq",
        prefixes: &[ai_keys::GROQ],
        body: r"[A-Za-z0-9]{40,}",
        confidence: Confidence::High,
        evidence: "Groq API key (value not recorded)",
        note: None,
        source: "https://console.groq.com/docs/quickstart",
    },
    Pattern {
        id: "replicate-api-token",
        provider: "replicate",
        prefixes: &[ai_keys::REPLICATE],
        body: r"[A-Za-z0-9]{30,}",
        confidence: Confidence::High,
        evidence: "Replicate API token (value not recorded)",
        note: None,
        source: "https://replicate.com/docs/topics/security/api-tokens",
    },
    Pattern {
        id: "google-api-key",
        provider: "google",
        prefixes: &[ai_keys::GOOGLE],
        body: r"[0-9A-Za-z_-]{35}",
        confidence: Confidence::Low,
        evidence: "Google API key (value not recorded)",
        note: Some(GOOGLE_NOTE),
        source: "https://cloud.google.com/docs/authentication/api-keys",
    },
];

/// [`PATTERNS`] compiled, each behind a boundary: the start of the text or
/// a character that cannot be part of a key. The key is capture group 1, its
/// body group 2.
static PATTERN_RES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    let re = |p: &Pattern| Regex::new(&format!(r"(?:^|[^A-Za-z0-9_-])((?:{})({}))", p.prefixes.join("|"), p.body));
    PATTERNS.iter().map(|p| re(p).expect("pattern")).collect()
});

/// Known AI key variable names and their provider.
pub static KEY_VARIABLES: &[(&str, &str)] = &[
    ("OPENAI_API_KEY", "openai"),
    ("AZURE_OPENAI_API_KEY", "azure"),
    ("AZURE_OPENAI_KEY", "azure"),
    ("ANTHROPIC_API_KEY", "anthropic"),
    ("GEMINI_API_KEY", "google"),
    ("GOOGLE_GENERATIVE_AI_API_KEY", "google"),
    ("MISTRAL_API_KEY", "mistral"),
    ("COHERE_API_KEY", "cohere"),
    ("CO_API_KEY", "cohere"),
    ("GROQ_API_KEY", "groq"),
    ("HF_TOKEN", "huggingface"),
    ("HUGGINGFACEHUB_API_TOKEN", "huggingface"),
    ("HUGGING_FACE_HUB_TOKEN", "huggingface"),
    ("REPLICATE_API_TOKEN", "replicate"),
    ("TOGETHER_API_KEY", "together"),
    ("DEEPSEEK_API_KEY", "deepseek"),
    ("XAI_API_KEY", "xai"),
    ("PERPLEXITY_API_KEY", "perplexity"),
    ("FIREWORKS_API_KEY", "fireworks"),
    ("OPENROUTER_API_KEY", "openrouter"),
    ("VOYAGE_API_KEY", "voyage"),
    ("PINECONE_API_KEY", "pinecone"),
    ("LANGSMITH_API_KEY", "langchain"),
    ("LANGCHAIN_API_KEY", "langchain"),
];

/// The provider of a known AI key variable name.
pub fn key_variable(name: &str) -> Option<&'static str> {
    KEY_VARIABLES.iter().find(|(n, _)| *n == name).map(|(_, p)| *p)
}

/// A name that suggests a credential although it is not a known AI key
/// variable (`GITHUB_TOKEN`, `DB_PASSWORD`, `X-Api-Key`, `Authorization`).
pub fn credential_like_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase().replace('-', "_");
    key_variable(name).is_some()
        || n == "authorization"
        || n == "proxy_authorization"
        || ["key", "token", "secret", "password", "passwd", "pat", "credential", "credentials", "auth", "apikey"]
            .iter()
            .any(|s| n == *s || n.ends_with(&format!("_{s}")) || n.starts_with(&format!("{s}_")))
        || n.contains("api_key")
        || n.contains("apikey")
        || n.contains("access_token")
        || n.contains("secret")
}

/// An assignment of something to a known key variable: the name (group 1),
/// then `=`, `:=` or `:`. What follows on the line is not part of the match:
/// it can assign a second variable. The name may be quoted or a subscript (`os.environ["OPENAI_API_KEY"] = …`).
static VARIABLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    let names: Vec<&str> = KEY_VARIABLES.iter().map(|(n, _)| *n).collect();
    Regex::new(&format!(r#"(?:^|[^A-Za-z0-9_])({})["'`]?\]?[ \t]*(?::=|=|:)"#, names.join("|"))).expect("variable regex")
});

/// What a value is, for the credential rules. The value itself is never
/// kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueClass {
    /// Empty, or only quotes.
    Empty,
    /// A reference to something else: `${VAR}`, `$VAR`, `{{ … }}`, `<…>`,
    /// `%VAR%`, `${input:…}`, or a value that is only an environment
    /// variable name ([`looks_like_env_name`]).
    Reference,
    /// A literal that looks like a placeholder or test value.
    Placeholder,
    /// Any other literal.
    Literal,
}

/// Classify a value (quotes already removed). Only the class leaves.
pub fn classify(value: &str) -> ValueClass {
    let v = value.trim();
    let v = v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")).map(str::trim).unwrap_or(v);
    if v.is_empty() {
        return ValueClass::Empty;
    }
    if v.starts_with('$') || v.starts_with('%') || v.contains("${") || v.contains("{{") || (v.starts_with('<') && v.ends_with('>')) {
        return ValueClass::Reference;
    }
    if looks_like_placeholder(v) {
        ValueClass::Placeholder
    } else if looks_like_env_name(v) {
        // `OPENAI_API_KEY = "OPENAI_API_KEY"` names where the key is read
        // from (W1-08e). Checked after the placeholder test, so a
        // placeholder written as a name (`YOUR_OPENAI_KEY`) keeps its
        // low-confidence report.
        ValueClass::Reference
    } else {
        ValueClass::Literal
    }
}

/// Whether a whole value is only an environment variable name: upper-case
/// ASCII letters and digits in at least two `_`-separated parts, starting
/// with a letter, at most 128 bytes (`OPENAI_API_KEY`, `AZURE_OPENAI_KEY`).
/// No AI provider issues keys of this shape; a value pattern
/// ([`PATTERNS`]) is matched before this is asked.
pub fn looks_like_env_name(v: &str) -> bool {
    v.len() <= 128
        && v.starts_with(|c: char| c.is_ascii_uppercase())
        && v.contains('_')
        && v.split('_').all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()))
}

/// Whether a value looks like a placeholder or test value: one repeated
/// character, a run of ten or more of one character, an ellipsis, a common
/// placeholder word, or too short to be a key.
pub fn looks_like_placeholder(v: &str) -> bool {
    let lower = v.to_ascii_lowercase();
    let mut chars = v.chars();
    let first = chars.next();
    if first.is_none_or(|f| chars.all(|c| c == f)) {
        return true;
    }
    let mut run = 0usize;
    let mut prev = None;
    for c in v.chars() {
        run = if Some(c) == prev { run + 1 } else { 1 };
        prev = Some(c);
        if run >= 10 {
            return true;
        }
    }
    v.chars().count() < 8
        || lower.contains("...")
        || lower.contains('…')
        || lower.contains("***")
        || [
            "xxxx",
            "your",
            "example",
            "placeholder",
            "changeme",
            "change_me",
            "change-me",
            "dummy",
            "redacted",
            "fake",
            "test",
            "sample",
            "insert",
            "replace",
            "todo",
            "fixme",
            "123456789",
            "abcdefgh",
        ]
        .iter()
        .any(|w| lower.contains(w))
        || matches!(lower.as_str(), "none" | "null" | "nil" | "true" | "false" | "undefined" | "secret" | "password")
}

/// The first value pattern a whole value matches, for values read by other
/// parsers (MCP `env` and `headers`).
pub fn value_pattern(value: &str) -> Option<&'static Pattern> {
    let v = value.trim();
    let v = v.strip_prefix("Bearer ").unwrap_or(v);
    PATTERNS.iter().zip(PATTERN_RES.iter()).find(|(_, re)| re.is_match(v)).map(|(p, _)| p)
}

/// Byte offsets where each line starts, for 1-based line numbers.
pub(crate) struct Lines(Vec<usize>);

impl Lines {
    pub(crate) fn new(text: &str) -> Self {
        Lines(std::iter::once(0).chain(text.match_indices('\n').map(|(i, _)| i + 1)).collect())
    }
    /// The 1-based line of byte `offset`.
    pub(crate) fn line(&self, offset: usize) -> usize {
        self.0.partition_point(|s| *s <= offset)
    }
    /// Byte offsets of the start and end (before its `\n`) of 1-based
    /// `line` in a text of `len` bytes.
    pub(crate) fn span(&self, line: usize, len: usize) -> (usize, usize) {
        let start = self.0.get(line.wrapping_sub(1)).copied().unwrap_or(len).min(len);
        let end = self.0.get(line).map_or(len, |next| next - 1).max(start);
        (start, end)
    }
}

fn asset(provider: Option<&str>, id: &str, path: &str, line: usize, confidence: Confidence, evidence: &str) -> AiAsset {
    let mut a = AiAsset::new(
        AiKind::AiCredential,
        id,
        Location { path: path.into(), line: Some(line) },
        &format!("ai.credential.{id}"),
        confidence,
    );
    a.provider = provider.map(str::to_string);
    a.evidence = evidence.to_string();
    a
}

/// A value-pattern credential asset.
pub(crate) fn pattern_asset(p: &Pattern, path: &str, line: usize, placeholder: bool) -> AiAsset {
    let mut a = asset(Some(p.provider), p.id, path, line, if placeholder { Confidence::Low } else { p.confidence }, p.evidence);
    if let Some(n) = p.note {
        a.notes.push(n.to_string());
    }
    if placeholder {
        a.notes.push(PLACEHOLDER_NOTE.to_string());
    }
    a
}

/// A key-variable credential asset: the name is the variable's, from
/// [`KEY_VARIABLES`].
pub(crate) fn variable_asset(name: &'static str, provider: &str, path: &str, line: usize, class: ValueClass) -> Option<AiAsset> {
    let placeholder = match class {
        ValueClass::Literal => false,
        ValueClass::Placeholder => true,
        ValueClass::Empty | ValueClass::Reference => return None,
    };
    let mut a = AiAsset::new(
        AiKind::AiCredential,
        name,
        Location { path: path.into(), line: Some(line) },
        VARIABLE_DETECTOR,
        if placeholder { Confidence::Low } else { Confidence::Medium },
    );
    a.provider = Some(provider.to_string());
    a.evidence = VARIABLE_EVIDENCE.to_string();
    if placeholder {
        a.notes.push(PLACEHOLDER_NOTE.to_string());
    }
    Some(a)
}

/// The known name of `name`, as a `'static` string from [`KEY_VARIABLES`].
pub(crate) fn static_name(name: &str) -> Option<(&'static str, &'static str)> {
    KEY_VARIABLES.iter().find(|(n, _)| *n == name).copied()
}

/// The value at the start of `rest` (what follows `=` or `:`): a quoted
/// string's content, or, when `bare` is allowed, the run up to whitespace or
/// a delimiter. `None` when there is no value literal (`==`, an expression,
/// an unclosed quote).
///
/// Of a bare value only the first [`MAX_BARE`] characters are looked at, or a long
/// line full of names without a delimiter would be read again for each name.
fn value_after(rest: &str, bare: bool) -> Option<&str> {
    if rest.starts_with('=') {
        return None; // `==`
    }
    let r = rest.trim_start();
    match r.chars().next() {
        Some(q @ ('"' | '\'' | '`')) => {
            let body = &r[1..];
            body.find(q).map(|end| &body[..end])
        }
        Some(_) if bare => {
            let r = r.char_indices().nth(MAX_BARE).map_or(r, |(cut, _)| &r[..cut]);
            let end = r.find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '#' | ')' | '}' | ']' | '(')).unwrap_or(r.len());
            Some(&r[..end])
        }
        _ => None,
    }
}

/// The credential assets of one file's text: value patterns everywhere,
/// and key variables (by [`parse_dotenv`] for `.env` files, by assignment
/// elsewhere; `quoted_only` for source files). At most one asset per line:
/// a value pattern wins over the key-variable rule on the same line, and a
/// note says when the line holds a further credential.
pub fn scan(rel_path: &str, text: &str, dotenv: bool, quoted_only: bool, warnings: &mut Vec<String>) -> Vec<AiAsset> {
    let lines = Lines::new(text);
    let mut by_line: BTreeMap<usize, AiAsset> = BTreeMap::new();
    let mut count = 0usize;
    // Where the keys found by pattern start: a key variable with such a
    // value is the same credential.
    let mut keys: Vec<usize> = Vec::new();
    let mut full = false;
    let mut add = |line: usize, a: AiAsset| match by_line.entry(line) {
        Entry::Occupied(mut e) => {
            // `High` sorts first.
            if a.confidence < e.get().confidence {
                e.insert(a);
            }
            if !e.get().notes.iter().any(|n| n == MORE_NOTE) {
                e.get_mut().notes.push(MORE_NOTE.to_string());
            }
        }
        Entry::Vacant(e) if count < MAX_PER_FILE => {
            count += 1;
            e.insert(a);
        }
        Entry::Vacant(_) => full = true,
    };
    for (p, re) in PATTERNS.iter().zip(PATTERN_RES.iter()) {
        for c in re.captures_iter(text) {
            let (Some(m), Some(body)) = (c.get(1), c.get(2)) else { continue };
            let line = lines.line(m.start());
            keys.push(m.start());
            add(line, pattern_asset(p, rel_path, line, looks_like_placeholder(body.as_str())));
        }
    }
    keys.sort_unstable();
    let found_by_pattern = |value: &str| {
        let start = value.as_ptr() as usize - text.as_ptr() as usize;
        keys.get(keys.partition_point(|k| *k < start)).is_some_and(|k| *k < start + value.len())
    };
    if dotenv {
        let (entries, all) = read_dotenv(text);
        if !all {
            warnings.push(format!(
                ".env file with a line over {MAX_DOTENV_LINE} bytes or more than {MAX_DOTENV_ENTRIES} entries; not all of it was read"
            ));
        }
        for e in entries {
            if let (Some((name, provider)), false) = (static_name(e.name), found_by_pattern(e.value)) {
                if let Some(a) = variable_asset(name, provider, rel_path, e.line, classify(e.value)) {
                    add(e.line, a);
                }
            }
        }
    } else {
        for c in VARIABLE_RE.captures_iter(text) {
            let (Some(all), Some(n)) = (c.get(0), c.get(1)) else { continue };
            let line = lines.line(n.start());
            let rest = &text[all.end()..lines.span(line, text.len()).1.max(all.end())];
            let Some((name, provider)) = static_name(n.as_str()) else { continue };
            let Some(value) = value_after(rest, !quoted_only) else { continue };
            if found_by_pattern(value) {
                continue;
            }
            if let Some(a) = variable_asset(name, provider, rel_path, line, classify(value)) {
                add(line, a);
            }
        }
    }
    if full {
        warnings.push(format!("more than {MAX_PER_FILE} AI credential matches; the rest are not reported"));
    }
    by_line.into_values().collect()
}

/// Whether `file_name` is read as a `.env` file: `.env`, `.env.<suffix>`
/// or `<name>.env`.
pub fn is_dotenv(file_name: &str) -> bool {
    let n = file_name.to_ascii_lowercase();
    n == ".env" || n.starts_with(".env.") || (n.ends_with(".env") && n.len() > 4)
}

/// One `KEY=value` entry of a `.env` file. Borrowed from the file text;
/// the value is for classification only and never leaves this module's
/// callers' stack.
#[derive(Debug, PartialEq, Eq)]
pub struct DotenvEntry<'a> {
    pub name: &'a str,
    /// The value with its quotes removed (the first line of a multi-line
    /// quoted value).
    pub value: &'a str,
    /// 1-based line of the name.
    pub line: usize,
}

/// Parse a `.env` file: `KEY=value`, `export KEY=value`, values bare (up to
/// ` #`), single- or double-quoted; a double-quoted value may run over
/// several lines, which are then skipped (a quote that is never closed ends
/// with its line, so it hides nothing after it). Names are `[A-Za-z_][A-Za-z0-9_.-]*`
/// of at most 128 bytes. Lines over [`MAX_DOTENV_LINE`] bytes and anything
/// that is not an entry are skipped; at most [`MAX_DOTENV_ENTRIES`] entries.
pub fn parse_dotenv(text: &str) -> Vec<DotenvEntry<'_>> {
    read_dotenv(text).0
}

/// [`parse_dotenv`], and whether the limits left nothing out.
fn read_dotenv(text: &str) -> (Vec<DotenvEntry<'_>>, bool) {
    let mut out = Vec::new();
    let mut all = true;
    let last_quote = text.rfind('"').map_or(0, |i| text[..i].matches('\n').count());
    let mut in_multiline: Option<char> = None;
    for (i, raw) in text.lines().enumerate() {
        if let Some(q) = in_multiline {
            if raw.contains(q) {
                in_multiline = None;
            }
            continue;
        }
        let line = raw.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if out.len() >= MAX_DOTENV_ENTRIES {
            all = false;
            break;
        }
        if raw.len() > MAX_DOTENV_LINE {
            all = false;
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim_start).unwrap_or(line);
        let Some(eq) = line.find('=') else { continue };
        let name = line[..eq].trim_end();
        let valid = !name.is_empty()
            && name.len() <= 128
            && name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
        if !valid {
            continue;
        }
        let rest = line[eq + 1..].trim_start();
        let value = match rest.chars().next() {
            Some(q @ ('"' | '\'')) => {
                let body = &rest[1..];
                match body.find(q) {
                    Some(end) => &body[..end],
                    None => {
                        if q == '"' && last_quote > i {
                            in_multiline = Some(q);
                        }
                        body
                    }
                }
            }
            _ => {
                let end = rest.find(" #").or_else(|| rest.find("\t#")).unwrap_or(rest.len());
                rest[..end].trim_end()
            }
        };
        out.push(DotenvEntry { name, value, line: i + 1 });
    }
    (out, all)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key-shaped value built at run time, so no key-shaped string is
    /// committed: `prefix` and a body of letters and digits.
    fn key(prefix: &str, len: usize) -> String {
        let body: String = "Q7mZ2vK9pL4xR8nW3tB6yH1cJ5dF0gS".chars().cycle().take(len).collect();
        format!("{prefix}{body}")
    }

    fn run(text: &str) -> Vec<AiAsset> {
        scan("app.py", text, false, true, &mut Vec::new())
    }

    fn ids(v: &[AiAsset]) -> Vec<(&str, Option<usize>, Confidence)> {
        v.iter().map(|a| (a.name.as_str(), a.location.line, a.confidence)).collect()
    }

    #[test]
    fn every_pattern_names_its_source_and_matches_its_own_shape() {
        let samples = [
            ("anthropic-api-key", key("sk-ant-api03-", 40)),
            ("openai-api-key", key("sk-proj-", 40)),
            ("openai-legacy-key", key("sk-", 48)),
            ("huggingface-token", key("hf_", 34)),
            ("groq-api-key", key("gsk_", 52)),
            ("replicate-api-token", key("r8_", 37)),
            ("google-api-key", key("AIza", 35)),
        ];
        assert_eq!(samples.len(), PATTERNS.len());
        for (id, k) in samples {
            let p = PATTERNS.iter().find(|p| p.id == id).unwrap();
            assert!(p.source.starts_with("https://"), "{id}");
            let found = run(&format!("x = \"{k}\"\n"));
            assert_eq!(ids(&found), [(id, Some(1), p.confidence)], "{id}");
            let a = &found[0];
            assert_eq!(a.evidence, p.evidence);
            assert_eq!(a.detector, format!("ai.credential.{id}"));
            assert_eq!(a.provider.as_deref(), Some(p.provider));
            assert_eq!(value_pattern(&k).map(|p| p.id), Some(id));
            // Nothing of the value in any field.
            let json = serde_json::to_string(a).unwrap();
            assert!(!json.contains(&k[k.len() - 12..]), "{json}");
        }
    }

    #[test]
    fn negatives_too_short_inside_words_or_other_prefixes() {
        let short = key("sk-ant-", 10);
        let text = format!(
            "risk-{}\n{short}\nask_{}\nsk_live_{}\nmyhf_{}\ndesk-{}\n",
            key("", 40),
            key("", 40),
            key("", 40),
            key("", 40),
            key("", 40)
        );
        assert!(run(&text).is_empty(), "{:?}", ids(&run(&text)));
    }

    #[test]
    fn keys_in_comments_are_still_keys_and_placeholders_are_low() {
        let text = format!("# old key: {}\napi_key = \"sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxx\"\n", key("sk-ant-api03-", 40));
        assert_eq!(ids(&run(&text)), [("anthropic-api-key", Some(1), Confidence::High), ("openai-api-key", Some(2), Confidence::Low)]);
        assert!(run(&text)[1].notes.contains(&PLACEHOLDER_NOTE.to_string()));
    }

    #[test]
    fn key_variables_need_a_literal() {
        let text = "\
OPENAI_API_KEY = \"k9Q2mZ7vL4pX8rW3n\"
ANTHROPIC_API_KEY = os.getenv(\"ANTHROPIC_API_KEY\")
MISTRAL_API_KEY = os.environ[\"MISTRAL_API_KEY\"]
os.environ[\"GROQ_API_KEY\"] = \"your-groq-key-here\"
if HF_TOKEN == \"k9Q2mZ7vL4pX8rW3n\":
COHERE_API_KEY = \"${COHERE_KEY}\"
GEMINI_API_KEY = \"\"
";
        assert_eq!(ids(&run(text)), [("OPENAI_API_KEY", Some(1), Confidence::Medium), ("GROQ_API_KEY", Some(4), Confidence::Low)]);
        // In configuration a bare value counts; a reference does not.
        let yaml = "env:\n  OPENAI_API_KEY: k9Q2mZ7vL4pX8rW3n\n  ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC }}\n";
        let found = scan("ci.yml", yaml, false, false, &mut Vec::new());
        assert_eq!(ids(&found), [("OPENAI_API_KEY", Some(2), Confidence::Medium)]);
        assert_eq!(found[0].evidence, VARIABLE_EVIDENCE);
        assert_eq!(found[0].detector, VARIABLE_DETECTOR);
    }

    #[test]
    fn a_value_pattern_wins_on_its_line() {
        let text = format!("OPENAI_API_KEY = \"{}\"\n", key("sk-proj-", 40));
        assert_eq!(ids(&run(&text)), [("openai-api-key", Some(1), Confidence::High)]);
    }

    #[test]
    fn dotenv_entries() {
        let text = "# comment\nexport OPENAI_API_KEY=k9Q2mZ7vL4pX8rW3n # trailing\nANTHROPIC_API_KEY='your-key-here'\nGROQ_API_KEY=\nHF_TOKEN=\"multi\nline\"\nNOT A LINE\n9X=1\nMISTRAL_API_KEY=${VAULT_MISTRAL}\n";
        let e = parse_dotenv(text);
        let names: Vec<(&str, &str, usize)> = e.iter().map(|e| (e.name, e.value, e.line)).collect();
        assert_eq!(
            names,
            [
                ("OPENAI_API_KEY", "k9Q2mZ7vL4pX8rW3n", 2),
                ("ANTHROPIC_API_KEY", "your-key-here", 3),
                ("GROQ_API_KEY", "", 4),
                ("HF_TOKEN", "multi", 5),
                ("MISTRAL_API_KEY", "${VAULT_MISTRAL}", 9),
            ]
        );
        let found = scan(".env", text, true, false, &mut Vec::new());
        assert_eq!(
            ids(&found),
            [
                ("OPENAI_API_KEY", Some(2), Confidence::Medium),
                ("ANTHROPIC_API_KEY", Some(3), Confidence::Low),
                ("HF_TOKEN", Some(5), Confidence::Low),
            ]
        );
        assert!(is_dotenv(".env") && is_dotenv(".env.local") && is_dotenv("prod.env") && !is_dotenv(".envrc") && !is_dotenv("env"));
    }

    #[test]
    fn dotenv_is_bounded() {
        let long = format!("OPENAI_API_KEY={}\n", "a".repeat(MAX_DOTENV_LINE + 1));
        assert!(parse_dotenv(&long).is_empty());
        let many = "A=1\n".repeat(MAX_DOTENV_ENTRIES + 5);
        assert_eq!(parse_dotenv(&many).len(), MAX_DOTENV_ENTRIES);
        let mut w = Vec::new();
        let keys: String = (0..MAX_PER_FILE + 3).map(|_| format!("{}\n", key("hf_", 34))).collect();
        assert_eq!(scan("k.txt", &keys, false, false, &mut w).len(), MAX_PER_FILE);
        assert_eq!(w.len(), 1);
        assert!(!w[0].contains("hf_"));
    }

    /// The patterns and the output rules share one list of prefixes
    /// (`untrusted::ai_keys`): whatever a pattern recognises, wherever it
    /// stands, the output rules mask in a name, a warning and an excerpt.
    #[test]
    fn what_a_pattern_recognises_is_masked_in_every_output() {
        use aegisq_core::untrusted::{mask_secrets, redact, safe_identifier, safe_name, safe_warning};
        for p in PATTERNS {
            for prefix in p.prefixes {
                for len in [35, 48, 90] {
                    let k = key(prefix, len);
                    if value_pattern(&k).is_none() {
                        continue;
                    }
                    let secret = &k[prefix.len()..prefix.len() + 12];
                    let before = (0x20u8..0x7f).map(|b| char::from(b).to_string()).filter(|c| value_pattern(&format!("{c}{k}")).is_some());
                    for b in before.chain(["a/b/c/d/e/f/g/h/i/j/k/".to_string(), "x+y+z+1+2+3+4+5+6+7+".to_string(), "é".to_string()]) {
                        let text = format!("{b}{k} tail");
                        for out in [
                            mask_secrets(&text).into_owned(),
                            redact(&text),
                            safe_name(&text),
                            safe_warning(&text),
                            safe_identifier(&text, 4096),
                        ] {
                            assert!(!out.contains(secret), "{} after {b:?}: {out}", p.id);
                        }
                    }
                }
            }
        }
    }

    /// A long line of names is not read to its end for each of them, and a
    /// long value is a credential still.
    #[test]
    fn a_long_line_of_names_is_read_in_linear_time() {
        let started = std::time::Instant::now();
        for name in ["HF_TOKEN=", "OPENAI_API_KEY:"] {
            for dotenv in [true, false] {
                super::scan("a.yaml", &name.repeat(2 << 17), dotenv, false, &mut Vec::new());
            }
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(60), "{:?}", started.elapsed());
        let long = format!("HF_TOKEN={}", "q7Zé".repeat(500));
        assert_eq!(super::scan("a.yaml", &long, false, false, &mut Vec::new()).len(), 1);
    }

    /// A line can hold more than one credential: the second variable on a
    /// line was never looked at, and a second key was dropped silently.
    #[test]
    fn a_second_credential_on_a_line_is_not_silent() {
        let text = "{\"OPENAI_API_KEY\": \"${KEY}\", \"GROQ_API_KEY\": \"k9Q2mZ7vL4pX8rW3n\"}\n";
        let found = scan("a.json", text, false, false, &mut Vec::new());
        assert_eq!(ids(&found), [("GROQ_API_KEY", Some(1), Confidence::Medium)]);
        assert!(found[0].notes.is_empty());
        let text = format!("a = \"sk-ant-xxxxxxxxxxxxxxxxxxxxxxxx\", \"{}\"\n", key("hf_", 34));
        let found = run(&text);
        assert_eq!(ids(&found), [("huggingface-token", Some(1), Confidence::High)]);
        assert_eq!(found[0].notes, [MORE_NOTE]);
        // A variable whose value is the key itself is one credential.
        let text = format!("OPENAI_API_KEY = \"{}\"\n", key("sk-proj-", 40));
        assert!(run(&text)[0].notes.is_empty());
        let env = format!("OPENAI_API_KEY={}\n", key("sk-proj-", 40));
        assert!(scan(".env", &env, true, false, &mut Vec::new())[0].notes.is_empty());
    }

    #[test]
    fn what_a_dotenv_limit_leaves_out_is_a_warning() {
        let warned = |text: &str| {
            let mut w = Vec::new();
            scan(".env", text, true, false, &mut w);
            w.len()
        };
        assert_eq!(warned(&format!("A={}\n", "a".repeat(MAX_DOTENV_LINE + 1))), 1);
        assert_eq!(warned(&format!("# {}\n", "a".repeat(MAX_DOTENV_LINE + 1))), 0);
        assert_eq!(warned(&"A=1\n".repeat(MAX_DOTENV_ENTRIES)), 0);
        assert_eq!(warned(&"A=1\n".repeat(MAX_DOTENV_ENTRIES + 1)), 1);
        let keys = |n: usize| format!("{}\n", key("hf_", 34)).repeat(n);
        assert_eq!((warned(&keys(MAX_PER_FILE)), warned(&keys(MAX_PER_FILE + 1))), (0, 1));
    }

    /// A quote that is never closed hid every entry after it.
    #[test]
    fn an_unclosed_quote_in_dotenv_hides_nothing() {
        let e = parse_dotenv("A=\"x\nOPENAI_API_KEY=k9Q2mZ7vL4pX8rW3n\nB=1\n");
        assert_eq!(e.iter().map(|e| e.name).collect::<Vec<_>>(), ["A", "OPENAI_API_KEY", "B"]);
        let e = parse_dotenv("A=\"x\ny\"\nB=1\n");
        assert_eq!(e.iter().map(|e| (e.name, e.line)).collect::<Vec<_>>(), [("A", 1), ("B", 3)]);
    }

    #[test]
    fn placeholders() {
        for p in
            ["xxxxxxxxxxxxxxxx", "your-api-key", "<OPENAI_API_KEY>", "sk-...", "AAAAAAAAAAAAAAAAAAAAAA", "abc", "changeme", "test-key-123"]
        {
            assert!(matches!(classify(p), ValueClass::Placeholder | ValueClass::Reference), "{p}");
        }
        for r in ["${OPENAI_API_KEY}", "$OPENAI_API_KEY", "{{ secrets.KEY }}", "${input:api-key}", "Bearer ${TOKEN}", "%KEY%"] {
            assert_eq!(classify(r), ValueClass::Reference, "{r}");
        }
        assert_eq!(classify(" "), ValueClass::Empty);
        assert_eq!(classify("k9Q2mZ7vL4pX8rW3n"), ValueClass::Literal);
        assert_eq!(classify("Bearer k9Q2mZ7vL4pX8rW3n"), ValueClass::Literal);
    }

    /// W1-08e: a constant whose whole value is only an environment
    /// variable name names where the key is read from; it is not a key.
    /// Positive (a literal stays a credential), negative (Java, Python,
    /// TypeScript and configuration constants holding a name) and the
    /// shapes that are not a name.
    #[test]
    fn a_value_that_is_only_an_environment_variable_name_is_not_a_credential() {
        let text = "\
static final String OPENAI_API_KEY = \"OPENAI_API_KEY\";
private static final String AZURE_OPENAI_KEY = \"AZURE_OPENAI_KEY\";
ANTHROPIC_API_KEY = 'ANTHROPIC_API_KEY'
export const GROQ_API_KEY = \"MY_GROQ_KEY_VARIABLE\";
MISTRAL_API_KEY = \"k9Q2mZ7vL4pX8rW3n\"
";
        assert_eq!(ids(&run(text)), [("MISTRAL_API_KEY", Some(5), Confidence::Medium)]);
        let yaml = "env:\n  OPENAI_API_KEY: OPENAI_API_KEY\n  COHERE_API_KEY: k9Q2mZ7vL4pX8rW3n\n";
        assert_eq!(ids(&scan("ci.yml", yaml, false, false, &mut Vec::new())), [("COHERE_API_KEY", Some(3), Confidence::Medium)]);
        let env = "OPENAI_API_KEY=OPENAI_API_KEY_FROM_VAULT\n";
        assert!(scan(".env", env, true, false, &mut Vec::new()).is_empty());
        for name in ["OPENAI_API_KEY", "AZURE_OPENAI_KEY", "A1_B2_C3_D4"] {
            assert_eq!(classify(name), ValueClass::Reference, "{name}");
            assert!(looks_like_env_name(name), "{name}");
        }
        // Not a name: no underscore, lower or mixed case, a leading digit or
        // underscore, other characters, too long.
        for value in
            ["NOUNDERSCOREVALUE1", "OpenAI_Api_Key12", "openai_api_key_x", "9AB_CDEFGHIJ", "_ABC_DEFGH", "ABC-DEF_GHIJ", "ABC_DEF GHI"]
        {
            assert!(!looks_like_env_name(value), "{value}");
        }
        assert!(!looks_like_env_name(&format!("A_{}", "B".repeat(127))));
        // A placeholder written as a name keeps its low-confidence report.
        assert_eq!(classify("YOUR_OPENAI_KEY"), ValueClass::Placeholder);
    }

    #[test]
    fn credential_like_names() {
        for n in
            ["GITHUB_TOKEN", "DB_PASSWORD", "X-Api-Key", "Authorization", "OPENAI_API_KEY", "SLACK_BOT_TOKEN", "apiKey", "CLIENT_SECRET"]
        {
            assert!(credential_like_name(n), "{n}");
        }
        for n in ["PATH", "LOG_LEVEL", "Content-Type", "NODE_ENV", "KEYBOARD", "MONKEY"] {
            assert!(!credential_like_name(n), "{n}");
        }
    }
}
