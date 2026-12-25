//! AI packages in dependency manifests (docs/design/aibom.md 2.1, AI-02).
//!
//! The manifests are read by the same parsers as the crypto library table
//! ([`crate::deps::dependencies`]); this module only adds a second table of
//! known packages: AI SDKs (including cloud model SDKs, the static signal for
//! cloud-IAM bypass), agent frameworks and vector database clients. Every
//! entry names the registry page its name was taken from.
//!
//! What reaches an asset from the manifest is limited to what the table
//! matched:
//!
//! * `name` is the table's own name for an exact match; for a family match
//!   (`@langchain/`, `dev.langchain4j:`) it is the declared name, kept only
//!   when it is a plain package name ([`plausible_package_name`]). A key or
//!   token in it is not kept: the asset then has the family's name;
//! * `version` is kept only when it looks like a version or requirement
//!   ([`plausible_version`]), so a git URL with a token, a path, or a key
//!   written in a version field (also after an operator, `=sk-...`, or after
//!   a version, `1.0+hf_...`) does not reach a report;
//! * `evidence` is the kind's fixed string, never manifest text.
//!
//! AI packages never become crypto `library` findings: the two tables are
//! disjoint (tested), and the crypto table never sees this one.

use crate::deps::{self, Dependency};
use aegisq_core::ai::clean_field;
use aegisq_core::untrusted::mask_secrets;
use aegisq_core::{AiAsset, AiKind, Confidence, Location};

/// The detector of every manifest rule.
pub const DETECTOR: &str = "ai.manifest.dependency";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Match {
    /// The normalised name equals the entry (Go: or is a module below it).
    Exact,
    /// The normalised name starts with the entry, a family of packages.
    Prefix,
}

#[derive(Debug)]
struct AiPackage {
    ecosystem: &'static str,
    name: &'static str,
    matching: Match,
    kind: AiKind,
    provider: Option<&'static str>,
    confidence: Confidence,
    note: Option<&'static str>,
    /// The registry page the name was taken from.
    source: &'static str,
}

const CLOUD_NOTE: &str =
    "cloud model SDK: can call a hosted model with the workload's cloud identity and no API key, so it does not pass a gateway unless egress is controlled";
const VERCEL_AI_NOTE: &str = "the npm package `ai` is the Vercel AI SDK; the bare name is ambiguous, so confidence is medium";

const fn sdk(ecosystem: &'static str, name: &'static str, provider: &'static str, source: &'static str) -> AiPackage {
    AiPackage {
        ecosystem,
        name,
        matching: Match::Exact,
        kind: AiKind::AiSdk,
        provider: Some(provider),
        confidence: Confidence::High,
        note: None,
        source,
    }
}
const fn cloud(ecosystem: &'static str, name: &'static str, provider: &'static str, source: &'static str) -> AiPackage {
    AiPackage { note: Some(CLOUD_NOTE), ..sdk(ecosystem, name, provider, source) }
}
const fn agent(ecosystem: &'static str, name: &'static str, source: &'static str) -> AiPackage {
    AiPackage {
        ecosystem,
        name,
        matching: Match::Exact,
        kind: AiKind::AgentFramework,
        provider: None,
        confidence: Confidence::High,
        note: None,
        source,
    }
}
const fn agent_family(ecosystem: &'static str, prefix: &'static str, source: &'static str) -> AiPackage {
    AiPackage { matching: Match::Prefix, ..agent(ecosystem, prefix, source) }
}
const fn vector(ecosystem: &'static str, name: &'static str, provider: Option<&'static str>, source: &'static str) -> AiPackage {
    AiPackage {
        ecosystem,
        name,
        matching: Match::Exact,
        kind: AiKind::VectorDb,
        provider,
        confidence: Confidence::High,
        note: None,
        source,
    }
}

/// The AI package table. Names are lower case and, for PyPI and Cargo,
/// normalised (`_` and `.` as `-`).
static PACKAGES: &[AiPackage] = &[
    // PyPI
    sdk("pypi", "openai", "openai", "https://pypi.org/project/openai/"),
    sdk("pypi", "anthropic", "anthropic", "https://pypi.org/project/anthropic/"),
    sdk("pypi", "google-genai", "google", "https://pypi.org/project/google-genai/"),
    sdk("pypi", "google-generativeai", "google", "https://pypi.org/project/google-generativeai/"),
    sdk("pypi", "mistralai", "mistral", "https://pypi.org/project/mistralai/"),
    sdk("pypi", "cohere", "cohere", "https://pypi.org/project/cohere/"),
    sdk("pypi", "groq", "groq", "https://pypi.org/project/groq/"),
    sdk("pypi", "ollama", "ollama", "https://pypi.org/project/ollama/"),
    sdk("pypi", "huggingface-hub", "huggingface", "https://pypi.org/project/huggingface-hub/"),
    sdk("pypi", "litellm", "litellm", "https://pypi.org/project/litellm/"),
    cloud("pypi", "google-cloud-aiplatform", "google", "https://pypi.org/project/google-cloud-aiplatform/"),
    cloud("pypi", "azure-ai-inference", "azure", "https://pypi.org/project/azure-ai-inference/"),
    agent("pypi", "langchain", "https://pypi.org/project/langchain/"),
    agent_family("pypi", "langchain-", "https://pypi.org/search/?q=langchain"),
    agent("pypi", "langgraph", "https://pypi.org/project/langgraph/"),
    agent("pypi", "llama-index", "https://pypi.org/project/llama-index/"),
    agent_family("pypi", "llama-index-", "https://pypi.org/search/?q=llama-index"),
    agent("pypi", "crewai", "https://pypi.org/project/crewai/"),
    agent("pypi", "pyautogen", "https://pypi.org/project/pyautogen/"),
    agent("pypi", "autogen-agentchat", "https://pypi.org/project/autogen-agentchat/"),
    agent("pypi", "semantic-kernel", "https://pypi.org/project/semantic-kernel/"),
    agent("pypi", "haystack-ai", "https://pypi.org/project/haystack-ai/"),
    agent("pypi", "pydantic-ai", "https://pypi.org/project/pydantic-ai/"),
    vector("pypi", "pinecone", Some("pinecone"), "https://pypi.org/project/pinecone/"),
    vector("pypi", "pinecone-client", Some("pinecone"), "https://pypi.org/project/pinecone-client/"),
    vector("pypi", "weaviate-client", Some("weaviate"), "https://pypi.org/project/weaviate-client/"),
    vector("pypi", "qdrant-client", Some("qdrant"), "https://pypi.org/project/qdrant-client/"),
    vector("pypi", "chromadb", Some("chroma"), "https://pypi.org/project/chromadb/"),
    vector("pypi", "pymilvus", Some("milvus"), "https://pypi.org/project/pymilvus/"),
    vector("pypi", "lancedb", Some("lancedb"), "https://pypi.org/project/lancedb/"),
    vector("pypi", "pgvector", None, "https://pypi.org/project/pgvector/"),
    vector("pypi", "faiss-cpu", None, "https://pypi.org/project/faiss-cpu/"),
    vector("pypi", "faiss-gpu", None, "https://pypi.org/project/faiss-gpu/"),
    // npm
    sdk("npm", "openai", "openai", "https://www.npmjs.com/package/openai"),
    sdk("npm", "@anthropic-ai/sdk", "anthropic", "https://www.npmjs.com/package/@anthropic-ai/sdk"),
    sdk("npm", "@google/genai", "google", "https://www.npmjs.com/package/@google/genai"),
    sdk("npm", "@google/generative-ai", "google", "https://www.npmjs.com/package/@google/generative-ai"),
    sdk("npm", "@mistralai/mistralai", "mistral", "https://www.npmjs.com/package/@mistralai/mistralai"),
    sdk("npm", "cohere-ai", "cohere", "https://www.npmjs.com/package/cohere-ai"),
    sdk("npm", "groq-sdk", "groq", "https://www.npmjs.com/package/groq-sdk"),
    sdk("npm", "ollama", "ollama", "https://www.npmjs.com/package/ollama"),
    sdk("npm", "@huggingface/inference", "huggingface", "https://www.npmjs.com/package/@huggingface/inference"),
    cloud("npm", "@aws-sdk/client-bedrock-runtime", "aws", "https://www.npmjs.com/package/@aws-sdk/client-bedrock-runtime"),
    cloud("npm", "@google-cloud/vertexai", "google", "https://www.npmjs.com/package/@google-cloud/vertexai"),
    cloud("npm", "@azure-rest/ai-inference", "azure", "https://www.npmjs.com/package/@azure-rest/ai-inference"),
    agent("npm", "langchain", "https://www.npmjs.com/package/langchain"),
    agent_family("npm", "@langchain/", "https://www.npmjs.com/org/langchain"),
    agent("npm", "llamaindex", "https://www.npmjs.com/package/llamaindex"),
    AiPackage { confidence: Confidence::Medium, note: Some(VERCEL_AI_NOTE), ..agent("npm", "ai", "https://www.npmjs.com/package/ai") },
    agent_family("npm", "@ai-sdk/", "https://www.npmjs.com/org/ai-sdk"),
    vector("npm", "@pinecone-database/pinecone", Some("pinecone"), "https://www.npmjs.com/package/@pinecone-database/pinecone"),
    vector("npm", "weaviate-client", Some("weaviate"), "https://www.npmjs.com/package/weaviate-client"),
    vector("npm", "@qdrant/js-client-rest", Some("qdrant"), "https://www.npmjs.com/package/@qdrant/js-client-rest"),
    vector("npm", "chromadb", Some("chroma"), "https://www.npmjs.com/package/chromadb"),
    vector("npm", "@zilliz/milvus2-sdk-node", Some("milvus"), "https://www.npmjs.com/package/@zilliz/milvus2-sdk-node"),
    vector("npm", "@lancedb/lancedb", Some("lancedb"), "https://www.npmjs.com/package/@lancedb/lancedb"),
    vector("npm", "pgvector", None, "https://www.npmjs.com/package/pgvector"),
    // Go (a module matches, and so does a module below it, such as a major-version suffix)
    sdk("go", "github.com/openai/openai-go", "openai", "https://pkg.go.dev/github.com/openai/openai-go"),
    sdk("go", "github.com/anthropics/anthropic-sdk-go", "anthropic", "https://pkg.go.dev/github.com/anthropics/anthropic-sdk-go"),
    sdk("go", "github.com/sashabaranov/go-openai", "openai", "https://pkg.go.dev/github.com/sashabaranov/go-openai"),
    sdk("go", "google.golang.org/genai", "google", "https://pkg.go.dev/google.golang.org/genai"),
    sdk("go", "github.com/google/generative-ai-go", "google", "https://pkg.go.dev/github.com/google/generative-ai-go"),
    cloud(
        "go",
        "github.com/aws/aws-sdk-go-v2/service/bedrockruntime",
        "aws",
        "https://pkg.go.dev/github.com/aws/aws-sdk-go-v2/service/bedrockruntime",
    ),
    cloud("go", "cloud.google.com/go/vertexai", "google", "https://pkg.go.dev/cloud.google.com/go/vertexai"),
    agent("go", "github.com/tmc/langchaingo", "https://pkg.go.dev/github.com/tmc/langchaingo"),
    vector("go", "github.com/pinecone-io/go-pinecone", Some("pinecone"), "https://pkg.go.dev/github.com/pinecone-io/go-pinecone"),
    vector("go", "github.com/qdrant/go-client", Some("qdrant"), "https://pkg.go.dev/github.com/qdrant/go-client"),
    vector(
        "go",
        "github.com/weaviate/weaviate-go-client",
        Some("weaviate"),
        "https://pkg.go.dev/github.com/weaviate/weaviate-go-client/v4",
    ),
    vector("go", "github.com/milvus-io/milvus-sdk-go", Some("milvus"), "https://pkg.go.dev/github.com/milvus-io/milvus-sdk-go/v2"),
    vector("go", "github.com/pgvector/pgvector-go", None, "https://pkg.go.dev/github.com/pgvector/pgvector-go"),
    // Maven and Gradle (groupId:artifactId; a family is a groupId)
    sdk("maven", "com.openai:openai-java", "openai", "https://central.sonatype.com/artifact/com.openai/openai-java"),
    sdk("maven", "com.anthropic:anthropic-java", "anthropic", "https://central.sonatype.com/artifact/com.anthropic/anthropic-java"),
    sdk("maven", "com.google.genai:google-genai", "google", "https://central.sonatype.com/artifact/com.google.genai/google-genai"),
    sdk("maven", "com.azure:azure-ai-openai", "azure", "https://central.sonatype.com/artifact/com.azure/azure-ai-openai"),
    cloud(
        "maven",
        "software.amazon.awssdk:bedrockruntime",
        "aws",
        "https://central.sonatype.com/artifact/software.amazon.awssdk/bedrockruntime",
    ),
    cloud(
        "maven",
        "com.google.cloud:google-cloud-vertexai",
        "google",
        "https://central.sonatype.com/artifact/com.google.cloud/google-cloud-vertexai",
    ),
    cloud("maven", "com.azure:azure-ai-inference", "azure", "https://central.sonatype.com/artifact/com.azure/azure-ai-inference"),
    agent_family("maven", "dev.langchain4j:", "https://central.sonatype.com/namespace/dev.langchain4j"),
    agent_family("maven", "org.springframework.ai:", "https://central.sonatype.com/namespace/org.springframework.ai"),
    agent_family("maven", "com.microsoft.semantic-kernel:", "https://central.sonatype.com/namespace/com.microsoft.semantic-kernel"),
    vector("maven", "io.pinecone:pinecone-client", Some("pinecone"), "https://central.sonatype.com/artifact/io.pinecone/pinecone-client"),
    vector("maven", "io.qdrant:client", Some("qdrant"), "https://central.sonatype.com/artifact/io.qdrant/client"),
    vector("maven", "io.weaviate:client", Some("weaviate"), "https://central.sonatype.com/artifact/io.weaviate/client"),
    vector("maven", "io.milvus:milvus-sdk-java", Some("milvus"), "https://central.sonatype.com/artifact/io.milvus/milvus-sdk-java"),
    vector("maven", "com.pgvector:pgvector", None, "https://central.sonatype.com/artifact/com.pgvector/pgvector"),
    // Cargo
    sdk("cargo", "async-openai", "openai", "https://crates.io/crates/async-openai"),
    sdk("cargo", "ollama-rs", "ollama", "https://crates.io/crates/ollama-rs"),
    cloud("cargo", "aws-sdk-bedrockruntime", "aws", "https://crates.io/crates/aws-sdk-bedrockruntime"),
    agent("cargo", "rig-core", "https://crates.io/crates/rig-core"),
    vector("cargo", "qdrant-client", Some("qdrant"), "https://crates.io/crates/qdrant-client"),
    vector("cargo", "lancedb", Some("lancedb"), "https://crates.io/crates/lancedb"),
    vector("cargo", "pgvector", None, "https://crates.io/crates/pgvector"),
];

/// A declared name in the form the table uses: lower case, and for PyPI
/// (PEP 503) and Cargo with `_` and `.` read as `-`.
fn normalise(ecosystem: &str, name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    match ecosystem {
        "pypi" | "cargo" => lower.replace(['_', '.'], "-"),
        _ => lower,
    }
}

fn lookup(d: &Dependency) -> Option<&'static AiPackage> {
    let name = normalise(d.ecosystem, &d.name);
    // An exact entry wins over a family that also matches.
    PACKAGES
        .iter()
        .filter(|p| p.ecosystem == d.ecosystem)
        .find(|p| match p.matching {
            Match::Exact if d.ecosystem == "go" => name == p.name || name.starts_with(&format!("{}/", p.name)),
            Match::Exact => name == p.name,
            Match::Prefix => false,
        })
        .or_else(|| {
            PACKAGES
                .iter()
                .filter(|p| p.ecosystem == d.ecosystem && p.matching == Match::Prefix)
                .find(|p| name.len() > p.name.len() && name.starts_with(p.name))
        })
}

/// A declared package name that may be reported for a family match:
/// letters, digits and `@/._:-` only, at most 128 characters, and nothing
/// like a credential in it.
pub fn plausible_package_name(name: &str) -> bool {
    is_package_name(name) && !holds_credential(name)
}

fn is_package_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '/' | '.' | '_' | ':' | '-'))
}

/// Whether `s` holds a token by its form, or a random-looking part. A hash is
/// neither: a version may carry one (`1.0.0+4d1f...`).
pub(super) fn holds_credential(s: &str) -> bool {
    let random = |p: &str| !p.bytes().all(|c| c.is_ascii_hexdigit()) && mask_secrets(p) != p;
    super::mcp::holds_token(s) || s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).any(random)
}

/// A declared version that may be reported: at most 64 characters, starting
/// with a digit, `v` followed by a digit, or a requirement operator
/// (`^ ~ = > < * !`), and made only of letters, digits, spaces and
/// `. - + ~ ^ = > < * ! , _`, and with nothing like a credential in it. A URL,
/// a path, a git reference or a key written in a version field is dropped.
pub fn plausible_version(v: &str) -> bool {
    let v = v.trim();
    let mut chars = v.chars();
    let starts_well = match chars.next() {
        Some(c) if c.is_ascii_digit() || matches!(c, '^' | '~' | '=' | '>' | '<' | '*' | '!') => true,
        Some('v') => chars.next().is_some_and(|c| c.is_ascii_digit()),
        _ => false,
    };
    starts_well
        && v.len() <= 64
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '-' | '+' | '~' | '^' | '=' | '>' | '<' | '*' | '!' | ',' | '_'))
        && !holds_credential(v)
}

fn asset(path: &str, d: &Dependency, p: &AiPackage) -> Option<AiAsset> {
    let name = match p.matching {
        Match::Exact => p.name.to_string(),
        Match::Prefix if plausible_package_name(d.name.trim()) => d.name.trim().to_string(),
        // The package is there, whatever its name holds.
        Match::Prefix if is_package_name(d.name.trim()) => p.name.trim_end_matches(['/', ':', '-']).to_string(),
        Match::Prefix => return None,
    };
    let hidden = p.matching == Match::Prefix && holds_credential(d.name.trim());
    let version = d.version.as_deref().map(str::trim).filter(|v| plausible_version(v));
    let mut a = AiAsset::new(p.kind, &name, Location { path: path.into(), line: d.line }, DETECTOR, p.confidence);
    a.provider = p.provider.map(str::to_string);
    a.ecosystem = Some(d.ecosystem.to_string());
    a.version = version.map(|v| clean_field(v, 64));
    a.purl = deps::purl(d.ecosystem, &name, version).filter(|_| !hidden);
    if hidden {
        a.notes.push("the declared name holds what looks like a credential: the name shown is the one of the package family".to_string());
    }
    if let Some(n) = p.note {
        a.notes.push(n.to_string());
    }
    Some(a)
}

/// The AI assets a manifest declares, or `None` when `file_name` is not a
/// manifest [`deps::dependencies`] reads.
pub fn scan_manifest(file_name: &str, path: &str, text: &str) -> Option<Vec<AiAsset>> {
    let mut found = deps::dependencies(file_name, path, text)?;
    if file_name.eq_ignore_ascii_case("package.json") {
        npm_lines(text, &mut found);
    }
    Some(found.iter().filter_map(|d| lookup(d).and_then(|p| asset(path, d, p))).collect())
}

/// The dependency sections of `package.json`, in the order the manifest
/// parser ([`deps::dependencies`]) reads them.
const NPM_SECTIONS: [&str; 4] = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];

/// Put each npm dependency at the line of its key inside its section
/// (W1-08e). The shared manifest parser places a dependency at the first
/// line that holds its quoted name anywhere, which may be a `keywords`
/// entry, the package's own `name` or a script; that line is kept only
/// when the key is not found verbatim in its section (an escaped name).
fn npm_lines(text: &str, deps: &mut [Dependency]) {
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(text) else { return };
    let lines = super::credentials::Lines::new(text);
    let keys: Vec<std::collections::BTreeMap<&str, usize>> =
        NPM_SECTIONS.iter().map(|s| object_span(text, s).map(|span| object_keys(text, span)).unwrap_or_default()).collect();
    let mut seen: std::collections::BTreeMap<String, usize> = Default::default();
    for d in deps.iter_mut().filter(|d| d.ecosystem == "npm") {
        // The parser emits a name once per section that declares it, in
        // section order: the k-th entry of a name is in the k-th such
        // section.
        let k = seen.entry(d.name.clone()).or_default();
        let section = NPM_SECTIONS
            .iter()
            .enumerate()
            .filter(|(_, s)| doc.get(**s).and_then(|o| o.as_object()).is_some_and(|o| o.contains_key(&d.name)))
            .nth(*k)
            .map(|(i, _)| i);
        *k += 1;
        if let Some(&at) = section.and_then(|i| keys[i].get(d.name.as_str())) {
            d.line = Some(lines.line(at));
        }
    }
}

/// The keys of the JSON object at `span` (from its `{` to its `}`), by
/// their raw text between the quotes, each at the offset of its first
/// occurrence. Only keys of the object itself, not of nested values. One
/// pass over the span.
fn object_keys(text: &str, (start, end): (usize, usize)) -> std::collections::BTreeMap<&str, usize> {
    let bytes = text.as_bytes();
    let mut out = std::collections::BTreeMap::new();
    let mut depth = 0usize;
    let mut i = start;
    while i < end {
        match bytes[i] {
            b'"' => {
                // The string's end: the next unescaped quote.
                let mut j = i + 1;
                while j < end && bytes[j] != b'"' {
                    j += if bytes[j] == b'\\' { 2 } else { 1 };
                }
                if j >= end {
                    break;
                }
                if depth == 1 && text[j + 1..end].trim_start().starts_with(':') {
                    out.entry(&text[i + 1..j]).or_insert(i);
                }
                i = j;
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    out
}

/// The byte range of the object value of the first key `"key"` in `text`
/// (from its `{` to its `}`), quote-aware. `None` when there is no such
/// key with an object value, or the object is not closed.
fn object_span(text: &str, key: &str) -> Option<(usize, usize)> {
    // The top-level object's keys: the document is one object.
    let top_open = text.find('{')?;
    let &at = object_keys(text, (top_open, text.len())).get(key)?;
    let rest = &text[at..];
    let colon = rest.find(':')?;
    let open = at + colon + 1 + rest[colon + 1..].find(|c: char| !c.is_whitespace())?;
    if text.as_bytes()[open] != b'{' {
        return None;
    }
    let bytes = text.as_bytes();
    let (mut depth, mut in_string, mut i) = (0usize, false, open);
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_string => i += 1,
            b'"' => in_string = !in_string,
            b'{' if !in_string => depth += 1,
            b'}' if !in_string => {
                depth -= 1;
                if depth == 0 {
                    return Some((open, i + 1));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// The table as (ecosystem, name, kind, source), for tests and docs.
#[doc(hidden)]
pub fn table() -> impl Iterator<Item = (&'static str, &'static str, AiKind, &'static str)> {
    PACKAGES.iter().map(|p| (p.ecosystem, p.name, p.kind, p.source))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(v: &[AiAsset]) -> Vec<(AiKind, &str)> {
        v.iter().map(|a| (a.kind, a.name.as_str())).collect()
    }

    fn scan(file: &str, text: &str) -> Vec<AiAsset> {
        scan_manifest(file, file, text).expect("a manifest")
    }

    #[test]
    fn every_entry_names_its_registry_page() {
        for (eco, name, _, source) in table() {
            let host = match eco {
                "pypi" => "https://pypi.org/",
                "npm" => "https://www.npmjs.com/",
                "go" => "https://pkg.go.dev/",
                "maven" => "https://central.sonatype.com/",
                "cargo" => "https://crates.io/crates/",
                other => panic!("unknown ecosystem {other}"),
            };
            assert!(source.starts_with(host), "{eco} {name}: {source}");
            assert_eq!(name, normalise(eco, name), "{eco} {name} is not in normal form");
        }
    }

    #[test]
    fn the_table_has_no_duplicates_and_shares_nothing_with_the_crypto_table() {
        let mut seen = std::collections::BTreeSet::new();
        for (eco, name, _, _) in table() {
            assert!(seen.insert((eco, name)), "{eco} {name} listed twice");
        }
        for (eco, name) in deps::known_crypto_packages() {
            let d = Dependency { ecosystem: eco, name: name.into(), version: None, line: None };
            assert!(lookup(&d).is_none(), "{eco} {name} is in both tables");
        }
    }

    #[test]
    fn pypi_positive_negative_and_normalised() {
        let f = scan(
            "requirements.txt",
            "openai==1.40.0\n# anthropic==0.30\nrequests\nLlama_Index.Core>=0.10\nlangchain-openai\npinecone-client\nopenai-whisper\n",
        );
        assert_eq!(
            names(&f),
            [
                (AiKind::AiSdk, "openai"),
                (AiKind::AgentFramework, "Llama_Index.Core"),
                (AiKind::AgentFramework, "langchain-openai"),
                (AiKind::VectorDb, "pinecone-client"),
            ]
        );
        assert_eq!(f[0].provider.as_deref(), Some("openai"));
        assert_eq!(f[0].version.as_deref(), Some("1.40.0"));
        assert_eq!(f[0].purl.as_deref(), Some("pkg:pypi/openai@1.40.0"));
        assert_eq!(f[0].location.line, Some(1));
        let f = scan(
            "pyproject.toml",
            "[project]\ndependencies = [\"anthropic>=0.30\", \"numpy\"]\n[tool.poetry.dependencies]\nchromadb = \"^0.5\"\n",
        );
        assert_eq!(names(&f), [(AiKind::AiSdk, "anthropic"), (AiKind::VectorDb, "chromadb")]);
    }

    #[test]
    fn npm_positive_negative_and_families() {
        let f = scan(
            "package.json",
            r#"{"dependencies":{"@anthropic-ai/sdk":"^0.27.0","react":"18","@langchain/openai":"0.3.0","ai":"4.0.0"},
               "devDependencies":{"@aws-sdk/client-bedrock-runtime":"3.600.0","@langchain/":"1","openai-edge":"1"}}"#,
        );
        assert_eq!(
            names(&f),
            [
                (AiKind::AiSdk, "@anthropic-ai/sdk"),
                (AiKind::AgentFramework, "@langchain/openai"),
                (AiKind::AgentFramework, "ai"),
                (AiKind::AiSdk, "@aws-sdk/client-bedrock-runtime"),
            ]
        );
        assert_eq!(f[2].confidence, Confidence::Medium);
        assert_eq!(f[3].notes, [CLOUD_NOTE]);
        assert_eq!(f[0].purl.as_deref(), Some("pkg:npm/%40anthropic-ai/sdk@0.27.0"));
    }

    /// W1-08e: a `keywords` array (or the package's own name, or a
    /// script) that names an SDK before its dependency entry does not take
    /// the asset's line; the asset is at the dependency key in its section.
    /// A package named only in `keywords` is not a dependency.
    #[test]
    fn npm_keywords_do_not_take_the_dependency_line() {
        let text = r#"{
  "name": "openai",
  "keywords": [
    "openai",
    "cohere-ai",
    "@anthropic-ai/sdk"
  ],
  "scripts": { "openai": "node x.js" },
  "dependencies": {
    "openai": "^4.0.0",
    "cohere-ai": "^7.0.0"
  },
  "devDependencies": {"nested": {"openai": "1"}, "openai": "^4.1.0"}
}
"#;
        let f = scan("package.json", text);
        let mut got: Vec<(&str, Option<usize>)> = f.iter().map(|a| (a.name.as_str(), a.location.line)).collect();
        got.sort();
        assert_eq!(got, [("cohere-ai", Some(11)), ("openai", Some(10)), ("openai", Some(13))]);
        // Minified: everything is on line 1.
        let f = scan("package.json", r#"{"keywords":["openai"],"dependencies":{"openai":"1"}}"#);
        assert_eq!(f[0].location.line, Some(1));
        // A key the text does not hold verbatim (an escape) keeps the
        // parser's line; a section that is not an object changes nothing.
        let f = scan("package.json", "{\"keywords\":[\"x\"],\n\"dependencies\":{\"open\\u0061i\":\"1\"}}");
        assert_eq!(f.len(), 1);
        let f = scan("package.json", "{\"keywords\":[\"openai\"],\n\"dependencies\":[],\n\"peerDependencies\":{\"openai\":\"1\"}}");
        assert_eq!(f[0].location.line, Some(3));
    }

    #[test]
    fn go_modules_and_major_versions() {
        let f = scan(
            "go.mod",
            "module x\n\nrequire (\n\tgithub.com/openai/openai-go v0.1.0\n\tgithub.com/weaviate/weaviate-go-client/v4 v4.15.0\n\tgithub.com/openai/openai-goat v1.0.0\n)\n",
        );
        assert_eq!(
            names(&f),
            [(AiKind::AiSdk, "github.com/openai/openai-go"), (AiKind::VectorDb, "github.com/weaviate/weaviate-go-client")]
        );
        assert_eq!(f[1].location.line, Some(5));
    }

    #[test]
    fn maven_gradle_and_cargo() {
        let f = scan("pom.xml", "<dependency>\n<groupId>dev.langchain4j</groupId>\n<artifactId>langchain4j-open-ai</artifactId>\n<version>0.35.0</version>\n</dependency>\n<dependency><groupId>com.openai</groupId><artifactId>openai-java-extra</artifactId></dependency>");
        assert_eq!(names(&f), [(AiKind::AgentFramework, "dev.langchain4j:langchain4j-open-ai")]);
        assert_eq!(f[0].purl.as_deref(), Some("pkg:maven/dev.langchain4j/langchain4j-open-ai@0.35.0"));
        let f =
            scan("build.gradle.kts", "implementation(\"com.openai:openai-java:0.8.0\")\nimplementation(\"com.google.guava:guava:33\")\n");
        assert_eq!(names(&f), [(AiKind::AiSdk, "com.openai:openai-java")]);
        let f = scan(
            "Cargo.toml",
            "[dependencies]\nasync_openai = \"0.24\"\nserde = \"1\"\n[dev-dependencies]\nqdrant-client = { version = \"1.11\" }\n",
        );
        assert_eq!(names(&f), [(AiKind::AiSdk, "async-openai"), (AiKind::VectorDb, "qdrant-client")]);
    }

    #[test]
    fn evidence_is_the_fixed_string_of_the_kind() {
        let f = scan("requirements.txt", "openai==1.0  # sk-proj-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nlangchain\nqdrant-client\n");
        assert_eq!(f.len(), 3);
        for a in &f {
            assert_eq!(a.evidence, a.kind.manifest_evidence());
            assert_eq!(a.detector, DETECTOR);
        }
    }

    #[test]
    fn versions_that_are_not_versions_are_dropped() {
        for good in ["1.2.3", "^0.27.0", ">=1,<2", "v1.14.0", "~=0.10", "*", "1.0.0-beta.1+build"] {
            assert!(plausible_version(good), "{good}");
        }
        for bad in [
            "git+https://user:token@github.com/x/y.git",
            "file:../openai",
            "sk-ant-api03-AAAA",
            "latest",
            "github:openai/openai-node",
            "vx",
            &"1".repeat(65),
        ] {
            assert!(!plausible_version(bad), "{bad}");
        }
        let f = scan("package.json", r#"{"dependencies":{"openai":"git+https://u:ghp_TOKENTOKEN@github.com/o/p.git"}}"#);
        assert_eq!(f[0].version, None);
        assert_eq!(f[0].purl.as_deref(), Some("pkg:npm/openai"));
    }

    /// U5b-6: a key in place of a version, after one, or in a family name.
    #[test]
    fn a_key_in_a_version_or_a_name_reaches_no_field() {
        let body = "Zq9Xw7Lk3Vb5Nm1Pr8Td6Gh2Js4Fa0Yc";
        for (file, text, name) in [
            ("package.json", format!(r#"{{"dependencies":{{"openai":"=sk-ant-api03-{body}"}}}}"#), "openai"),
            ("package.json", format!(r#"{{"dependencies":{{"langchain":"1.0.0-hf_{body}"}}}}"#), "langchain"),
            ("package.json", format!(r#"{{"dependencies":{{"openai":"^{body}"}}}}"#), "openai"),
            ("requirements.txt", format!("openai==1.0+hf_{body}\n"), "openai"),
            ("package.json", format!(r#"{{"dependencies":{{"@langchain/hf_{body}":"1.0.0"}}}}"#), "@langchain"),
            ("requirements.txt", format!("langchain-hf_{body}==1.0\n"), "langchain"),
            ("requirements.txt", format!("langchain-{body}==1.0\n"), "langchain"),
        ] {
            let f = scan(file, &text);
            assert_eq!(f.len(), 1, "{text}");
            let json = serde_json::to_string(&f[0]).unwrap();
            assert!(!json.contains(&body[..6]) && !json.contains(&body.to_lowercase()[..6]), "{text}: {json}");
            assert_eq!(f[0].name, name, "{text}");
            assert!(plausible_package_name(&f[0].name));
            // What is around a key in the version's place is not a version.
            let whole = f[0].version.is_none() && f[0].purl.as_deref().is_none_or(|p| !p.contains("@1"));
            assert!(whole || !name.contains("openai"), "{text}: {json}");
        }
    }

    #[test]
    fn versions_and_names_with_a_hash_or_a_date_stay() {
        for v in [
            "0.0.0-20210921155107-089bfa567519",
            "1.0.0+4d1f9ac07be25d8836b1c4e97a02f35d11223344",
            "0.0.0-experimental-4d1f9ac07be2-20241105",
            "2.0.0-alpha.1+build.20241105.linux.x86_64",
            ">=1.40.0,<2.0.0,!=1.41.1",
            "1.2.3.RELEASE",
            "1.0.0-next-20241105143022",
        ] {
            assert!(plausible_version(v), "{v}");
        }
        for n in [
            "@langchain/google-genai",
            "dev.langchain4j:langchain4j-embeddings-all-minilm-l6-v2-q",
            "llama-index-vector-stores-azurecosmosmongo",
        ] {
            assert!(plausible_package_name(n), "{n}");
        }
    }

    #[test]
    fn family_names_that_are_not_plain_names_are_dropped() {
        let f = scan("package.json", "{\"dependencies\":{\"@langchain/core\\u001b[31m\":\"1\",\"@langchain/core\":\"1\"}}");
        assert_eq!(names(&f), [(AiKind::AgentFramework, "@langchain/core")]);
    }

    #[test]
    fn malformed_manifests_give_nothing() {
        assert!(scan("package.json", "{\"dependencies\":").is_empty());
        assert!(scan("Cargo.toml", "[dependencies\nopenai").is_empty());
        assert!(scan_manifest("README.md", "README.md", "openai").is_none());
    }
}
