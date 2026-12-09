//! The AI asset model: AI SDKs, agent frameworks, vector databases, MCP
//! servers, AI endpoints, model names and AI provider credentials found in a
//! scanned tree (docs/design/aibom.md, sections 2 and 3).
//!
//! AI assets are not cryptographic findings. They travel in their own
//! optional top-level `ai_assets` array of the native report, never in
//! `findings`, so the crypto inventory, its summaries, the CBOM and every
//! pinned fingerprint stay as they were (aibom.md, section 3.1, option C).
//!
//! Two rules hold for every asset, whatever rule produced it:
//!
//! * `evidence` is a fixed string per rule ([`AiKind::evidence`] or a rule
//!   table's own fixed string), never an excerpt of the scanned file, so a
//!   key on the same line as an SDK call or endpoint cannot reach a report
//!   through another rule (aibom.md 3.2 and 3.4, threat row P77).
//! * Every text field that comes from a scanned file passes
//!   [`clean_field`] first: control characters are dropped and the length is
//!   capped, so a name cannot inject terminal escapes into a report (T3).
//!
//! AI discovery is experimental (`aegisq scan --ai`, feature
//! `experimental-ai`), outside the stability contract and UNREVIEWED.

use crate::finding::{fingerprint, Confidence, Location};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// The kind of an AI asset. New kinds may be added within schema version 1;
/// a consumer must treat a kind it does not know as opaque.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum AiKind {
    /// A client library for a hosted or local model API, including cloud
    /// model SDKs that call a model with the workload's cloud identity.
    AiSdk,
    /// An agent or LLM orchestration framework.
    AgentFramework,
    /// A vector database client or vector search library.
    VectorDb,
    /// An MCP server listed in an MCP client configuration.
    McpServer,
    /// The host of an AI provider's API.
    AiEndpoint,
    /// A model identifier.
    AiModel,
    /// An AI provider credential (provider, pattern and location only).
    AiCredential,
}

impl AiKind {
    /// Every kind, in report order.
    pub const ALL: [AiKind; 7] = [
        AiKind::AiSdk,
        AiKind::AgentFramework,
        AiKind::VectorDb,
        AiKind::McpServer,
        AiKind::AiEndpoint,
        AiKind::AiModel,
        AiKind::AiCredential,
    ];

    pub fn label(self) -> &'static str {
        match self {
            AiKind::AiSdk => "ai-sdk",
            AiKind::AgentFramework => "agent-framework",
            AiKind::VectorDb => "vector-db",
            AiKind::McpServer => "mcp-server",
            AiKind::AiEndpoint => "ai-endpoint",
            AiKind::AiModel => "ai-model",
            AiKind::AiCredential => "ai-credential",
        }
    }

    /// A short title for people.
    pub fn title(self) -> &'static str {
        match self {
            AiKind::AiSdk => "AI SDK",
            AiKind::AgentFramework => "agent framework",
            AiKind::VectorDb => "vector database",
            AiKind::McpServer => "MCP server",
            AiKind::AiEndpoint => "AI endpoint",
            AiKind::AiModel => "AI model name",
            AiKind::AiCredential => "AI credential",
        }
    }

    /// The SARIF rule of the kind: (id, name, description). AQ101 to AQ107
    /// (aibom.md, section 3.6).
    pub fn sarif_rule(self) -> (&'static str, &'static str, &'static str) {
        match self {
            AiKind::AiSdk => ("AQ101", "ai-sdk", "AI SDK or cloud model SDK in use (experimental AI discovery, UNREVIEWED)."),
            AiKind::AiEndpoint => ("AQ102", "ai-endpoint", "AI provider endpoint host (experimental AI discovery, UNREVIEWED)."),
            AiKind::McpServer => ("AQ103", "mcp-server", "MCP server configured (experimental AI discovery, UNREVIEWED)."),
            AiKind::VectorDb => ("AQ104", "vector-db", "Vector database client in use (experimental AI discovery, UNREVIEWED)."),
            AiKind::AiCredential => (
                "AQ105",
                "ai-credential",
                "AI provider credential in the scanned files; the value is not recorded (experimental AI discovery, UNREVIEWED).",
            ),
            AiKind::AgentFramework => {
                ("AQ106", "agent-framework", "Agent or LLM orchestration framework in use (experimental AI discovery, UNREVIEWED).")
            }
            AiKind::AiModel => ("AQ107", "ai-model", "AI model identifier (experimental AI discovery, UNREVIEWED)."),
        }
    }

    /// The fixed evidence string of a manifest rule for this kind. Never
    /// built from the scanned file.
    pub fn manifest_evidence(self) -> &'static str {
        match self {
            AiKind::AiSdk => "AI SDK package declared in a dependency manifest",
            AiKind::AgentFramework => "Agent framework package declared in a dependency manifest",
            AiKind::VectorDb => "Vector database client package declared in a dependency manifest",
            AiKind::McpServer => "MCP server package declared in a dependency manifest",
            AiKind::AiEndpoint => "AI endpoint package declared in a dependency manifest",
            AiKind::AiModel => "AI model package declared in a dependency manifest",
            AiKind::AiCredential => "AI credential declared in a dependency manifest (value not recorded)",
        }
    }
}

/// A normalised endpoint: scheme, lower-cased host and explicit port only.
/// Userinfo, path, query and fragment are never kept (aibom.md, section 3.3).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
pub struct AiEndpoint {
    pub scheme: String,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

impl std::fmt::Display for AiEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.port {
            Some(p) => write!(f, "{}://{}:{p}", self.scheme, self.host),
            None => write!(f, "{}://{}", self.scheme, self.host),
        }
    }
}

/// Where an SDK client sends its requests, as far as the code shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum AiRoute {
    /// No base URL override: the SDK's default, a direct provider call
    /// unless an environment variable redirects it.
    DefaultProvider,
    /// A base URL that matches a gateway host listed in policy.
    Gateway,
    /// A base URL to another host: neither an approved gateway host nor a
    /// known provider API host.
    OtherHost,
    /// A base URL that could not be resolved statically. Never read as
    /// `gateway`.
    Unresolved,
    /// A base URL to a known AI provider API host (`api.openai.com`,
    /// `<resource>.openai.azure.com`, ...): a direct provider call that
    /// names the provider explicitly. Never read as `gateway`. Added in
    /// 1.1.0-dev (W1-08c); reports written before it never carry it.
    Provider,
}

/// The transport of an MCP server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum McpTransport {
    Stdio,
    Http,
    Sse,
    Unknown,
}

/// One discovered AI asset occurrence.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AiAsset {
    pub kind: AiKind,
    /// Provider attribution from the rule table (`openai`, `anthropic`...):
    /// a name, never a verified fact about the provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 64))]
    pub provider: Option<String>,
    /// Package, server, host or model identifier.
    #[schemars(length(max = 256))]
    pub name: String,
    /// Package ecosystem (`cargo`, `npm`, `pypi`, `go`, `maven`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ecosystem: Option<String>,
    /// Declared version or requirement, kept only when it looks like one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 64))]
    pub version: Option<String>,
    /// Package URL, when derivable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<AiEndpoint>,
    /// SDK clients only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<AiRoute>,
    /// MCP servers only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<McpTransport>,
    /// MCP servers only: whether the package or image carries a version or
    /// digest pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned: Option<bool>,
    /// MCP servers only: the base name of the program the client starts
    /// (`npx`, `uvx`, `docker`, a path's last segment), never the full path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 64))]
    pub command: Option<String>,
    /// MCP servers only: the package (`npx`, `uvx`) or image (`docker run`)
    /// the command runs, when it is a plain name. No other argument is kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(length(max = 256))]
    pub package: Option<String>,
    /// MCP servers only: the names of the environment variables the client
    /// sets for the server. Values are never recorded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
    /// MCP servers only: the names of the HTTP headers the client sends.
    /// Values are never recorded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<String>,
    pub location: Location,
    /// Identifier of the rule that produced the asset.
    pub detector: String,
    pub confidence: Confidence,
    /// A fixed string per rule, never an excerpt of the scanned file.
    pub evidence: String,
    /// Fixed strings from the rule table, never text copied from the file.
    pub notes: Vec<String>,
    /// Set when the asset was suppressed with `aegisq:ignore`: the reason
    /// given (possibly empty). Suppressed assets stay listed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppressed: Option<String>,
    /// fp1 over `path|detector|kind|provider|name` and the occurrence index
    /// ([`assign_fingerprints`]).
    pub fingerprint: String,
}

impl AiAsset {
    /// An asset with a kind's fixed manifest evidence and no fingerprint yet.
    pub fn new(kind: AiKind, name: &str, location: Location, detector: &str, confidence: Confidence) -> Self {
        AiAsset {
            kind,
            provider: None,
            name: clean_field(name, 256),
            ecosystem: None,
            version: None,
            purl: None,
            endpoint: None,
            route: None,
            transport: None,
            pinned: None,
            command: None,
            package: None,
            env: Vec::new(),
            headers: Vec::new(),
            location,
            detector: detector.to_string(),
            confidence,
            evidence: kind.manifest_evidence().to_string(),
            notes: Vec::new(),
            suppressed: None,
            fingerprint: String::new(),
        }
    }

    pub fn is_active(&self) -> bool {
        self.suppressed.is_none()
    }

    /// Credential assets can never be suppressed inline (aibom.md 3.4).
    pub fn is_suppressible(&self) -> bool {
        self.kind != AiKind::AiCredential
    }

    /// The identity of an asset across scans: no line number and nothing
    /// derived from a value.
    pub fn identity_key(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            self.location.path,
            self.detector,
            self.kind.label(),
            self.provider.as_deref().unwrap_or_default(),
            self.name
        )
    }

    /// Display name: the kind and the name.
    pub fn display_name(&self) -> String {
        format!("{} {}", self.kind.title(), self.name)
    }
}

/// Put `assets` in canonical order (path, line, kind, provider, name,
/// detector) and give each its fp1 fingerprint: the identity key and its
/// occurrence index among assets with the same key, as for findings
/// (docs/STABILITY.md).
pub fn assign_fingerprints(assets: &mut [AiAsset]) {
    assets.sort_by(|a, b| {
        (&a.location.path, a.location.line, a.kind, &a.provider, &a.name, &a.detector).cmp(&(
            &b.location.path,
            b.location.line,
            b.kind,
            &b.provider,
            &b.name,
            &b.detector,
        ))
    });
    let mut seen: HashMap<String, usize> = HashMap::new();
    for a in assets.iter_mut() {
        let key = a.identity_key();
        let n = seen.entry(key.clone()).or_default();
        a.fingerprint = fingerprint(&key, *n);
        *n += 1;
    }
}

/// A text field from a scanned file, made safe to report: control
/// characters dropped, surrounding whitespace trimmed and the length capped
/// at `max` characters.
pub fn clean_field(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).collect::<String>().trim().chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(path: &str, line: usize, name: &str) -> AiAsset {
        AiAsset::new(AiKind::AiSdk, name, Location { path: path.into(), line: Some(line) }, "ai.manifest", Confidence::High)
    }

    #[test]
    fn labels_are_kebab_case_and_match_serde() {
        for k in AiKind::ALL {
            assert_eq!(serde_json::to_value(k).unwrap(), k.label());
        }
    }

    #[test]
    fn sarif_rules_are_aq101_to_aq107() {
        let mut ids: Vec<&str> = AiKind::ALL.iter().map(|k| k.sarif_rule().0).collect();
        ids.sort();
        assert_eq!(ids, ["AQ101", "AQ102", "AQ103", "AQ104", "AQ105", "AQ106", "AQ107"]);
    }

    #[test]
    fn fingerprints_ignore_lines_and_count_occurrences() {
        let mut a = vec![at("p/requirements.txt", 9, "openai"), at("p/requirements.txt", 2, "openai")];
        assign_fingerprints(&mut a);
        assert_eq!(a[0].location.line, Some(2));
        assert_ne!(a[0].fingerprint, a[1].fingerprint);
        let mut b = vec![at("p/requirements.txt", 40, "openai")];
        assign_fingerprints(&mut b);
        assert_eq!(a[0].fingerprint, b[0].fingerprint);
        assert_eq!(b[0].fingerprint.len(), 16);
    }

    #[test]
    fn fields_from_files_lose_control_characters() {
        assert_eq!(clean_field(" open\u{1b}[2Jai\n", 64), "open[2Jai");
        assert_eq!(clean_field(&"x".repeat(500), 256).len(), 256);
        assert_eq!(at("a", 1, "a\u{7}b").name, "ab");
    }
}
