//! AI and shadow-AI discovery (docs/design/aibom.md): experimental, behind
//! `aegisq scan --ai`, outside the stability contract and UNREVIEWED.
//!
//! | Module | Reads | Finds |
//! |---|---|---|
//! | [`manifests`] | the manifests [`crate::deps`] parses | AI SDKs, cloud model SDKs, agent frameworks and vector database clients |
//! | [`credentials`] | every text file; `.env` files with [`credentials::parse_dotenv`] | AI provider keys by value pattern, and literals assigned to known AI key variables (provider, pattern and location only) |
//! | [`endpoint`] | string literals of source files; configuration files | AI endpoint hosts (normalised to scheme, host and port) and model identifiers |
//! | [`mcp`] | MCP client configuration files | MCP servers through a field allow-list, and credentials passed inline in their `env` or `headers` |
//! | [`user_configs`] | only with [`crate::ScanOptions::ai_user_home`]: fixed per-user MCP client locations in the home directory, through [`mcp::scan_user`] | MCP servers and the credentials passed in their `env` or `headers`, reported under `~/` |
//! | [`callsite`] | code of Python, Java, Go, TypeScript/JavaScript, C# and Rust source files | AI SDK and vector database client constructions, the SDK client's route (base URL) and the known AI environment variables the call reads (names only) |
//!
//! AI assets ([`aegisq_core::AiAsset`]) are kept apart from cryptographic
//! findings: they never become `findings`, CBOM components or crypto SARIF
//! results. Every rule writes a fixed evidence string, never a source
//! excerpt, so a key on the same line as an SDK call or an endpoint cannot
//! reach a report through another rule. The scanner contacts nothing,
//! resolves no package name or host and runs nothing it finds.

pub mod callsite;
pub mod credentials;
pub mod endpoint;
pub mod manifests;
pub mod mcp;
pub mod user_configs;

use crate::ast;
use crate::source::Lang;
use aegisq_core::{AiAsset, AiKind};

/// The AI assets of one file's text, by every AI rule that applies to it.
/// `file_name` is the last path component; `rel_path` is reported. `source`
/// says the file is source code (endpoint and model rules read its string
/// literals, from `analysis` when there is one); configuration files are
/// recognised by name. `lang` is the source language, for the call-site
/// rules. Warnings name the file and never carry its text.
pub fn scan_text(
    file_name: &str,
    rel_path: &str,
    text: &str,
    lang: Option<Lang>,
    analysis: Option<&ast::Analysis>,
    warnings: &mut Vec<String>,
) -> Vec<AiAsset> {
    let source = lang.is_some();
    let ext = file_name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    let mut out = manifests::scan_manifest(file_name, rel_path, text).unwrap_or_default();
    let mut w = Vec::new();
    let dotenv = credentials::is_dotenv(file_name);
    let mut creds = credentials::scan(rel_path, text, dotenv, source, &mut w);
    let mcp_found = mcp::scan(file_name, rel_path, text, &mut w);
    if source {
        out.extend(endpoint::scan_source(rel_path, text, analysis));
        if let Some(lang) = lang {
            out.extend(callsite::scan_source(lang, rel_path, text, analysis));
        }
    } else if endpoint::is_config(file_name, ext.as_deref()) {
        // In an MCP client configuration, `env` and `headers` values may be
        // secrets: only URLs are read there (PR-ai-discovery-4).
        let mcp_file = mcp_found.as_ref().is_some_and(|f| f.iter().any(|a| a.kind == AiKind::McpServer));
        out.extend(endpoint::scan_config(rel_path, text, !mcp_file));
    }
    if let Some(found) = mcp_found {
        // One credential per line: the text rules' asset wins over an MCP
        // inline one on the same line.
        for a in found {
            let clash =
                a.kind == AiKind::AiCredential && a.location.line.is_some() && creds.iter().any(|c| c.location.line == a.location.line);
            if !clash {
                if a.kind == AiKind::AiCredential {
                    creds.push(a);
                } else {
                    out.push(a);
                }
            }
        }
    }
    out.extend(creds);
    warnings.extend(w.into_iter().map(|m| format!("{rel_path}: {m}")));
    out
}
