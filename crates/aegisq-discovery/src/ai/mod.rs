//! AI and shadow-AI discovery (docs/design/aibom.md): experimental, behind
//! `aegisq scan --ai`, outside the stability contract and UNREVIEWED.
//!
//! | Module | Reads | Finds |
//! |---|---|---|
//! | [`manifests`] | the manifests [`crate::deps`] parses | AI SDKs, cloud model SDKs, agent frameworks and vector database clients |
//! | [`credentials`] | every text file; `.env` files with [`credentials::parse_dotenv`] | AI provider keys by value pattern, and literals assigned to known AI key variables (provider, pattern and location only) |
//! | [`endpoint`] | string literals of source files; configuration files | AI endpoint hosts (normalised to scheme, host and port) and model identifiers |
//! | [`mcp`] | MCP client configuration files | MCP servers through a field allow-list, and credentials passed inline in their `env` or `headers` |
//!
//! AI assets ([`aegisq_core::AiAsset`]) are kept apart from cryptographic
//! findings: they never become `findings`, CBOM components or crypto SARIF
//! results. Every rule writes a fixed evidence string, never a source
//! excerpt, so a key on the same line as an SDK call or an endpoint cannot
//! reach a report through another rule. The scanner contacts nothing,
//! resolves no package name or host and runs nothing it finds.
//!
//! Call sites (AI-06) are a later workstream; their kinds already exist in
//! the model.

pub mod credentials;
pub mod endpoint;
pub mod manifests;
pub mod mcp;

use crate::ast;
use aegisq_core::{AiAsset, AiKind};

/// The AI assets of one file's text, by every AI rule that applies to it.
/// `file_name` is the last path component; `rel_path` is reported. `source`
/// says the file is source code (endpoint and model rules read its string
/// literals, from `analysis` when there is one); configuration files are
/// recognised by name. Warnings name the file and never carry its text.
pub fn scan_text(
    file_name: &str,
    rel_path: &str,
    text: &str,
    source: bool,
    analysis: Option<&ast::Analysis>,
    warnings: &mut Vec<String>,
) -> Vec<AiAsset> {
    let ext = file_name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    let mut out = manifests::scan_manifest(file_name, rel_path, text).unwrap_or_default();
    let mut w = Vec::new();
    let dotenv = credentials::is_dotenv(file_name);
    let mut creds = credentials::scan(rel_path, text, dotenv, source, &mut w);
    if source {
        out.extend(endpoint::scan_source(rel_path, text, analysis));
    } else if endpoint::is_config(file_name, ext.as_deref()) {
        out.extend(endpoint::scan_config(rel_path, text));
    }
    if let Some(found) = mcp::scan(file_name, rel_path, text, &mut w) {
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
