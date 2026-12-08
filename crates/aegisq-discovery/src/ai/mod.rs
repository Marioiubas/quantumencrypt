//! AI and shadow-AI discovery (docs/design/aibom.md): experimental, behind
//! `aegisq scan --ai`, outside the stability contract and UNREVIEWED.
//!
//! | Module | Reads | Finds |
//! |---|---|---|
//! | [`manifests`] | the manifests [`crate::deps`] parses | AI SDKs, cloud model SDKs, agent frameworks and vector database clients |
//!
//! AI assets ([`aegisq_core::AiAsset`]) are kept apart from cryptographic
//! findings: they never become `findings`, CBOM components or crypto SARIF
//! results. Every rule writes a fixed evidence string, never a source
//! excerpt. The scanner contacts nothing, resolves no package name and runs
//! nothing it finds.
//!
//! Credentials, endpoints, MCP configuration (W1-02) and call sites (AI-06)
//! are later workstreams; their kinds already exist in the model.

pub mod manifests;

use aegisq_core::AiAsset;

/// The AI assets of one file's text, by every AI rule that applies to its
/// name. `file_name` is the last path component; `rel_path` is reported.
pub fn scan_text(file_name: &str, rel_path: &str, text: &str) -> Vec<AiAsset> {
    manifests::scan_manifest(file_name, rel_path, text).unwrap_or_default()
}
