//! AI and shadow-AI discovery (docs/design/aibom.md): experimental, behind
//! `aegisq scan --ai`, outside the stability contract and UNREVIEWED.
//!
//! | Module | Reads | Finds |
//! |---|---|---|
//! | [`manifests`] | the manifests [`crate::deps`] parses | AI SDKs, cloud model SDKs, agent frameworks and vector database clients |
//! | [`credentials`] | every text file; `.env` files with [`credentials::parse_dotenv`] | AI provider keys by value pattern, and literals assigned to known AI key variables (provider, pattern and location only) |
//! | [`endpoint`] | string literals of source files and notebook code cells; configuration files | AI endpoint hosts (normalised to scheme, host and port) and model identifiers |
//! | [`mcp`] | MCP client configuration files | MCP servers through a field allow-list, and credentials passed inline in their `env` or `headers` |
//! | [`user_configs`] | only with [`crate::ScanOptions::ai_user_home`]: fixed per-user MCP client locations in the home directory, through [`mcp::scan_user`] | MCP servers and the credentials passed in their `env` or `headers`, reported under `~/` |
//! | [`callsite`] | code of Python, Java, Go, TypeScript/JavaScript, C# and Rust source files and notebook code cells | AI SDK and vector database client constructions, the SDK client's route (base URL) and the known AI environment variables the call reads (names only) |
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

const OTHER_FORMAT: &str = "names MCP servers in a format AegisQ does not read; they are not listed";

/// The AI assets of one file's text, by every AI rule that applies to it.
/// `file_name` is the last path component; `rel_path` is reported. `source`
/// says the file is source code (endpoint and model rules read its string
/// literals, from `analysis` when there is one); configuration files are
/// recognised by name. `lang` is the source language, for the call-site
/// rules. Warnings name the file and never carry its text; each says that
/// something in the file was not read or not reported, so the caller counts
/// a file with one as not analysed in full.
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
    let mcp_found = mcp::scan_file(file_name, rel_path, text, &mut w);
    if source {
        out.extend(endpoint::scan_source(rel_path, text, analysis, &mut w));
        if matches!(lang, Some(Lang::Python | Lang::Js)) && mcp::named_in_source(text) {
            w.push(OTHER_FORMAT.into());
        }
        if let Some(lang) = lang {
            let (calls, all) = callsite::scan(lang, rel_path, text, analysis);
            out.extend(calls);
            if !all {
                w.push(callsite::NOT_READ.into());
            }
        }
    } else if endpoint::is_config(file_name, ext.as_deref()) {
        // In an MCP client configuration, `env` and `headers` values may be
        // secrets: only URLs are read there (PR-ai-discovery-4), whether a
        // server was found in it or not (U5-F5).
        let bare_values = match &mcp_found {
            Some(f) => {
                if f.broken {
                    w.push("names servers and is not valid JSON; searched for URLs and credentials only".into());
                }
                f.bare_values
            }
            None => {
                let (named, as_key) = mcp::named_in_other_format(text);
                if as_key {
                    w.push(OTHER_FORMAT.into());
                }
                !named
            }
        };
        out.extend(endpoint::scan_config(rel_path, text, bare_values, &mut w));
        // The rest of a file that holds servers beside other settings.
        if let Some(rest) = mcp_found.as_ref().and_then(|f| f.rest.as_deref()) {
            let mut more = Vec::new();
            for a in endpoint::scan_config(rel_path, rest, true, &mut more) {
                if !out.contains(&a) {
                    out.push(a);
                }
            }
            more.retain(|m| !w.contains(m));
            w.extend(more);
        }
    } else if matches!(ext.as_deref(), Some("md" | "mdc" | "markdown")) && mcp::named_in_front_matter(text) {
        w.push(OTHER_FORMAT.into());
    }
    // The MCP reader gives only the inline credentials that the text rules
    // do not recognise, so none is there twice.
    for a in mcp_found.into_iter().flat_map(|f| f.assets) {
        if a.kind == AiKind::AiCredential {
            creds.push(a);
        } else {
            out.push(a);
        }
    }
    out.extend(creds);
    warnings.extend(w.into_iter().map(|m| format!("{rel_path}: {m}")));
    out
}

/// The endpoints, models and call sites of the code cells of a notebook,
/// joined to one text (`code`), at their lines in the notebook (`lines`:
/// for each line of `code`, the file's). What [`scan_text`] reads of the
/// file as written, its credentials, is not read again.
pub fn scan_notebook(
    rel_path: &str,
    lang: Lang,
    code: &str,
    analysis: Option<&ast::Analysis>,
    lines: &[usize],
    warnings: &mut Vec<String>,
) -> Vec<AiAsset> {
    let mut w = Vec::new();
    let mut out = endpoint::scan_source(rel_path, code, analysis, &mut w);
    let (calls, all) = callsite::scan(lang, rel_path, code, analysis);
    out.extend(calls);
    if !all {
        w.push(callsite::NOT_READ.into());
    }
    if matches!(lang, Lang::Python | Lang::Js) && mcp::named_in_source(code) {
        w.push(OTHER_FORMAT.into());
    }
    for a in &mut out {
        a.location.line = a.location.line.map(|l| lines.get(l.wrapping_sub(1)).copied().unwrap_or(l));
    }
    warnings.extend(w.into_iter().map(|m| format!("{rel_path}: {m}")));
    out
}

#[cfg(test)]
mod route_and_server_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn run(path: &str, text: &str) -> (Vec<AiAsset>, Vec<String>) {
        let mut w = Vec::new();
        let a = scan_text(path.rsplit('/').next().unwrap(), path, text, None, None, &mut w);
        (a, w)
    }

    /// U5-F5: `env`, header and argument values of an MCP configuration were
    /// read as model names and hosts when no server was found in it.
    #[test]
    fn u5_f5_no_value_of_an_mcp_configuration_is_a_model_or_a_host() {
        let body = r#""headers": {"X-Acct": "claude-zqxq8zt4lmw7"}, "args": ["--pw", "claude-zqxargs8zt4"], "env": {"ACCT": "zqxhostq8zt4.openai.azure.com"}"#;
        for (path, text) in [
            (".cursor/mcp.json", format!("\u{feff}{{\"mcpServers\": {{\"s\": {{{body}}}}}}}")),
            (".cursor/mcp.json", format!("{{\"mcpServers\": {{\"s\": {{{body}}}")),
            (".gemini/settings.json", format!("{{\"mcpServers\": {{\"s\": {{\"httpUrl\": \"https://h.example\", {body}}}}}}}")),
            ("tools.json", format!("{{\"mcpServers\": {{\"s\": {{\"port\": 1, {body}}}}}}}")),
            ("tools.json", format!("{{\"servers\": {{\"s\": {{{body}}}")),
            (
                ".codex/config.toml",
                "[mcp_servers.s]\ncommand = \"npx\"\nenv = { ACCT = \"claude-zqxq8zt4lmw7\", H = \"zqx.openai.azure.com\" }\n".to_string(),
            ),
            ("config.yaml", "mcpServers:\n  s:\n    env:\n      ACCT: claude-zqxq8zt4lmw7\n".to_string()),
        ] {
            let (a, w) = run(path, &text);
            let json = serde_json::to_string(&a).unwrap() + &w.join(" ");
            assert!(!json.contains("zqx"), "{path}: {json}");
            // Read, or said to be unread.
            assert!(!w.is_empty() || a.iter().any(|x| x.kind == AiKind::McpServer) || path == "tools.json", "{path}");
        }
        // Other configuration still gives its models and hosts.
        let (a, w) = run("config.json", r#"{"model": "gpt-4o", "servers": [{"url": "https://h.example"}]}"#);
        assert_eq!((a.len(), w.len()), (1, 0), "{a:?} {w:?}");
    }
}
