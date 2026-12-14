//! MCP server configuration (docs/design/aibom.md 2.5, AI-05):
//! experimental, behind `aegisq scan --ai`, UNREVIEWED.
//!
//! A file is read when its name is a known MCP client configuration
//! ([`KNOWN_FILES`]), or when it is a `.json` file whose text names an
//! `mcpServers` or `servers` key and whose members have a `command` or
//! `url` (by shape). JSON with comments and trailing commas (VS Code's
//! `mcp.json`) is accepted.
//!
//! **Bounded.** Files over [`MAX_FILE`] bytes or nested deeper than
//! [`MAX_DEPTH`] are skipped with a warning; at most [`MAX_SERVERS`]
//! servers, [`MAX_ARGS`] arguments and [`MAX_NAMES`] `env` or `headers`
//! names per server are read. Malformed JSON gives a warning, never a panic.
//!
//! **Typed visitor over an allow-list.** Only `type`/`transport`,
//! `command`, `args`, `env`, `url`/`serverUrl` and `headers` of each server
//! are read; every other field is skipped unread
//! ([`serde::de::IgnoredAny`]), as `kms/cli_json.rs` does. What is kept:
//!
//! | Field | Kept | Never kept |
//! |---|---|---|
//! | server name (the key) | control characters dropped, at most 64 characters | |
//! | `command` | the base name (`npx`, a path's last segment) when it is a plain program name (`[A-Za-z0-9._+-]`, at most 64) | the rest of the path; a command with embedded arguments or spaces entirely |
//! | `args` | for `npx`, `uvx` and `docker run` (`podman run`) only: the package or image, when it is a plain name, every flag before it is known to the launcher's flag table, and it matches no credential pattern; and whether it is pinned | every other argument; the package after an unknown flag |
//! | `env` | variable names | every value |
//! | `url` | normalised: scheme, host, port ([`super::endpoint::normalise`]) | userinfo, path, query, fragment |
//! | `headers` | header names | every value |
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
use aegisq_core::ai::clean_field;
use aegisq_core::{AiAsset, AiKind, Confidence, Location, McpTransport};
use serde::de::{Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use std::fmt;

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
/// Strings longer than this are dropped.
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

/// File names (lower case) of known MCP client configurations.
pub const KNOWN_FILES: &[&str] =
    &[".mcp.json", "mcp.json", "claude_desktop_config.json", "mcp_config.json", "mcp_settings.json", "cline_mcp_settings.json"];

/// Whether a file is read by this module: a known name, or a `.json` /
/// `.jsonc` file whose text names a servers key.
pub fn applies(file_name: &str, text: &str) -> Option<bool> {
    let n = file_name.to_ascii_lowercase();
    if KNOWN_FILES.contains(&n.as_str()) {
        return Some(true);
    }
    ((n.ends_with(".json") || n.ends_with(".jsonc")) && (text.contains("\"mcpServers\"") || text.contains("\"servers\""))).then_some(false)
}

/// Blank out `//` and `/* */` comments and trailing commas outside strings,
/// keeping every other byte (and every newline) where it was, and measure
/// the deepest nesting. Linear in the input.
pub fn strip_jsonc(text: &str) -> (String, usize) {
    let b = text.as_bytes();
    let mut out = b.to_vec();
    let (mut i, mut depth, mut max) = (0usize, 0usize, 0usize);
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
                while i < b.len() && b[i] != b'\n' {
                    out[i] = b' ';
                    i += 1;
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
    // Only ASCII bytes were replaced, by ASCII spaces: still UTF-8.
    (String::from_utf8(out).unwrap_or_default(), max)
}

/// A string field: kept when it is a string of at most [`MAX_STRING`]
/// bytes, anything else read and dropped.
#[derive(Default)]
struct Str(Option<String>);

impl<'de> Deserialize<'de> for Str {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Str;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("any value")
            }
            fn visit_str<E>(self, s: &str) -> Result<Str, E> {
                Ok(Str((s.len() <= MAX_STRING).then(|| s.to_string())))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Str, E> {
                Ok(Str(None))
            }
            fn visit_i64<E>(self, _: i64) -> Result<Str, E> {
                Ok(Str(None))
            }
            fn visit_u64<E>(self, _: u64) -> Result<Str, E> {
                Ok(Str(None))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Str, E> {
                Ok(Str(None))
            }
            fn visit_unit<E>(self) -> Result<Str, E> {
                Ok(Str(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Str, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Str(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Str, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(Str(None))
            }
        }
        d.deserialize_any(V)
    }
}

/// `args`: the first [`MAX_ARGS`] strings, the rest read and dropped.
#[derive(Default)]
struct Args {
    items: Vec<String>,
    truncated: bool,
}

impl<'de> Deserialize<'de> for Args {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Args;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a list of arguments")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Args, A::Error> {
                let mut a = Args::default();
                while let Some(s) = seq.next_element::<Str>()? {
                    if a.items.len() < MAX_ARGS {
                        a.items.push(s.0.unwrap_or_default());
                    } else {
                        a.truncated = true;
                    }
                }
                Ok(a)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Args, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(Args::default())
            }
            fn visit_str<E>(self, _: &str) -> Result<Args, E> {
                Ok(Args::default())
            }
            fn visit_bool<E>(self, _: bool) -> Result<Args, E> {
                Ok(Args::default())
            }
            fn visit_i64<E>(self, _: i64) -> Result<Args, E> {
                Ok(Args::default())
            }
            fn visit_u64<E>(self, _: u64) -> Result<Args, E> {
                Ok(Args::default())
            }
            fn visit_f64<E>(self, _: f64) -> Result<Args, E> {
                Ok(Args::default())
            }
            fn visit_unit<E>(self) -> Result<Args, E> {
                Ok(Args::default())
            }
        }
        d.deserialize_any(V)
    }
}

/// An `env` or `headers` entry: the name, and the class of its value. The
/// value itself is dropped inside the visitor.
struct Named {
    name: String,
    class: ValueClass,
    /// The value pattern the value matched ([`credentials::value_pattern`]).
    pattern: Option<&'static credentials::Pattern>,
}

/// `env` or `headers`: names and value classes of the first [`MAX_NAMES`]
/// entries.
#[derive(Default)]
struct Names {
    items: Vec<Named>,
    truncated: bool,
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
                while let Some((Str(name), Str(value))) = map.next_entry::<Str, Str>()? {
                    let Some(name) = name else { continue };
                    if n.items.len() >= MAX_NAMES {
                        n.truncated = true;
                        continue;
                    }
                    let (class, pattern) = match value.as_deref() {
                        Some(v) => (credentials::classify(v), credentials::value_pattern(v)),
                        None => (ValueClass::Empty, None),
                    };
                    n.items.push(Named { name, class, pattern });
                }
                Ok(n)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Names, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Names::default())
            }
            fn visit_str<E>(self, _: &str) -> Result<Names, E> {
                Ok(Names::default())
            }
            fn visit_bool<E>(self, _: bool) -> Result<Names, E> {
                Ok(Names::default())
            }
            fn visit_i64<E>(self, _: i64) -> Result<Names, E> {
                Ok(Names::default())
            }
            fn visit_u64<E>(self, _: u64) -> Result<Names, E> {
                Ok(Names::default())
            }
            fn visit_f64<E>(self, _: f64) -> Result<Names, E> {
                Ok(Names::default())
            }
            fn visit_unit<E>(self) -> Result<Names, E> {
                Ok(Names::default())
            }
        }
        d.deserialize_any(V)
    }
}

/// One server: the allow-listed fields only.
#[derive(Default)]
struct Server {
    is_object: bool,
    transport: Str,
    command: Str,
    args: Args,
    env: Names,
    url: Str,
    headers: Names,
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
                let mut s = Server { is_object: true, ..Server::default() };
                while let Some(Str(key)) = map.next_key::<Str>()? {
                    match key.as_deref() {
                        Some("type" | "transport") => s.transport = map.next_value()?,
                        Some("command") => s.command = map.next_value()?,
                        Some("args") => s.args = map.next_value()?,
                        Some("env") => s.env = map.next_value()?,
                        Some("url" | "serverUrl") => s.url = map.next_value()?,
                        Some("headers") => s.headers = map.next_value()?,
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(s)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Server, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Server::default())
            }
            fn visit_str<E>(self, _: &str) -> Result<Server, E> {
                Ok(Server::default())
            }
            fn visit_bool<E>(self, _: bool) -> Result<Server, E> {
                Ok(Server::default())
            }
            fn visit_i64<E>(self, _: i64) -> Result<Server, E> {
                Ok(Server::default())
            }
            fn visit_u64<E>(self, _: u64) -> Result<Server, E> {
                Ok(Server::default())
            }
            fn visit_f64<E>(self, _: f64) -> Result<Server, E> {
                Ok(Server::default())
            }
            fn visit_unit<E>(self) -> Result<Server, E> {
                Ok(Server::default())
            }
        }
        d.deserialize_any(V)
    }
}

/// A servers object: the first [`MAX_SERVERS`] entries in file order.
#[derive(Default)]
struct Servers {
    items: Vec<(String, Server)>,
    truncated: bool,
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
                while let Some(Str(name)) = map.next_key::<Str>()? {
                    if s.items.len() >= MAX_SERVERS {
                        s.truncated = true;
                        map.next_value::<IgnoredAny>()?;
                        continue;
                    }
                    let server: Server = map.next_value()?;
                    if let Some(name) = name {
                        s.items.push((name, server));
                    }
                }
                Ok(s)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Servers, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Servers::default())
            }
            fn visit_str<E>(self, _: &str) -> Result<Servers, E> {
                Ok(Servers::default())
            }
            fn visit_bool<E>(self, _: bool) -> Result<Servers, E> {
                Ok(Servers::default())
            }
            fn visit_i64<E>(self, _: i64) -> Result<Servers, E> {
                Ok(Servers::default())
            }
            fn visit_u64<E>(self, _: u64) -> Result<Servers, E> {
                Ok(Servers::default())
            }
            fn visit_f64<E>(self, _: f64) -> Result<Servers, E> {
                Ok(Servers::default())
            }
            fn visit_unit<E>(self) -> Result<Servers, E> {
                Ok(Servers::default())
            }
        }
        d.deserialize_any(V)
    }
}

/// `{"mcp": {"servers": …}}` (VS Code user settings).
#[derive(Default, Deserialize)]
struct Nested {
    #[serde(default)]
    servers: Servers,
}

/// The top level: `mcpServers`, `servers` or `mcp.servers`; everything
/// else skipped.
#[derive(Default, Deserialize)]
struct Root {
    #[serde(default, rename = "mcpServers")]
    mcp_servers: Servers,
    #[serde(default)]
    servers: Servers,
    #[serde(default)]
    mcp: Nested,
}

/// One entry of `projects` in Claude Code's `~/.claude.json`: its
/// `mcpServers` only; every other field is skipped unread. Any other JSON
/// type is an entry without servers.
#[derive(Default)]
struct Project {
    mcp_servers: Option<Servers>,
}

impl<'de> Deserialize<'de> for Project {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Project;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a project entry")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Project, A::Error> {
                let mut p = Project::default();
                while let Some(Str(key)) = map.next_key::<Str>()? {
                    if key.as_deref() == Some("mcpServers") && p.mcp_servers.is_none() {
                        p.mcp_servers = Some(map.next_value()?);
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(p)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Project, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Project::default())
            }
            fn visit_str<E>(self, _: &str) -> Result<Project, E> {
                Ok(Project::default())
            }
            fn visit_bool<E>(self, _: bool) -> Result<Project, E> {
                Ok(Project::default())
            }
            fn visit_i64<E>(self, _: i64) -> Result<Project, E> {
                Ok(Project::default())
            }
            fn visit_u64<E>(self, _: u64) -> Result<Project, E> {
                Ok(Project::default())
            }
            fn visit_f64<E>(self, _: f64) -> Result<Project, E> {
                Ok(Project::default())
            }
            fn visit_unit<E>(self) -> Result<Project, E> {
                Ok(Project::default())
            }
        }
        d.deserialize_any(V)
    }
}

/// `projects` of `~/.claude.json`: the servers of each project that has an
/// `mcpServers` key, in file order. The keys are the projects' absolute
/// paths, which name the user: they are skipped unread ([`IgnoredAny`]),
/// never kept.
#[derive(Default)]
struct Projects {
    servers: Vec<Servers>,
}

impl<'de> Deserialize<'de> for Projects {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Projects;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a map of projects")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Projects, A::Error> {
                let mut p = Projects::default();
                while map.next_key::<IgnoredAny>()?.is_some() {
                    let project: Project = map.next_value()?;
                    if let Some(s) = project.mcp_servers {
                        p.servers.push(s);
                    }
                }
                Ok(p)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Projects, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Projects::default())
            }
            fn visit_str<E>(self, _: &str) -> Result<Projects, E> {
                Ok(Projects::default())
            }
            fn visit_bool<E>(self, _: bool) -> Result<Projects, E> {
                Ok(Projects::default())
            }
            fn visit_i64<E>(self, _: i64) -> Result<Projects, E> {
                Ok(Projects::default())
            }
            fn visit_u64<E>(self, _: u64) -> Result<Projects, E> {
                Ok(Projects::default())
            }
            fn visit_f64<E>(self, _: f64) -> Result<Projects, E> {
                Ok(Projects::default())
            }
            fn visit_unit<E>(self) -> Result<Projects, E> {
                Ok(Projects::default())
            }
        }
        d.deserialize_any(V)
    }
}

/// The top level of Claude Code's `~/.claude.json`, which holds much else
/// besides MCP servers: the user-scope `mcpServers` and each project's
/// local-scope `mcpServers` under `projects`; every other field is skipped
/// unread.
#[derive(Default, Deserialize)]
struct ClaudeRoot {
    #[serde(default, rename = "mcpServers")]
    mcp_servers: Servers,
    #[serde(default)]
    projects: Projects,
}

/// Where the `mcpServers` keys of a Claude Code `~/.claude.json` start, by
/// byte offset into `clean` (comments already blanked): the top-level one
/// (depth 1), and those directly inside an entry of the top-level
/// `projects` object (depth 3), in file order. Linear in the input. Keys
/// are compared as written, so an escaped spelling only loses the line.
fn claude_bases(clean: &str) -> (Option<usize>, Vec<usize>) {
    let b = clean.as_bytes();
    let (mut i, mut depth) = (0usize, 0usize);
    let mut top_key: &str = "";
    let (mut top, mut projects) = (None, Vec::new());
    while i < b.len() {
        match b[i] {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth = depth.saturating_sub(1),
            b'"' => {
                let start = i;
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                let Some(key) = clean.get(start + 1..i.min(b.len())) else { break };
                let is_key = clean.get(i + 1..).is_some_and(|r| r.trim_start().starts_with(':'));
                if is_key && depth == 1 {
                    top_key = key;
                    if key == "mcpServers" && top.is_none() {
                        top = Some(start);
                    }
                } else if is_key && depth == 3 && top_key == "projects" && key == "mcpServers" {
                    projects.push(start);
                }
            }
            _ => {}
        }
        i += 1;
    }
    (top, projects)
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
        && credentials::value_pattern(last).is_none();
    plain.then(|| last.to_string())
}

fn program(base: &str) -> &str {
    let lower = base.len();
    for ext in [".exe", ".cmd", ".bat"] {
        if base.to_ascii_lowercase().ends_with(ext) {
            return &base[..lower - ext.len()];
        }
    }
    base
}

/// A package or image name that may be reported: at most 214 bytes of
/// letters, digits and `@ / . _ - : = + ~ ^ [ ] ,`.
fn plausible_package(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 214
        && !s.starts_with('-')
        && !s.contains("://")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '/' | '.' | '_' | '-' | ':' | '=' | '+' | '~' | '^' | '[' | ']' | ','))
}

/// What a server runs, from `command` and `args`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Launch {
    pub ecosystem: Option<&'static str>,
    pub package: Option<String>,
    pub version: Option<String>,
    pub pinned: Option<bool>,
    pub note: Option<&'static str>,
}

/// How a launcher's flags are read (PR-ai-discovery-2, PR-outputs-3). The
/// parse is an allow-list: a flag in none of these lists may take a value
/// that is then read as the package or image (`podman run --creds user:pass
/// img`, `npx --//host/:_authToken npm_… pkg`), so the walk gives up on it
/// and no package is recorded.
struct Flags {
    /// Flags whose value is the package (`npx -p`, `uvx --from`).
    package: &'static [&'static str],
    /// Flags that take the next argument (or `--flag=value`) as their value.
    value: &'static [&'static str],
    /// Flags that take no value.
    boolean: &'static [&'static str],
}

/// The result of walking a launcher's arguments up to the first positional.
enum Walk {
    /// The package (from a package flag, else the first positional), if
    /// any, and the boolean flags seen before it.
    Read { package: Option<String>, booleans: Vec<String> },
    /// A flag the tables do not know came first.
    Unknown,
}

fn walk(args: &[String], f: &Flags) -> Walk {
    let mut package: Option<String> = None;
    let mut booleans = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if !a.starts_with('-') {
            return Walk::Read { package: package.or_else(|| Some(a.clone())), booleans };
        }
        let (flag, inline) = match a.split_once('=') {
            Some((flag, v)) if a.starts_with("--") => (flag, Some(v)),
            _ => (a.as_str(), None),
        };
        if f.package.contains(&flag) {
            let v = match inline {
                Some(v) => Some(v.to_string()),
                None => it.next().cloned(),
            };
            package = package.or(v);
        } else if f.value.contains(&flag) {
            if inline.is_none() {
                it.next();
            }
        } else if f.boolean.contains(&flag) && inline.is_none() {
            booleans.push(flag.to_string());
        } else {
            return Walk::Unknown;
        }
    }
    Walk::Read { package, booleans }
}

/// The launch of a package that could not be read safely: an unknown flag
/// before it, or a value that matches a credential pattern.
fn dropped(ecosystem: &'static str) -> Launch {
    Launch { ecosystem: Some(ecosystem), note: Some(NOTE_PACKAGE_DROPPED), ..Launch::default() }
}

/// The package of a walk: `Err` with the dropped launch when it cannot be
/// read safely, `Ok(None)` when there is none worth reporting.
fn package_of(walk: Walk, ecosystem: &'static str) -> Result<Option<(String, Vec<String>)>, Launch> {
    let Walk::Read { package, booleans } = walk else { return Err(dropped(ecosystem)) };
    let Some(p) = package else { return Ok(None) };
    if credentials::value_pattern(&p).is_some() {
        return Err(dropped(ecosystem));
    }
    Ok(plausible_package(&p).then_some((p, booleans)))
}

const NPX: Flags = Flags {
    package: &["-p", "--package"],
    value: &["-c", "--call", "-w", "--workspace"],
    boolean: &[
        "-y",
        "--yes",
        "--no",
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
        "--bun",
    ],
};

/// `npx [flags] <package>[@version] …`: the package, and whether `-y` runs
/// it without a version pin.
fn npx(args: &[String]) -> Launch {
    let (spec, booleans) = match package_of(walk(args, &NPX), "npm") {
        Ok(Some(p)) => p,
        Ok(None) => return Launch::default(),
        Err(l) => return l,
    };
    let yes = booleans.iter().any(|b| b == "-y" || b == "--yes");
    // The version follows the last `@` that is not the scope's.
    let (name, version) = match spec[1..].rfind('@') {
        Some(i) => (spec[..i + 1].to_string(), Some(spec[i + 2..].to_string())),
        None => (spec.clone(), None),
    };
    let pinned = version.as_deref().is_some_and(full_semver);
    Launch {
        ecosystem: Some("npm"),
        package: Some(name),
        version: version.filter(|v| super::manifests::plausible_version(v)),
        pinned: Some(pinned),
        note: (yes && !pinned).then_some(NOTE_NPX_UNPINNED),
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
};

/// `uvx [flags] [--from <spec>] <tool> …`: the package, pinned when it
/// carries `==version` or `@version`.
fn uvx(args: &[String]) -> Launch {
    let spec = match package_of(walk(args, &UVX), "pypi") {
        Ok(Some((p, _))) => p,
        Ok(None) => return Launch::default(),
        Err(l) => return l,
    };
    let (name, version) = match spec.split_once("==").or_else(|| spec.split_once('@')) {
        Some((n, v)) => (n.to_string(), Some(v.to_string())),
        None => (spec.clone(), None),
    };
    let pinned = version.as_deref().is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit()));
    Launch {
        ecosystem: Some("pypi"),
        package: Some(name),
        version: version.filter(|v| super::manifests::plausible_version(v)),
        pinned: Some(pinned),
        note: (!pinned).then_some(NOTE_UVX_UNPINNED),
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
};

/// `docker run [flags] <image> …` (and `podman run`): the image, pinned only
/// by a `@sha256:` digest.
fn docker(args: &[String]) -> Launch {
    if args.first().map(String::as_str) != Some("run") {
        return Launch::default();
    }
    let image = match package_of(walk(&args[1..], &DOCKER_RUN), "docker") {
        Ok(Some((i, _))) if !i.contains('=') => i,
        Ok(_) => return Launch::default(),
        Err(l) => return l,
    };
    // A tag can be moved to another image; only a digest names one (AQ-14).
    let pinned = sha256_digest_ref(&image);
    Launch {
        ecosystem: Some("docker"),
        package: Some(image),
        version: None,
        pinned: Some(pinned),
        note: (!pinned).then_some(NOTE_DOCKER_UNPINNED),
    }
}

/// `MAJOR.MINOR.PATCH`, numbers without leading zeros, with an optional
/// `-prerelease` and `+build`: one exact npm version, not a range or a tag
/// that can move (AQ-14).
fn full_semver(v: &str) -> bool {
    let (core, rest) = match v.find(['-', '+']) {
        Some(i) => (&v[..i], &v[i..]),
        None => (v, ""),
    };
    let number = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && (n == "0" || !n.starts_with('0'));
    let parts: Vec<&str> = core.split('.').collect();
    let ident = |s: &str| !s.is_empty() && s.split('.').all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    let tail_ok = match rest.split_once('+') {
        Some((pre, build)) => (pre.is_empty() || pre.strip_prefix('-').is_some_and(ident)) && ident(build),
        None => rest.is_empty() || rest.strip_prefix('-').is_some_and(ident),
    };
    parts.len() == 3 && parts.iter().all(|p| number(p)) && tail_ok
}

/// An image reference that ends in `@sha256:` and exactly 64 lowercase hex
/// digits (AQ-14).
fn sha256_digest_ref(image: &str) -> bool {
    image.rsplit_once("@sha256:").is_some_and(|(name, hex)| {
        !name.is_empty() && hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// What a server's command and arguments run.
pub fn launch(command: &str, args: &[String]) -> Launch {
    let Some(base) = base_name(command) else { return Launch::default() };
    match program(&base).to_ascii_lowercase().as_str() {
        "npx" | "bunx" => npx(args),
        "uvx" => uvx(args),
        "docker" | "podman" => docker(args),
        _ => Launch::default(),
    }
}

/// The 1-based line of the first `"key"` (JSON-encoded) followed by `:` in
/// `text` at or after byte `from`, and its offset.
fn find_key(text: &str, key: &str, from: usize) -> Option<(usize, usize)> {
    let needle = serde_json::to_string(key).ok()?;
    let mut at = from;
    while let Some(i) = text.get(at..)?.find(&needle) {
        let pos = at + i;
        let after = text[pos + needle.len()..].trim_start();
        if after.starts_with(':') {
            return Some((text[..pos].matches('\n').count() + 1, pos));
        }
        at = pos + needle.len();
    }
    None
}

/// The assets of one MCP configuration file and its warnings. `None` when
/// the file is not one this module reads.
pub fn scan(file_name: &str, rel_path: &str, text: &str, warnings: &mut Vec<String>) -> Option<Vec<AiAsset>> {
    let known = applies(file_name, text)?;
    Some(scan_as(rel_path, text, Read::Tree { known }, warnings))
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
    scan_as(rel_path, text, Read::User { claude_code }, warnings)
}

/// How a file is read.
#[derive(Clone, Copy)]
enum Read {
    /// In the scanned tree; `known` by name.
    Tree { known: bool },
    /// A per-user configuration ([`scan_user`]).
    User { claude_code: bool },
}

fn scan_as(rel_path: &str, text: &str, how: Read, warnings: &mut Vec<String>) -> Vec<AiAsset> {
    let (known, user) = match how {
        Read::Tree { known } => (known, false),
        Read::User { .. } => (true, true),
    };
    if text.len() > MAX_FILE {
        warnings.push(format!("MCP configuration over {MAX_FILE} bytes; not read"));
        return Vec::new();
    }
    let (clean, depth) = strip_jsonc(text);
    if depth > MAX_DEPTH {
        warnings.push(format!("MCP configuration nested deeper than {MAX_DEPTH}; not read"));
        return Vec::new();
    }
    let invalid = |e: serde_json::Error, warnings: &mut Vec<String>| {
        if known {
            // serde_json's message names a line and column, never input text.
            warnings.push(format!("MCP configuration is not valid JSON (line {}, column {}); not read", e.line(), e.column()));
        }
    };
    // (where the group's key starts, its servers)
    let mut groups: Vec<(usize, Servers)> = Vec::new();
    if let Read::User { claude_code: true } = how {
        let root: ClaudeRoot = match serde_json::from_str(&clean) {
            Ok(r) => r,
            Err(e) => {
                invalid(e, warnings);
                return Vec::new();
            }
        };
        let (top, bases) = claude_bases(&clean);
        groups.push((top.unwrap_or(0), root.mcp_servers));
        for (k, servers) in root.projects.servers.into_iter().enumerate() {
            groups.push((bases.get(k).copied().unwrap_or(0), servers));
        }
    } else {
        let root: Root = match serde_json::from_str(&clean) {
            Ok(r) => r,
            Err(e) => {
                invalid(e, warnings);
                return Vec::new();
            }
        };
        for (key, servers) in [("mcpServers", root.mcp_servers), ("servers", root.servers), ("servers", root.mcp.servers)] {
            groups.push((find_key(text, key, 0).map_or(0, |(_, p)| p), servers));
        }
    }
    let mut out = Vec::new();
    let (mut count, mut truncated) = (0usize, false);
    for (base, servers) in groups {
        truncated |= servers.truncated;
        for (name, s) in servers.items {
            let shaped = s.command.0.is_some() || s.url.0.is_some();
            if !s.is_object || (!known && !shaped) {
                continue;
            }
            // The groups of one file share the cap (Claude Code's projects).
            if count >= MAX_SERVERS {
                truncated = true;
                break;
            }
            count += 1;
            let found = find_key(text, &name, base);
            out.extend(server_assets(rel_path, &name, &s, found, text, known, user));
        }
    }
    if truncated {
        warnings.push(format!("more than {MAX_SERVERS} MCP servers; the rest are not reported"));
    }
    out
}

fn server_assets(
    rel_path: &str,
    name: &str,
    s: &Server,
    found: Option<(usize, usize)>,
    text: &str,
    known: bool,
    user: bool,
) -> Vec<AiAsset> {
    let line = found.map(|(l, _)| l);
    let from = found.map_or(0, |(_, p)| p);
    let loc = |line: Option<usize>| Location { path: rel_path.into(), line };
    let mut a = AiAsset::new(AiKind::McpServer, name, loc(line), DETECTOR, if known { Confidence::High } else { Confidence::Medium });
    a.name = clean_field(name, 64);
    a.evidence = EVIDENCE.to_string();
    let mut notes: Vec<&'static str> = Vec::new();

    let endpoint = s.url.0.as_deref().map(|u| (u, endpoint::normalise(u)));
    if let Some((_, None)) = endpoint {
        notes.push(NOTE_URL_DROPPED);
    }
    let endpoint = endpoint.and_then(|(_, e)| e);
    let declared = s.transport.0.as_deref().map(str::to_ascii_lowercase);
    a.transport = Some(match declared.as_deref() {
        Some("stdio") => McpTransport::Stdio,
        Some("http" | "streamable-http" | "streamablehttp" | "streamable_http") => McpTransport::Http,
        Some("sse") => McpTransport::Sse,
        Some(_) => McpTransport::Unknown,
        None if s.command.0.is_some() => McpTransport::Stdio,
        None => McpTransport::Unknown,
    });
    if endpoint.as_ref().is_some_and(|e| e.scheme == "http" && !matches!(e.host.as_str(), "localhost" | "127.0.0.1" | "[::1]")) {
        notes.push(NOTE_PLAIN_HTTP);
    }
    a.endpoint = endpoint;

    if let Some(cmd) = s.command.0.as_deref() {
        let base = base_name(cmd);
        if base.is_none() {
            notes.push(NOTE_COMMAND_DROPPED);
        }
        let l = launch(cmd, &s.args.items);
        a.command = base;
        a.ecosystem = l.ecosystem.map(str::to_string);
        a.version = l.version.map(|v| clean_field(&v, 64));
        if let (Some(eco @ ("npm" | "pypi")), Some(p)) = (l.ecosystem, l.package.as_deref()) {
            a.purl = crate::deps::purl(eco, p, a.version.as_deref());
        }
        a.package = l.package.map(|p| clean_field(&p, 256));
        a.pinned = l.pinned;
        notes.extend(l.note);
    }
    a.env = s.env.items.iter().map(|n| clean_field(&n.name, 128)).collect();
    a.headers = s.headers.items.iter().map(|n| clean_field(&n.name, 128)).collect();
    if s.env.items.iter().any(|n| credentials::credential_like_name(&n.name)) {
        notes.push(NOTE_ENV_CREDENTIAL);
    }
    if s.headers.items.iter().any(|n| credentials::credential_like_name(&n.name)) {
        notes.push(NOTE_HEADER_CREDENTIAL);
    }
    if s.args.truncated || s.env.truncated || s.headers.truncated {
        notes.push(NOTE_TRUNCATED);
    }
    a.notes = notes.into_iter().map(str::to_string).collect();

    let mut out = vec![a];
    // Credentials passed inline: a literal under a credential-like name.
    // In the scanned tree, known AI key variables and pattern matches are
    // reported by the text rules of `credentials` on the same line; in a
    // per-user configuration, which no text rule reads, they are reported
    // here, value never recorded.
    for (items, id) in [(&s.env.items, INLINE_ENV_ID), (&s.headers.items, INLINE_HEADER_ID)] {
        for n in items {
            if user {
                let at = find_key(text, &n.name, from).map(|(l, _)| l).or(line);
                let placeholder = n.class == ValueClass::Placeholder;
                let by_text_rule = match (n.pattern, credentials::static_name(&n.name)) {
                    (Some(p), _) => Some(credentials::pattern_asset(p, rel_path, at.unwrap_or(1), placeholder)),
                    (None, Some((var, provider))) => credentials::variable_asset(var, provider, rel_path, at.unwrap_or(1), n.class),
                    (None, None) => None,
                };
                if let Some(mut c) = by_text_rule {
                    c.location.line = at;
                    out.push(c);
                    continue;
                }
            }
            let inline = matches!(n.class, ValueClass::Literal | ValueClass::Placeholder)
                && credentials::credential_like_name(&n.name)
                && credentials::key_variable(&n.name).is_none()
                && n.pattern.is_none();
            if !inline {
                continue;
            }
            let at = find_key(text, &n.name, from).map(|(l, _)| l).or(line);
            let confidence = if n.class == ValueClass::Placeholder { Confidence::Low } else { Confidence::Medium };
            let mut c = AiAsset::new(AiKind::AiCredential, id, loc(at), &format!("ai.credential.{id}"), confidence);
            c.evidence = INLINE_EVIDENCE.to_string();
            if n.class == ValueClass::Placeholder {
                c.notes.push(credentials::PLACEHOLDER_NOTE.to_string());
            }
            out.push(c);
        }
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
        // Wrong types are skipped, not errors.
        let (a, w) =
            run(".mcp.json", r#"{"mcpServers": {"s": {"command": 1, "args": "x", "env": [1], "url": {}, "headers": null}, "t": 5}}"#);
        assert!(w.is_empty());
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
        assert_eq!(launch("docker", &v(&["pull", "img"])), Launch::default());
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
        // The same file read as an ordinary MCP file sees the top level only.
        let (b, _) = user(CLAUDE_CODE, false);
        assert_eq!(b.iter().filter(|x| x.kind == AiKind::McpServer).count(), 1);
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
        // Wrong types anywhere are skipped, not errors.
        let (a, w) = user(r#"{"projects": {"a": 1, "b": [], "c": {"mcpServers": 5}, "d": null}, "mcpServers": "x"}"#, true);
        assert!(a.is_empty() && w.is_empty(), "{a:?} {w:?}");
        assert!(user(r#"{"projects": []}"#, true).0.is_empty());
        // The cap counts the servers of every project together.
        let projects: Vec<String> =
            (0..MAX_SERVERS + 3).map(|i| format!("\"/p{i}\": {{\"mcpServers\": {{\"s\": {{\"command\": \"x\"}}}}}}")).collect();
        let (a, w) = user(&format!("{{\"projects\": {{{}}}}}", projects.join(",")), true);
        assert_eq!(a.len(), MAX_SERVERS);
        assert_eq!(w.len(), 1, "{w:?}");
    }

    #[test]
    fn claude_bases_find_top_level_and_project_keys() {
        let t = r#"{"projects": {"/a": {"x": {"mcpServers": {}}, "mcpServers": {}}, "/b": {}}, "other": {"p": {"mcpServers": {}}}, "mcpServers": {}}"#;
        let (top, projects) = claude_bases(t);
        assert_eq!(top, t.rfind("\"mcpServers\""));
        assert_eq!(projects, [t.find("\"mcpServers\": {}}, \"/b").unwrap()]);
        assert_eq!(claude_bases("\"unterminated"), (None, vec![]));
    }
}
