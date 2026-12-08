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
//! | `command` | the base name (`npx`, a path's last segment) | the rest of the path |
//! | `args` | for `npx`, `uvx` and `docker run` only: the package or image, when it is a plain name, and whether it is pinned | every other argument |
//! | `env` | variable names | every value |
//! | `url` | normalised: scheme, host, port ([`super::endpoint::normalise`]) | userinfo, path, query, fragment |
//! | `headers` | header names | every value |
//!
//! An `env` or `headers` value is read in memory only to classify it
//! ([`super::credentials::classify`]): a literal under a credential-like
//! name becomes an `ai-credential` asset at that location, value never
//! recorded. Values that match a value pattern, and known AI key variables,
//! are reported by the text rules of [`super::credentials`] instead.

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
pub const NOTE_DOCKER_UNPINNED: &str = "docker image without a tag or digest pin (supply-chain exposure)";
pub const NOTE_ENV_CREDENTIAL: &str = "a credential-like variable is set in env";
pub const NOTE_HEADER_CREDENTIAL: &str = "a credential-like header is set";
pub const NOTE_URL_DROPPED: &str = "the url did not normalise and is not recorded";
pub const NOTE_TRUNCATED: &str = "more arguments, env or headers entries than are read";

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
    /// The value matched a value pattern ([`credentials::value_pattern`]).
    patterned: bool,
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
                    let (class, patterned) = match value.as_deref() {
                        Some(v) => (credentials::classify(v), credentials::value_pattern(v).is_some()),
                        None => (ValueClass::Empty, false),
                    };
                    n.items.push(Named { name, class, patterned });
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

/// The base name of a command: its last path segment, without `.exe`,
/// `.cmd` or `.bat` for matching.
fn base_name(command: &str) -> String {
    let last = command.rsplit(['/', '\\']).next().unwrap_or(command);
    clean_field(last, 64)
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

/// `npx [flags] <package>[@version] …`: the package, and whether `-y` runs
/// it without a version pin.
fn npx(args: &[String]) -> Launch {
    let mut yes = false;
    let mut package = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-y" | "--yes" => yes = true,
            "-p" | "--package" => {
                if package.is_none() {
                    package = it.next().cloned();
                }
            }
            s if s.starts_with("--package=") => package = package.or(Some(s["--package=".len()..].to_string())),
            s if s.starts_with('-') => {}
            s => {
                package = package.or(Some(s.to_string()));
                break;
            }
        }
    }
    let Some(spec) = package.filter(|p| plausible_package(p)) else { return Launch::default() };
    // The version follows the last `@` that is not the scope's.
    let (name, version) = match spec[1..].rfind('@') {
        Some(i) => (spec[..i + 1].to_string(), Some(spec[i + 2..].to_string())),
        None => (spec.clone(), None),
    };
    let pinned = version.as_deref().is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit()));
    Launch {
        ecosystem: Some("npm"),
        package: Some(name),
        version: version.filter(|v| super::manifests::plausible_version(v)),
        pinned: Some(pinned),
        note: (yes && !pinned).then_some(NOTE_NPX_UNPINNED),
    }
}

/// `uvx [flags] [--from <spec>] <tool> …`: the package, pinned when it
/// carries `==version` or `@version`.
fn uvx(args: &[String]) -> Launch {
    let mut package = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--from" => package = it.next().cloned(),
            "--with" | "--python" | "-p" | "--index" | "--index-url" | "--extra-index-url" | "--with-requirements" => {
                it.next();
            }
            s if s.starts_with('-') => {}
            s => {
                package = package.or(Some(s.to_string()));
                break;
            }
        }
    }
    let Some(spec) = package.filter(|p| plausible_package(p)) else { return Launch::default() };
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

/// `docker run [flags] <image> …`: the image, pinned with a digest or a tag
/// other than `latest`.
fn docker(args: &[String]) -> Launch {
    const VALUE_FLAGS: &[&str] = &[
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
    ];
    if args.first().map(String::as_str) != Some("run") {
        return Launch::default();
    }
    let mut image = None;
    let mut it = args[1..].iter();
    while let Some(a) = it.next() {
        if VALUE_FLAGS.contains(&a.as_str()) {
            it.next();
        } else if !a.starts_with('-') {
            image = Some(a.clone());
            break;
        }
    }
    let Some(image) = image.filter(|i| plausible_package(i) && !i.contains('=')) else { return Launch::default() };
    let digest = image.contains("@sha256:");
    let last = image.rsplit('/').next().unwrap_or(&image);
    let tag = last.split_once(':').map(|(_, t)| t.to_string());
    let pinned = digest || tag.as_deref().is_some_and(|t| t != "latest");
    Launch {
        ecosystem: Some("docker"),
        package: Some(image),
        version: None,
        pinned: Some(pinned),
        note: (!pinned).then_some(NOTE_DOCKER_UNPINNED),
    }
}

/// What a server's command and arguments run.
pub fn launch(command: &str, args: &[String]) -> Launch {
    match program(&base_name(command)).to_ascii_lowercase().as_str() {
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
    if text.len() > MAX_FILE {
        warnings.push(format!("MCP configuration over {MAX_FILE} bytes; not read"));
        return Some(Vec::new());
    }
    let (clean, depth) = strip_jsonc(text);
    if depth > MAX_DEPTH {
        warnings.push(format!("MCP configuration nested deeper than {MAX_DEPTH}; not read"));
        return Some(Vec::new());
    }
    let root: Root = match serde_json::from_str(&clean) {
        Ok(r) => r,
        Err(e) => {
            if known {
                // serde_json's message names a line and column, never input text.
                warnings.push(format!("MCP configuration is not valid JSON (line {}, column {}); not read", e.line(), e.column()));
            }
            return Some(Vec::new());
        }
    };
    let truncated = root.mcp_servers.truncated || root.servers.truncated || root.mcp.servers.truncated;
    let groups = [("mcpServers", root.mcp_servers), ("servers", root.servers), ("servers", root.mcp.servers)];
    let mut out = Vec::new();
    for (key, servers) in groups {
        let base = find_key(text, key, 0).map_or(0, |(_, p)| p);
        for (name, s) in servers.items {
            let shaped = s.command.0.is_some() || s.url.0.is_some();
            if !s.is_object || (!known && !shaped) {
                continue;
            }
            let found = find_key(text, &name, base);
            out.extend(server_assets(rel_path, &name, &s, found, text, known));
        }
    }
    if truncated {
        warnings.push(format!("more than {MAX_SERVERS} MCP servers; the rest are not reported"));
    }
    Some(out)
}

fn server_assets(rel_path: &str, name: &str, s: &Server, found: Option<(usize, usize)>, text: &str, known: bool) -> Vec<AiAsset> {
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
        let l = launch(cmd, &s.args.items);
        a.command = (!base.is_empty()).then_some(base);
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
    // Known AI key variables and pattern matches are reported by the text
    // rules of `credentials` on the same line.
    for (items, id) in [(&s.env.items, INLINE_ENV_ID), (&s.headers.items, INLINE_HEADER_ID)] {
        for n in items {
            let inline = matches!(n.class, ValueClass::Literal | ValueClass::Placeholder)
                && credentials::credential_like_name(&n.name)
                && credentials::key_variable(&n.name).is_none()
                && !n.patterned;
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
        assert_eq!(launch("docker", &v(&["run", "--env", "A=B", "img:1.0"])).pinned, Some(true));
        assert_eq!(launch("docker", &v(&["run", "img@sha256:abc"])).pinned, Some(true));
        assert_eq!(launch("docker", &v(&["pull", "img"])), Launch::default());
        assert_eq!(launch("docker", &v(&["run", "-e"])), Launch::default());
        assert_eq!(launch("python", &v(&["-m", "srv"])), Launch::default());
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
}
