//! Per-user MCP client configurations (docs/PLAN_2.0.md W1-09):
//! experimental, behind `aegisq scan --ai --ai-user-configs`, UNREVIEWED.
//!
//! MCP clients keep their user-level server lists in the home directory,
//! outside any repository. This module reads them only when asked
//! ([`crate::ScanOptions::ai_user_home`]), and only at the fixed locations
//! of [`USER_CONFIGS`]: nothing else in the home directory is listed, opened
//! or searched for.
//!
//! **Where.** Each entry names a client, the operating systems it applies
//! to, and its path relative to the home directory. `checked` is the client
//! version the location was confirmed against; every entry is unconfirmed
//! for now (`None`): the locations are those the clients document, and no
//! client was run to check them. A client that moves its file is missed
//! silently, as a client this table does not list is.
//!
//! **What is kept.** Every file is read by [`super::mcp::scan_user`], the
//! allow-list parser of the scanned tree's MCP files with the same caps;
//! no other rule reads it. Files that hold much else besides MCP servers
//! (Claude Code's `~/.claude.json`, VS Code and Gemini CLI `settings.json`)
//! are parsed for their MCP keys only, every other field skipped unread.
//! The reported location is `~/` and the table's path: never the absolute
//! path, the home directory or the user name.
//!
//! **How a file is opened.** A path with a symbolic link on it below the
//! home directory is not followed: it is skipped with a warning. Only a
//! regular file is opened, and only when the opened file is the one that
//! was checked (same device and inode on Unix). A file over
//! [`super::mcp::MAX_FILE`] bytes, or one that cannot be read, gives a
//! warning that names the `~/` location and the error kind, never its text,
//! and the scan goes on. A missing file is not a warning. A location inside
//! the scanned tree is left to the tree scan, so nothing is reported twice.

use super::mcp;
use aegisq_core::AiAsset;
use std::io::Read;
use std::path::{Path, PathBuf};

/// An operating system, for the locations of [`USER_CONFIGS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Os {
    /// Linux and the other Unix-like systems that follow the XDG layout.
    Linux,
    MacOs,
    Windows,
}

impl Os {
    /// The system this binary was built for.
    pub fn current() -> Os {
        if cfg!(target_os = "macos") {
            Os::MacOs
        } else if cfg!(windows) {
            Os::Windows
        } else {
            Os::Linux
        }
    }
}

/// How a file is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// A file of MCP servers (`mcpServers` or `servers`).
    McpFile,
    /// A settings file that holds much else: read for `mcpServers`,
    /// `servers` and `mcp.servers` only.
    Settings,
    /// Claude Code's `~/.claude.json`: the top-level `mcpServers` and each
    /// project's `mcpServers` only.
    ClaudeCode,
}

/// One known per-user location.
#[derive(Debug)]
pub struct UserConfig {
    /// The client, for the documentation.
    pub client: &'static str,
    /// The systems on which the client uses this location.
    pub os: &'static [Os],
    /// The path below the home directory, `/`-separated.
    pub path: &'static str,
    pub layout: Layout,
    /// The client version the location was confirmed against; `None` is
    /// unconfirmed.
    pub checked: Option<&'static str>,
}

const ALL: &[Os] = &[Os::Linux, Os::MacOs, Os::Windows];
const LINUX: &[Os] = &[Os::Linux];
const MACOS: &[Os] = &[Os::MacOs];
const WINDOWS: &[Os] = &[Os::Windows];

/// The known per-user MCP client configurations. Every entry is
/// unconfirmed (see the module documentation).
pub const USER_CONFIGS: &[UserConfig] = &[
    UserConfig { client: "Claude Code", os: ALL, path: ".claude.json", layout: Layout::ClaudeCode, checked: None },
    UserConfig {
        client: "Claude Desktop",
        os: MACOS,
        path: "Library/Application Support/Claude/claude_desktop_config.json",
        layout: Layout::Settings,
        checked: None,
    },
    UserConfig {
        client: "Claude Desktop",
        os: WINDOWS,
        path: "AppData/Roaming/Claude/claude_desktop_config.json",
        layout: Layout::Settings,
        checked: None,
    },
    UserConfig {
        client: "Claude Desktop",
        os: LINUX,
        path: ".config/Claude/claude_desktop_config.json",
        layout: Layout::Settings,
        checked: None,
    },
    UserConfig { client: "Cursor", os: ALL, path: ".cursor/mcp.json", layout: Layout::McpFile, checked: None },
    UserConfig {
        client: "VS Code",
        os: MACOS,
        path: "Library/Application Support/Code/User/mcp.json",
        layout: Layout::McpFile,
        checked: None,
    },
    UserConfig { client: "VS Code", os: WINDOWS, path: "AppData/Roaming/Code/User/mcp.json", layout: Layout::McpFile, checked: None },
    UserConfig { client: "VS Code", os: LINUX, path: ".config/Code/User/mcp.json", layout: Layout::McpFile, checked: None },
    UserConfig {
        client: "VS Code (settings)",
        os: MACOS,
        path: "Library/Application Support/Code/User/settings.json",
        layout: Layout::Settings,
        checked: None,
    },
    UserConfig {
        client: "VS Code (settings)",
        os: WINDOWS,
        path: "AppData/Roaming/Code/User/settings.json",
        layout: Layout::Settings,
        checked: None,
    },
    UserConfig {
        client: "VS Code (settings)",
        os: LINUX,
        path: ".config/Code/User/settings.json",
        layout: Layout::Settings,
        checked: None,
    },
    UserConfig {
        client: "Cline (VS Code extension)",
        os: MACOS,
        path: "Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
        layout: Layout::McpFile,
        checked: None,
    },
    UserConfig {
        client: "Cline (VS Code extension)",
        os: WINDOWS,
        path: "AppData/Roaming/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
        layout: Layout::McpFile,
        checked: None,
    },
    UserConfig {
        client: "Cline (VS Code extension)",
        os: LINUX,
        path: ".config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
        layout: Layout::McpFile,
        checked: None,
    },
    UserConfig { client: "Windsurf", os: ALL, path: ".codeium/windsurf/mcp_config.json", layout: Layout::McpFile, checked: None },
    UserConfig { client: "Gemini CLI", os: ALL, path: ".gemini/settings.json", layout: Layout::Settings, checked: None },
    UserConfig { client: "Amazon Q Developer CLI", os: ALL, path: ".aws/amazonq/mcp.json", layout: Layout::McpFile, checked: None },
];

/// The reported location of a table path: `~/` and the path.
pub fn display(path: &str) -> String {
    format!("~/{path}")
}

/// Why a file was not read. Each message is fixed text or an error kind,
/// never a path or the file's text.
#[derive(Debug, PartialEq, Eq)]
enum Skip {
    /// Not there: no warning.
    Missing,
    /// Inside the scanned tree: the tree scan reads it; no warning.
    InTree,
    Warn(String),
}

/// The AI assets of the per-user MCP configurations of `os` under `home`,
/// and their warnings (each prefixed with its `~/` location). `home` must
/// be an absolute path; otherwise nothing is read and one warning says so.
/// A location inside `scan_root` (canonicalised) is skipped, the tree scan
/// having read it.
pub fn scan(home: &Path, os: Os, scan_root: Option<&Path>, warnings: &mut Vec<String>) -> Vec<AiAsset> {
    if !home.is_absolute() {
        warnings.push("--ai-user-configs: the home directory is not an absolute path; per-user MCP configurations not read".into());
        return Vec::new();
    }
    let root = scan_root.and_then(|r| std::fs::canonicalize(r).ok());
    let mut out = Vec::new();
    for c in USER_CONFIGS.iter().filter(|c| c.os.contains(&os)) {
        let shown = display(c.path);
        match read(home, c.path, root.as_deref()) {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                let mut w = Vec::new();
                out.extend(mcp::scan_user(&shown, &text, c.layout == Layout::ClaudeCode, &mut w));
                warnings.extend(w.into_iter().map(|m| format!("{shown}: {m}")));
            }
            Err(Skip::Missing | Skip::InTree) => {}
            Err(Skip::Warn(m)) => warnings.push(format!("{shown}: {m}")),
        }
    }
    out
}

/// The bytes of `home/rel`, by the rules of the module documentation.
fn read(home: &Path, rel: &str, scan_root: Option<&Path>) -> Result<Vec<u8>, Skip> {
    let kind = |e: std::io::Error| Skip::Warn(format!("could not be read ({:?}); not read", e.kind()));
    let mut path = home.to_path_buf();
    let mut meta = None;
    for part in rel.split('/') {
        path.push(part);
        match std::fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_symlink() => {
                // Only a link that leads to the file is worth a warning.
                let full: PathBuf = home.join(rel);
                return if full.exists() {
                    Err(Skip::Warn("a symbolic link on its path is not followed; not read".into()))
                } else {
                    Err(Skip::Missing)
                };
            }
            Ok(m) => meta = Some(m),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(Skip::Missing),
            Err(e) => return Err(kind(e)),
        }
    }
    let meta = meta.ok_or(Skip::Missing)?;
    if !meta.is_file() {
        return Err(Skip::Warn("not a regular file; not read".into()));
    }
    if let Some(root) = scan_root {
        if std::fs::canonicalize(&path).is_ok_and(|p| p.starts_with(root)) {
            return Err(Skip::InTree);
        }
    }
    if meta.len() > mcp::MAX_FILE as u64 {
        return Err(Skip::Warn(format!("over {} bytes; not read", mcp::MAX_FILE)));
    }
    let file = std::fs::File::open(&path).map_err(kind)?;
    let opened = file.metadata().map_err(kind)?;
    if !same_file(&meta, &opened) {
        return Err(Skip::Warn("changed while it was opened; not read".into()));
    }
    let mut bytes = Vec::new();
    file.take(mcp::MAX_FILE as u64 + 1).read_to_end(&mut bytes).map_err(kind)?;
    if bytes.len() > mcp::MAX_FILE {
        return Err(Skip::Warn(format!("over {} bytes; not read", mcp::MAX_FILE)));
    }
    Ok(bytes)
}

/// Whether the opened file is the one checked by path.
#[cfg(unix)]
fn same_file(checked: &std::fs::Metadata, opened: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    opened.is_file() && checked.dev() == opened.dev() && checked.ino() == opened.ino()
}

#[cfg(not(unix))]
fn same_file(checked: &std::fs::Metadata, opened: &std::fs::Metadata) -> bool {
    opened.is_file() && checked.len() == opened.len() && checked.modified().ok() == opened.modified().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegisq_core::AiKind;

    fn put(home: &Path, rel: &str, text: &str) {
        let p = home.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }

    const SERVER: &str = r#"{"mcpServers": {"s": {"command": "npx", "args": ["-y", "pkg@1.0.0"]}}}"#;

    #[test]
    fn table_is_well_formed() {
        for c in USER_CONFIGS {
            assert!(!c.path.starts_with('/') && !c.path.contains('\\') && !c.path.contains(".."), "{c:?}");
            assert!(!c.os.is_empty() && !c.client.is_empty(), "{c:?}");
            assert!(c.path.ends_with(".json"), "{c:?}");
        }
        // Each system has the clients the plan names.
        for os in [Os::Linux, Os::MacOs, Os::Windows] {
            let clients: Vec<&str> = USER_CONFIGS.iter().filter(|c| c.os.contains(&os)).map(|c| c.client).collect();
            for want in ["Cursor", "Claude Desktop", "Claude Code", "VS Code", "Windsurf", "Gemini CLI"] {
                assert!(clients.contains(&want), "{os:?} lacks {want}");
            }
        }
    }

    #[test]
    fn finds_known_locations_and_reports_them_under_tilde() {
        let home = tempfile::tempdir().unwrap();
        put(home.path(), ".cursor/mcp.json", SERVER);
        put(home.path(), "Library/Application Support/Claude/claude_desktop_config.json", SERVER);
        put(home.path(), ".config/Claude/claude_desktop_config.json", SERVER);
        // Not in the table: never read.
        put(home.path(), "notes/mcp.json", SERVER);
        let mut w = Vec::new();
        let a = scan(home.path(), Os::MacOs, None, &mut w);
        assert!(w.is_empty(), "{w:?}");
        let paths: Vec<&str> = a.iter().map(|x| x.location.path.as_str()).collect();
        assert_eq!(paths, ["~/Library/Application Support/Claude/claude_desktop_config.json", "~/.cursor/mcp.json"]);
        assert!(a.iter().all(|x| x.kind == AiKind::McpServer && x.package.as_deref() == Some("pkg")));
        let a = scan(home.path(), Os::Linux, None, &mut w);
        let paths: Vec<&str> = a.iter().map(|x| x.location.path.as_str()).collect();
        assert_eq!(paths, ["~/.config/Claude/claude_desktop_config.json", "~/.cursor/mcp.json"]);
    }

    #[test]
    fn nothing_there_is_no_warning() {
        let home = tempfile::tempdir().unwrap();
        let mut w = Vec::new();
        assert!(scan(home.path(), Os::Linux, None, &mut w).is_empty());
        assert!(w.is_empty(), "{w:?}");
        // A relative home is refused with one warning.
        assert!(scan(Path::new("relative/home"), Os::Linux, None, &mut w).is_empty());
        assert_eq!(w.len(), 1);
    }

    #[test]
    fn oversized_malformed_and_odd_files_warn_and_the_scan_goes_on() {
        let home = tempfile::tempdir().unwrap();
        put(home.path(), ".cursor/mcp.json", &format!("{{\"pad\": \"{}\"}}", "a".repeat(mcp::MAX_FILE)));
        put(home.path(), ".gemini/settings.json", "{\"mcpServers\": {\"s\": ZQXBROKEN");
        std::fs::create_dir_all(home.path().join(".codeium/windsurf/mcp_config.json")).unwrap();
        put(home.path(), ".claude.json", SERVER);
        let mut w = Vec::new();
        let a = scan(home.path(), Os::Linux, None, &mut w);
        assert_eq!(a.len(), 1, "{a:?}");
        assert_eq!(a[0].location.path, "~/.claude.json");
        assert_eq!(w.len(), 3, "{w:?}");
        assert!(w.iter().any(|m| m.starts_with("~/.cursor/mcp.json: over ")), "{w:?}");
        assert!(w.iter().any(|m| m.starts_with("~/.gemini/settings.json: MCP configuration is not valid JSON")), "{w:?}");
        assert!(w.iter().any(|m| m.starts_with("~/.codeium/windsurf/mcp_config.json: not a regular file")), "{w:?}");
        let home_str = home.path().to_string_lossy();
        assert!(w.iter().all(|m| !m.contains(home_str.as_ref()) && !m.contains("ZQX")), "{w:?}");
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_not_followed() {
        let home = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        put(elsewhere.path(), "mcp.json", SERVER);
        put(elsewhere.path(), "Code/User/mcp.json", SERVER);
        std::fs::create_dir_all(home.path().join(".cursor")).unwrap();
        std::os::unix::fs::symlink(elsewhere.path().join("mcp.json"), home.path().join(".cursor/mcp.json")).unwrap();
        // A linked directory on the way.
        std::os::unix::fs::symlink(elsewhere.path(), home.path().join(".config")).unwrap();
        // A link that leads nowhere is just missing.
        std::fs::create_dir_all(home.path().join(".gemini")).unwrap();
        std::os::unix::fs::symlink(elsewhere.path().join("absent.json"), home.path().join(".gemini/settings.json")).unwrap();
        let mut w = Vec::new();
        let a = scan(home.path(), Os::Linux, None, &mut w);
        assert!(a.is_empty(), "{a:?}");
        w.sort();
        assert_eq!(
            w,
            [
                "~/.config/Code/User/mcp.json: a symbolic link on its path is not followed; not read",
                "~/.cursor/mcp.json: a symbolic link on its path is not followed; not read",
            ]
        );
    }

    #[test]
    fn a_location_inside_the_scanned_tree_is_left_to_the_tree_scan() {
        let home = tempfile::tempdir().unwrap();
        put(home.path(), ".cursor/mcp.json", SERVER);
        put(home.path(), ".gemini/settings.json", SERVER);
        let mut w = Vec::new();
        assert!(scan(home.path(), Os::Linux, Some(home.path()), &mut w).is_empty());
        let a = scan(home.path(), Os::Linux, Some(&home.path().join(".gemini")), &mut w);
        assert_eq!(a.iter().map(|x| x.location.path.as_str()).collect::<Vec<_>>(), ["~/.cursor/mcp.json"]);
        assert!(w.is_empty(), "{w:?}");
    }

    #[test]
    fn unreadable_files_warn() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let home = tempfile::tempdir().unwrap();
            put(home.path(), ".cursor/mcp.json", SERVER);
            let p = home.path().join(".cursor/mcp.json");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
            // Root reads it anyway; the test means something only otherwise.
            if std::fs::read(&p).is_err() {
                let mut w = Vec::new();
                assert!(scan(home.path(), Os::Linux, None, &mut w).is_empty());
                assert_eq!(w, ["~/.cursor/mcp.json: could not be read (PermissionDenied); not read"]);
            }
        }
    }
}
