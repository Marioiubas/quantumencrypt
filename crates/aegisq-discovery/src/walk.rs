//! The scan's directory walk, by handle (code review of 2026-12-14, AQ-08).
//!
//! A walk by path lists a directory, then opens what it listed by name. If
//! someone who can write to the tree swaps a directory for a symbolic link
//! between the two, the walk follows the link out of the tree. Here every
//! directory is opened relative to its parent's open handle without
//! following a link ([`DirExt::open_dir_nofollow`]), and every file relative
//! to its directory's handle without following a link and without blocking
//! on a FIFO or a device ([`fsread::open_regular_at`]). A directory swapped
//! for a link is then refused with a warning, never followed, and what is
//! read is always below the directory the scan was given.
//!
//! The order is the one `walkdir` gave with `sort_by_file_name`: depth
//! first, each directory's entries sorted by name, a directory's contents
//! right after it. Every directory on the current path stays open, so a
//! tree deeper than the process may hold files open gets a warning for
//! what it cannot open, never a reopen by path.
//!
//! The scan root is named by the user and may itself be a link: it is
//! opened by path, following it, as before.

use crate::fsread;
use cap_fs_ext::DirExt;
use cap_std::fs::Dir;
use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// A regular file the walk found (or the root, when it is not a directory).
pub(crate) struct Found<'a> {
    /// The path it was found at: the root joined with the names walked.
    pub(crate) path: PathBuf,
    at: Option<(&'a Dir, &'a OsStr)>,
}

impl Found<'_> {
    /// Open the file for reading, through its directory's handle (or, for
    /// the root, by its path, following a link the user named).
    pub(crate) fn open(&self) -> io::Result<(File, Metadata)> {
        match self.at {
            Some((dir, name)) => fsread::open_regular_at(dir, name),
            None => fsread::open_regular(&self.path, true),
        }
    }
}

/// What the walk reports, in walk order.
pub(crate) enum Visit<'a> {
    File(Found<'a>),
    /// A directory that could not be listed or opened; the walk goes on.
    Error(String),
    /// A directory `descend` declined: it was not entered (DA-2).
    Pruned(PathBuf),
    /// A symbolic link, FIFO, socket or device: not followed and not read.
    Special,
}

struct Frame {
    dir: Rc<Dir>,
    path: PathBuf,
    /// The entries not visited yet, last first (so `pop` gives the next).
    rest: Vec<(OsString, Kind)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Dir,
    File,
    /// A link, FIFO, socket or device: not followed and not read.
    Other,
}

/// Walk `root`, calling `visit` with every regular file and every error.
/// `descend` says whether to enter a subdirectory, by name.
pub(crate) fn walk(root: &Path, descend: &dyn Fn(&OsStr) -> bool, visit: &mut dyn FnMut(Visit<'_>)) {
    let meta = match std::fs::metadata(root) {
        Ok(m) => m,
        Err(e) => return visit(Visit::Error(format!("{}: {e}", root.display()))),
    };
    if !meta.is_dir() {
        return visit(Visit::File(Found { path: root.to_path_buf(), at: None }));
    }
    let dir = match Dir::open_ambient_dir(root, cap_std::ambient_authority()) {
        Ok(d) => d,
        Err(e) => return visit(Visit::Error(format!("{}: {e}", root.display()))),
    };
    let mut stack = Vec::new();
    match frame(Rc::new(dir), root.to_path_buf()) {
        Ok(f) => stack.push(f),
        Err(e) => return visit(Visit::Error(format!("{}: {e}", root.display()))),
    }
    while let Some(top) = stack.last_mut() {
        let Some((name, kind)) = top.rest.pop() else {
            stack.pop();
            continue;
        };
        let path = top.path.join(&name);
        match kind {
            Kind::File => {
                let dir = Rc::clone(&top.dir);
                visit(Visit::File(Found { path, at: Some((&dir, &name)) }));
            }
            Kind::Dir if descend(&name) => {
                let opened = top.dir.open_dir_nofollow(&name).map_err(not_a_dir);
                match opened.and_then(|d| frame(Rc::new(d), path.clone())) {
                    Ok(f) => stack.push(f),
                    Err(e) => visit(Visit::Error(format!("{}: {e}", path.display()))),
                }
            }
            Kind::Dir => visit(Visit::Pruned(path)),
            Kind::Other => visit(Visit::Special),
        }
    }
}

/// The error of opening a listed directory without following a link,
/// worded for a warning. A directory swapped for a link (or a file) since
/// it was listed is "not a directory" (ENOTDIR) or a link (ELOOP).
fn not_a_dir(e: io::Error) -> io::Error {
    #[cfg(unix)]
    if matches!(e.raw_os_error(), Some(libc::ENOTDIR) | Some(libc::ELOOP)) {
        return io::Error::new(io::ErrorKind::InvalidInput, "no longer a directory (a link or a file since it was listed); not followed");
    }
    fsread::describe(e)
}

/// List `dir` (sorted by name), keeping its handle for what follows.
fn frame(dir: Rc<Dir>, path: PathBuf) -> io::Result<Frame> {
    let mut rest = Vec::new();
    for entry in dir.entries()? {
        let entry = entry?;
        let t = entry.file_type()?;
        let kind = if t.is_dir() {
            Kind::Dir
        } else if t.is_file() {
            Kind::File
        } else {
            Kind::Other
        };
        rest.push((entry.file_name(), kind));
    }
    rest.sort_by(|a, b| b.0.cmp(&a.0));
    Ok(Frame { dir, path, rest })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn names(root: &Path) -> Vec<String> {
        let mut out = Vec::new();
        walk(root, &|n| n != "skip", &mut |v| match v {
            Visit::File(f) => out.push(f.path.strip_prefix(root).unwrap().display().to_string()),
            Visit::Error(e) => out.push(format!("error {}", e.rsplit(": ").next().unwrap())),
            Visit::Pruned(p) => out.push(format!("pruned {}", p.strip_prefix(root).unwrap().display())),
            Visit::Special => out.push("special".into()),
        });
        out
    }

    #[test]
    fn the_order_is_depth_first_by_name_and_links_are_not_followed() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        for p in ["b/z", "b/a", "a", "c/d/e", "skip/x"] {
            std::fs::create_dir_all(r.join(p).parent().unwrap()).unwrap();
            std::fs::write(r.join(p), p).unwrap();
        }
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), "x").unwrap();
        symlink(outside.path(), r.join("ln-dir")).unwrap();
        symlink(outside.path().join("secret"), r.join("ln-file")).unwrap();
        assert_eq!(names(r), ["a", "b/a", "b/z", "c/d/e", "special", "special", "pruned skip"]);
    }

    /// AQ-08: a directory swapped for a link to somewhere else after its
    /// parent was listed is refused, never followed.
    #[test]
    fn aq_08_a_directory_swapped_for_a_link_mid_walk_is_not_followed() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        std::fs::write(r.join("0-first"), "x").unwrap();
        std::fs::create_dir(r.join("sub")).unwrap();
        std::fs::write(r.join("sub/inside"), "x").unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), "x").unwrap();
        let mut seen = Vec::new();
        walk(r, &|_| true, &mut |v| match v {
            Visit::File(f) => {
                // While the root's listing is in hand, swap `sub` for a link.
                if f.path.ends_with("0-first") {
                    std::fs::rename(r.join("sub"), r.join("moved")).unwrap();
                    symlink(outside.path(), r.join("sub")).unwrap();
                }
                seen.push(f.path.display().to_string());
            }
            Visit::Error(e) => seen.push(format!("error: {e}")),
            Visit::Pruned(_) | Visit::Special => {}
        });
        assert!(seen.iter().all(|s| !s.ends_with("secret")), "{seen:?}");
        assert!(seen.iter().any(|s| s.contains("error") && s.contains("not followed")), "{seen:?}");
    }

    #[test]
    fn a_file_swapped_for_a_link_or_a_fifo_is_not_read() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        std::fs::write(r.join("f"), "x").unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), "x").unwrap();
        let mut errors = Vec::new();
        walk(r, &|_| true, &mut |v| {
            if let Visit::File(f) = v {
                std::fs::remove_file(&f.path).unwrap();
                symlink(outside.path().join("secret"), &f.path).unwrap();
                errors.push(f.open().unwrap_err().to_string());
            }
        });
        assert_eq!(errors, ["a symbolic link; not followed"]);
    }
}
