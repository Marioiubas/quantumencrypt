//! Opening a file found by path so that what is read is what was checked
//! (code review of 2026-12-14, AQ-08).
//!
//! A path checked with `lstat` and then opened by name can be swapped in
//! between by anyone who can write to the tree: for a symbolic link to a
//! file outside it or larger than the cap, or for a FIFO that blocks the
//! open forever. Here the file is opened first, without following a link
//! in its last component where asked and without blocking on a FIFO or a
//! device, and the type and size come from the open handle; the read goes
//! through that same handle and stops one byte past the cap.
//!
//! [`open_regular_at`] opens a file by name relative to an open directory
//! handle, for the scan's walk by handle ([`crate::walk`]), so a directory
//! on the way cannot be swapped for a link either. [`open_regular`], by
//! path, is for paths the user named.

use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::path::Path;

/// Open `path` for reading. With `follow` false a symbolic link as the last
/// component is refused, never followed. A FIFO or device does not block
/// the open, and anything but a regular file is refused.
pub(crate) fn open_regular(path: &Path, follow: bool) -> io::Result<(File, Metadata)> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut flags = libc::O_NONBLOCK;
        if !follow {
            flags |= libc::O_NOFOLLOW;
        }
        opts.custom_flags(flags);
    }
    #[cfg(not(unix))]
    let _ = follow;
    let file = opts.open(path).map_err(describe)?;
    regular(file)
}

/// Open the entry `name` of `dir` for reading, by the directory's handle: a
/// symbolic link is refused, never followed, a FIFO or device does not
/// block the open, and anything but a regular file is refused.
pub(crate) fn open_regular_at(dir: &cap_std::fs::Dir, name: &std::ffi::OsStr) -> io::Result<(File, Metadata)> {
    use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
    let mut opts = cap_std::fs::OpenOptions::new();
    opts.read(true).follow(FollowSymlinks::No);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = dir.open_with(name, &opts).map_err(describe)?;
    regular(file.into_std())
}

/// The error of an open that does not follow a link, worded for a
/// warning: a link met is "a symbolic link; not followed".
pub(crate) fn describe(e: io::Error) -> io::Error {
    #[cfg(unix)]
    if e.raw_os_error() == Some(libc::ELOOP) {
        return io::Error::new(io::ErrorKind::InvalidInput, "a symbolic link; not followed");
    }
    e
}

fn regular(file: File) -> io::Result<(File, Metadata)> {
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file; not read"));
    }
    Ok((file, meta))
}

/// Append the rest of `file` to `out`, at most `cap` bytes in all. `false`:
/// the file holds more than `cap` bytes, and `out` is not complete.
pub(crate) fn read_rest(file: &File, cap: u64, out: &mut Vec<u8>) -> io::Result<bool> {
    let left = cap.saturating_add(1).saturating_sub(out.len() as u64);
    file.take(left).read_to_end(out)?;
    Ok(out.len() as u64 <= cap)
}

/// The whole of a regular file of at most `cap` bytes, by [`open_regular`]
/// and one handle. `Ok(None)`: larger than `cap`.
pub(crate) fn read_regular(path: &Path, follow: bool, cap: u64) -> io::Result<Option<Vec<u8>>> {
    let (file, meta) = open_regular(path, follow)?;
    if meta.len() > cap {
        return Ok(None);
    }
    let mut out = Vec::new();
    Ok(read_rest(&file, cap, &mut out)?.then_some(out))
}

/// Whether the opened file is the one checked by path.
#[cfg(unix)]
pub(crate) fn same_file(checked: &std::fs::Metadata, opened: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    opened.is_file() && checked.dev() == opened.dev() && checked.ino() == opened.ino()
}

#[cfg(not(unix))]
pub(crate) fn same_file(checked: &std::fs::Metadata, opened: &std::fs::Metadata) -> bool {
    opened.is_file() && checked.len() == opened.len() && checked.modified().ok() == opened.modified().ok()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn mkfifo(path: &Path) {
        let ok = std::process::Command::new("mkfifo").arg(path).status().is_ok_and(|s| s.success());
        assert!(ok, "mkfifo failed");
    }

    /// The open must come back at once: without O_NONBLOCK it waits for a
    /// writer that never comes. Run in a thread so a regression fails the
    /// test instead of hanging the suite.
    #[test]
    fn a_fifo_is_refused_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("pipe");
        mkfifo(&fifo);
        let (tx, rx) = std::sync::mpsc::channel();
        let p = fifo.clone();
        std::thread::spawn(move || {
            let _ = tx.send(read_regular(&p, false, 1024).map(|_| ()));
        });
        let started = Instant::now();
        let got = rx.recv_timeout(Duration::from_secs(5));
        // Unblock a thread stuck in open, so it can end.
        if got.is_err() {
            let _ = std::fs::OpenOptions::new().write(true).open(&fifo);
        }
        let err = got.expect("opening a FIFO blocked").unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_link_is_followed_only_when_asked() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("target"), b"secret").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink("target", &link).unwrap();
        let err = read_regular(&link, false, 1024).unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        assert_eq!(read_regular(&link, true, 1024).unwrap().as_deref(), Some(&b"secret"[..]));
    }

    #[test]
    fn the_cap_is_checked_on_the_handle_and_the_read() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        std::fs::write(&p, [7u8; 100]).unwrap();
        assert!(read_regular(&p, false, 99).unwrap().is_none());
        assert_eq!(read_regular(&p, false, 100).unwrap().map(|b| b.len()), Some(100));
        // A file that grows after the size check is still cut at the cap.
        let (file, _) = open_regular(&p, false).unwrap();
        std::fs::OpenOptions::new().append(true).open(&p).and_then(|mut f| std::io::Write::write_all(&mut f, &[1u8; 50])).unwrap();
        let mut out = Vec::new();
        assert!(!read_rest(&file, 120, &mut out).unwrap());
        assert_eq!(out.len(), 121);
    }
}
