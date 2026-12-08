//! ELF and PE executables and libraries (workstream 07-02): dynamic library
//! dependencies (libcrypto, libssl, libgnutls, bcrypt.dll, ncrypt.dll,
//! crypt32.dll) and imported symbols, read with `object` from headers and
//! symbol tables only, as library-level findings whose usage is unknown; PEM
//! headers in read-only data, header only.
//!
//! Stub: handles nothing yet, so executables keep today's path.

use super::{ArtefactKind, Session};
use crate::ScanStats;

/// Whether an executable larger than the text size cap is read (see
/// [`super::ArtefactKind::reads_large_files`]).
pub(crate) const READS_LARGE_FILES: bool = false;

/// Scan an ELF or PE file (`kind` says which). `None`: not handled.
pub(crate) fn scan(
    _kind: ArtefactKind,
    _rel_path: &str,
    _bytes: &[u8],
    _stats: &mut ScanStats,
    _session: &mut Session,
) -> Option<super::Scanned> {
    None
}
