//! Container images from local paths only (workstream 07-03): OCI image
//! layouts (directories or tarballs) and `docker save` tarballs. Manifests
//! are parsed with size caps; each layer tar (gzip through flate2) is walked
//! in memory, whiteouts are applied logically, and links are recorded but
//! never followed. There are no registry pulls: `aegisq scan` stays offline.
//!
//! Stub: handles nothing yet, so tar and gzip files keep today's path.

use super::{ArtefactKind, Session};
use crate::ScanStats;

/// Whether a tar or gzip file larger than the text size cap is read (see
/// [`super::ArtefactKind::reads_large_files`]).
pub(crate) const READS_LARGE_FILES: bool = false;

/// Scan a tar or gzip file (`kind` says which). `None`: not handled.
pub(crate) fn scan(
    _kind: ArtefactKind,
    _rel_path: &str,
    _bytes: &[u8],
    _stats: &mut ScanStats,
    _session: &mut Session,
) -> Option<super::Scanned> {
    None
}
