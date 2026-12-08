//! JAR, WAR and EAR archives (workstream 07-01): class-file constant pools
//! (UTF8 and String constants only) through the algorithm taxonomy, text
//! members through the existing rules, nested archives up to the depth limit,
//! and key stores and PEM private keys by magic, OID prefix or header only.
//!
//! Stub: handles nothing yet, so zip files keep today's path.

use super::Session;
use crate::ScanStats;

/// Whether a zip larger than the text size cap is read (see
/// [`super::ArtefactKind::reads_large_files`]).
pub(crate) const READS_LARGE_FILES: bool = false;

/// Scan a zip archive. `None`: not handled.
pub(crate) fn scan(_rel_path: &str, _bytes: &[u8], _stats: &mut ScanStats, _session: &mut Session) -> Option<super::Scanned> {
    None
}
