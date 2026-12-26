//! Bounds for every artefact parser (THREAT_MODEL T31).
//!
//! Archives and image layers are read in memory, never extracted, so their
//! size is the attack: a 42.zip-style bomb, millions of tiny entries, archives
//! nested without end. [`Limits`] holds the caps; a [`Budget`] is charged as a
//! walker reads and answers [`LimitExceeded`] at the first cap reached, which
//! the walker reports as a warning before it stops reading that artefact.
//!
//! Counting conventions:
//! - decompressed bytes are charged across the whole scan (one [`Budget`] per
//!   `scan`), so many medium archives cannot add up to an unbounded read;
//! - entries are charged per top-level artefact, nested members included
//!   ([`Budget::start_artefact`] resets the count);
//! - depth counts the archives around a member: a member of a JAR on disk is
//!   at depth 1, a member of a JAR inside it at depth 2;
//! - the bytes charged for one top-level artefact, at every level, may not
//!   pass the ratio of its own size ([`Budget::start_artefact_of`]), or the
//!   ratios of nested archives would multiply: 100:1 three times is 1,000,000:1;
//! - the ratio is per member, decompressed bytes against the compressed size
//!   its archive declares, and is checked while inflating, so a member is
//!   abandoned as soon as it passes the ratio rather than after. A member of
//!   up to [`RATIO_FLOOR`] bytes is read whatever its ratio;
//! - each charge is a step of the clock that ends a file which takes minutes
//!   ([`aegisq_core::clock`]);
//! - text costs the rules far more time than its bytes cost the inflater, so
//!   the text of one top-level artefact has a budget of its own, in proportion
//!   to the artefact's size ([`Budget::charge_text`]). It is in bytes, never in
//!   time: a report must not depend on how fast the machine is;
//! - the tables of an executable may lead to one long name a million times, so
//!   the names read from those of one top-level artefact have a budget as well
//!   ([`Budget::charge_name`]);
//! - each member has the time of a file, and a thousand small ones that take a
//!   tenth of a second each stay below it, so all members of one top-level
//!   artefact share a time in proportion to its size ([`Budget::time_left`]).
//!   Those that are left when it is up are counted. It is far more than an
//!   ordinary archive takes, since only here a report depends on the machine.

use std::fmt;
use std::time::{Duration, Instant};

const MIB: u64 = 1024 * 1024;

/// The caps applied to archives, image layers and executables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Bytes decompressed across one scan, every archive and layer together.
    pub max_decompressed_bytes: u64,
    /// Entries read from one top-level artefact, nested archives included.
    pub max_entries: u64,
    /// Decompressed bytes per compressed byte of one member.
    pub max_ratio: u64,
    /// Archives nested around a member (a member of a JAR on disk is depth 1).
    pub max_depth: u32,
    /// A member passed to the text rules (source, configuration, PEM) is
    /// skipped above this size, like a file on disk.
    pub max_text_member_bytes: u64,
    /// An executable or archive on disk is read up to this size (the text
    /// cap does not apply to it); only headers, symbol tables and members are
    /// parsed, never the whole file as text.
    pub max_artefact_bytes: u64,
    /// Findings kept from one file, or from one archive or image with all
    /// its members. A finding costs far more memory than the bytes it comes
    /// from, so without a cap a few megabytes make gigabytes of report. Those
    /// past a cap are counted as not analysed.
    pub max_findings_per_artefact: usize,
    /// Findings kept in one scan.
    pub max_findings: usize,
    /// Bytes that the findings of one file, archive or image may take in a
    /// JSON report: their number alone does not bound them, as each names the
    /// member it is in. A small archive gets less ([`Budget::max_finding_bytes`]).
    pub max_finding_bytes_per_artefact: usize,
    /// As `max_finding_bytes_per_artefact`, for one scan.
    pub max_finding_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_decompressed_bytes: 512 * MIB,
            max_entries: 100_000,
            max_ratio: 100,
            max_depth: 3,
            max_text_member_bytes: 2 * MIB,
            max_artefact_bytes: 64 * MIB,
            max_findings_per_artefact: 50_000,
            max_findings: 200_000,
            max_finding_bytes_per_artefact: 32 * 1024 * 1024,
            max_finding_bytes: 96 * 1024 * 1024,
        }
    }
}

/// An artefact may be decompressed to this much whatever its size.
const ARTEFACT_FLOOR: u64 = MIB;
/// The findings of an artefact may take this much of a report whatever its
/// size, and this many bytes for each of its own.
const FINDING_FLOOR: u64 = 4 * MIB;
const FINDING_RATIO: u64 = 1000;
/// A gzip stream or a member of a zip may inflate to this much whatever its
/// ratio: the zero blocks that pad a small tar to 10 KiB alone pass 100:1, and
/// so do a few KiB of zeros or blank lines in a JAR.
pub(crate) const RATIO_FLOOR: u64 = 64 * 1024;
/// The text rules read this much of an artefact whatever its size, and this
/// many bytes for each of its own. Of 1,529 archives (JARs, crates, wheels, Go
/// modules, source releases) the one with the most text for its size held 21
/// bytes for each of its 463 KB, 10 MB in all; none came near the two together.
const TEXT_FLOOR: u64 = 16 * MIB;
const TEXT_RATIO: u64 = 16;
/// The names of libraries, symbols and versions read from the executables of an
/// artefact may take this much whatever its size, and this many bytes for each
/// of its own. In an ordinary file no byte is read more than a few times.
const NAME_FLOOR: u64 = 64 * MIB;
const NAME_RATIO: u64 = 64;
/// What reading a name is charged beside its bytes, for the entry that leads to
/// it: 200,000 short names are within [`NAME_FLOOR`].
const NAME_COST: u64 = 64;

/// The members of an artefact may be read for this long whatever its size, and
/// this much longer for each MiB of its own. Of 339 published crates the one
/// that took most for its size took 7 percent of that, 2.7 s for 1 MB.
const TIME_FLOOR: Duration = Duration::from_secs(10);
const TIME_PER_MIB: Duration = Duration::from_secs(30);

/// Which cap an artefact reached. Its `Display` text is the warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitExceeded {
    /// More than [`Limits::max_decompressed_bytes`] in this scan.
    DecompressedBytes { limit: u64 },
    /// More than [`Limits::max_ratio`] times the size of the top-level
    /// artefact, counted over all levels of archives in it.
    Artefact { limit: u64, size: u64 },
    /// More than [`Limits::max_entries`] in this artefact.
    Entries { limit: u64 },
    /// A member inflates past [`Limits::max_ratio`] times its compressed size.
    Ratio { limit: u64, compressed: u64 },
    /// A member nested deeper than [`Limits::max_depth`].
    Depth { limit: u32 },
    /// A member or file above its size cap.
    Size { limit: u64, size: u64 },
    /// More text than the rules read of an artefact of this size.
    Text { limit: u64, size: u64 },
}

impl fmt::Display for LimitExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            LimitExceeded::DecompressedBytes { limit } => {
                write!(f, "stopped: more than {limit} bytes decompressed in this scan")
            }
            LimitExceeded::Artefact { limit, size } => {
                write!(f, "stopped: more than {limit} bytes decompressed, over all levels, from an artefact of {size}")
            }
            LimitExceeded::Entries { limit } => write!(f, "stopped: more than {limit} entries in this artefact"),
            LimitExceeded::Ratio { limit, compressed } => {
                write!(f, "skipped a member: it inflates past {limit}:1 of its {compressed} compressed bytes")
            }
            LimitExceeded::Depth { limit } => write!(f, "skipped a member: archives nested more than {limit} deep"),
            LimitExceeded::Size { limit, size } => write!(f, "skipped: {size} bytes is over the {limit}-byte cap"),
            LimitExceeded::Text { limit, size } => {
                write!(f, "not analysed: more than {limit} bytes of text, over all levels, in an artefact of {size}")
            }
        }
    }
}

/// What has been read so far, charged against [`Limits`].
#[derive(Debug, Clone)]
pub struct Budget {
    limits: Limits,
    decompressed: u64,
    entries: u64,
    /// Of the top-level artefact: its size, if it is known, and what had been
    /// decompressed when it was started.
    size: Option<u64>,
    started_at: u64,
    /// The text of its members that went to the rules.
    text: u64,
    /// The names read from its executables.
    names: u64,
    /// When it was started, while its members are read.
    began: Option<Instant>,
    /// It has been said that its time was up.
    late: bool,
}

impl Budget {
    pub fn new(limits: Limits) -> Self {
        Budget { limits, decompressed: 0, entries: 0, size: None, started_at: 0, text: 0, names: 0, began: None, late: false }
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Bytes decompressed so far in this scan.
    pub fn decompressed(&self) -> u64 {
        self.decompressed
    }

    /// Start a top-level artefact: the entry count starts again; the
    /// decompressed-byte count does not.
    pub fn start_artefact(&mut self) {
        self.entries = 0;
        self.size = None;
        self.text = 0;
        self.names = 0;
        self.end_artefact();
    }

    /// [`Self::start_artefact`] for one of `size` bytes, which bounds what may
    /// be decompressed from it, and what its findings may take.
    pub fn start_artefact_of(&mut self, size: u64) {
        self.entries = 0;
        self.size = Some(size);
        self.started_at = self.decompressed;
        self.text = 0;
        self.names = 0;
        (self.began, self.late) = (Some(Instant::now()), false);
    }

    /// What is read next is no member of the artefact.
    pub fn end_artefact(&mut self) {
        (self.began, self.late) = (None, false);
    }

    /// How long the members of the artefact may still be read. `None`: no
    /// artefact is read.
    pub fn time_left(&self) -> Option<Duration> {
        let (began, size) = (self.began?, self.size?);
        let all = TIME_FLOOR + TIME_PER_MIB.mul_f64(size as f64 / MIB as f64);
        #[cfg(test)]
        let all = crate::faults::artefact_time().unwrap_or(all);
        Some(all.saturating_sub(began.elapsed()))
    }

    /// Whether a member is the first that is left because the time was up.
    pub fn first_late(&mut self) -> bool {
        !std::mem::replace(&mut self.late, true)
    }

    /// The artefact is this much larger: one more file of an image layout.
    pub fn grow_artefact(&mut self, size: u64) {
        self.size = self.size.map(|n| n.saturating_add(size));
    }

    /// How many bytes may still be charged, and the cap that stops there.
    pub fn remaining(&self) -> (u64, LimitExceeded) {
        let scan = self.limits.max_decompressed_bytes.saturating_sub(self.decompressed);
        let whole = (scan, LimitExceeded::DecompressedBytes { limit: self.limits.max_decompressed_bytes });
        let Some(size) = self.size else { return whole };
        let limit = size.saturating_mul(self.limits.max_ratio).max(ARTEFACT_FLOOR);
        let left = limit.saturating_sub(self.decompressed - self.started_at);
        if left < scan {
            (left, LimitExceeded::Artefact { limit, size })
        } else {
            whole
        }
    }

    /// How many bytes the findings of the artefact may take in a report.
    pub fn max_finding_bytes(&self) -> usize {
        let of_size = self.size.map_or(u64::MAX, |size| size.saturating_mul(FINDING_RATIO).max(FINDING_FLOOR));
        self.limits.max_finding_bytes_per_artefact.min(usize::try_from(of_size).unwrap_or(usize::MAX))
    }

    /// Charge one entry (a member of any archive, at any depth).
    pub fn charge_entry(&mut self) -> Result<(), LimitExceeded> {
        aegisq_core::clock::tick();
        if self.entries >= self.limits.max_entries {
            return Err(LimitExceeded::Entries { limit: self.limits.max_entries });
        }
        self.entries += 1;
        Ok(())
    }

    /// Charge `n` decompressed bytes. Nothing is charged when the cap would
    /// be passed, so the caller stops with the budget at or under the cap.
    pub fn charge_bytes(&mut self, n: u64) -> Result<(), LimitExceeded> {
        aegisq_core::clock::tick();
        let (left, limit) = self.remaining();
        if n > left {
            return Err(limit);
        }
        self.decompressed += n;
        Ok(())
    }

    /// Charge `n` bytes of a member's text that the rules are to read. When the
    /// budget would be passed nothing is charged, so that a smaller member may
    /// still be read.
    pub fn charge_text(&mut self, n: u64) -> Result<(), LimitExceeded> {
        let Some(size) = self.size else { return Ok(()) };
        let limit = size.saturating_mul(TEXT_RATIO).saturating_add(TEXT_FLOOR);
        if n > limit.saturating_sub(self.text) {
            return Err(LimitExceeded::Text { limit, size });
        }
        self.text += n;
        Ok(())
    }

    /// How many bytes of names may still be read.
    pub fn names_left(&self) -> u64 {
        let limit = self.size.unwrap_or(0).saturating_mul(NAME_RATIO).saturating_add(NAME_FLOOR);
        limit.saturating_sub(self.names)
    }

    /// Charge a name of `n` bytes that an entry of a table leads to. `false`:
    /// that was more than was left, and nothing is left now.
    pub fn charge_name(&mut self, n: usize) -> bool {
        aegisq_core::clock::tick();
        let (left, cost) = (self.names_left(), (n as u64).saturating_add(NAME_COST));
        self.names = self.names.saturating_add(cost.min(left));
        cost <= left
    }

    /// Check a member's ratio after `decompressed` of its bytes have been
    /// inflated from a member whose archive declares `compressed` bytes. The
    /// first [`RATIO_FLOOR`] bytes pass whatever it declares.
    pub fn check_ratio(&self, compressed: u64, decompressed: u64) -> Result<(), LimitExceeded> {
        if decompressed > compressed.saturating_mul(self.limits.max_ratio).max(RATIO_FLOOR) {
            return Err(LimitExceeded::Ratio { limit: self.limits.max_ratio, compressed });
        }
        Ok(())
    }

    /// Check that a member at `depth` (see the module notes) may be read.
    pub fn check_depth(&self, depth: u32) -> Result<(), LimitExceeded> {
        if depth > self.limits.max_depth {
            return Err(LimitExceeded::Depth { limit: self.limits.max_depth });
        }
        Ok(())
    }

    /// Check a member's size before it is passed to the text rules.
    pub fn check_text_member(&self, size: u64) -> Result<(), LimitExceeded> {
        if size > self.limits.max_text_member_bytes {
            return Err(LimitExceeded::Size { limit: self.limits.max_text_member_bytes, size });
        }
        Ok(())
    }

    /// Check an artefact file's size before it is read from disk.
    pub fn check_artefact(&self, size: u64) -> Result<(), LimitExceeded> {
        if size > self.limits.max_artefact_bytes {
            return Err(LimitExceeded::Size { limit: self.limits.max_artefact_bytes, size });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_members_of_an_artefact_share_a_time_in_proportion_to_its_size() {
        let mut b = Budget::new(Limits::default());
        assert_eq!(b.time_left(), None);
        for (size, seconds) in [(0, 10), (MIB, 40), (64 * MIB, 1930)] {
            b.start_artefact_of(size);
            let left = b.time_left().unwrap().as_secs_f64();
            assert!(left <= seconds as f64 && left > seconds as f64 - 5.0, "{size}: {left}");
        }
        // An image grows with each file of its layout.
        b.start_artefact_of(0);
        b.grow_artefact(MIB);
        assert!(b.time_left().unwrap() > Duration::from_secs(30));
        assert!(b.first_late() && !b.first_late());
        b.end_artefact();
        assert_eq!(b.time_left(), None);
        b.start_artefact_of(0);
        assert!(b.first_late());
    }

    #[test]
    fn defaults_are_the_planned_caps() {
        let l = Limits::default();
        assert_eq!(l.max_decompressed_bytes, 512 * 1024 * 1024);
        assert_eq!(l.max_entries, 100_000);
        assert_eq!(l.max_ratio, 100);
        assert_eq!(l.max_depth, 3);
        assert_eq!(l.max_text_member_bytes, 2 * 1024 * 1024);
        assert_eq!(l.max_artefact_bytes, 64 * 1024 * 1024);
        assert_eq!(l.max_findings_per_artefact, 50_000);
        assert_eq!(l.max_findings, 200_000);
        assert_eq!(l.max_finding_bytes_per_artefact, 32 * 1024 * 1024);
        assert_eq!(l.max_finding_bytes, 96 * 1024 * 1024);
    }

    #[test]
    fn entries_stop_at_the_cap_and_restart_per_artefact() {
        let mut b = Budget::new(Limits { max_entries: 3, ..Limits::default() });
        for _ in 0..3 {
            b.charge_entry().unwrap();
        }
        assert_eq!(b.charge_entry(), Err(LimitExceeded::Entries { limit: 3 }));
        b.start_artefact();
        assert!(b.charge_entry().is_ok());
    }

    #[test]
    fn decompressed_bytes_are_capped_across_the_scan() {
        let mut b = Budget::new(Limits { max_decompressed_bytes: 100, ..Limits::default() });
        b.charge_bytes(60).unwrap();
        b.start_artefact();
        b.charge_bytes(40).unwrap();
        assert_eq!(b.decompressed(), 100);
        assert_eq!(b.charge_bytes(1), Err(LimitExceeded::DecompressedBytes { limit: 100 }));
        assert_eq!(b.decompressed(), 100, "a refused charge is not counted");
        assert!(b.charge_bytes(u64::MAX).is_err(), "no overflow");
        assert!(b.charge_bytes(0).is_ok());
    }

    #[test]
    fn an_artefact_is_decompressed_in_proportion_to_its_own_size() {
        let mut b = Budget::new(Limits::default());
        b.start_artefact_of(MIB / 10);
        let limit = MIB / 10 * 100;
        b.charge_bytes(limit - 1).unwrap();
        assert_eq!(b.charge_bytes(2), Err(LimitExceeded::Artefact { limit, size: MIB / 10 }));
        b.charge_bytes(1).unwrap();
        // The next one starts again, and a tiny one gets 1 MiB.
        b.start_artefact_of(10);
        b.charge_bytes(MIB).unwrap();
        assert!(b.charge_bytes(1).is_err());
        assert_eq!(b.max_finding_bytes(), 4 * 1024 * 1024);
        b.grow_artefact(MIB);
        assert!(b.charge_bytes(MIB).is_ok());
        assert_eq!(b.max_finding_bytes(), 32 * 1024 * 1024);
    }

    #[test]
    fn ratio_is_checked_against_the_declared_compressed_size() {
        let b = Budget::new(Limits::default());
        assert!(b.check_ratio(1000, 100_000).is_ok());
        assert_eq!(b.check_ratio(1000, 100_001), Err(LimitExceeded::Ratio { limit: 100, compressed: 1000 }));
        // A few KiB of zeros are no bomb, whatever they were compressed to.
        assert!(b.check_ratio(10, RATIO_FLOOR).is_ok());
        assert_eq!(b.check_ratio(10, RATIO_FLOOR + 1), Err(LimitExceeded::Ratio { limit: 100, compressed: 10 }));
        assert!(b.check_ratio(0, 0).is_ok());
        assert!(b.check_ratio(0, RATIO_FLOOR + 1).is_err(), "a member that declares no compressed bytes");
        assert!(b.check_ratio(u64::MAX, u64::MAX).is_ok(), "no overflow");
    }

    #[test]
    fn the_text_of_an_artefact_is_read_in_proportion_to_its_size() {
        let mut b = Budget::new(Limits::default());
        b.charge_text(u64::MAX).unwrap();
        b.start_artefact_of(MIB);
        b.charge_text(31 * MIB).unwrap();
        assert_eq!(b.charge_text(2 * MIB), Err(LimitExceeded::Text { limit: 32 * MIB, size: MIB }));
        b.charge_text(MIB).unwrap();
        assert!(b.charge_text(1).is_err());
        b.grow_artefact(MIB);
        b.charge_text(16 * MIB).unwrap();
        b.start_artefact_of(10);
        b.charge_text(16 * MIB).unwrap();
        assert!(b.charge_text(u64::MAX).is_err(), "no overflow");
    }

    #[test]
    fn the_names_in_the_tables_of_an_artefact_have_a_budget() {
        let mut b = Budget::new(Limits::default());
        b.start_artefact_of(MIB);
        assert!((0..200_000).all(|_| b.charge_name(300)), "as many as are read of one file");
        assert!(b.charge_name(32 << 20));
        assert!(!b.charge_name(64 << 20));
        assert_eq!(b.names_left(), 0);
        assert!(!b.charge_name(0), "what is over stays over");
        b.start_artefact_of(10);
        assert!(!b.charge_name(usize::MAX), "no overflow");
        b.start_artefact();
        assert!(b.charge_name(1));
    }

    #[test]
    fn depth_and_sizes_stop_past_their_caps() {
        let b = Budget::new(Limits::default());
        assert!(b.check_depth(3).is_ok());
        assert_eq!(b.check_depth(4), Err(LimitExceeded::Depth { limit: 3 }));
        assert!(b.check_text_member(2 * 1024 * 1024).is_ok());
        assert!(b.check_text_member(2 * 1024 * 1024 + 1).is_err());
        assert!(b.check_artefact(64 * 1024 * 1024).is_ok());
        assert!(b.check_artefact(64 * 1024 * 1024 + 1).is_err());
    }

    #[test]
    fn warnings_name_the_cap() {
        let all = [
            LimitExceeded::DecompressedBytes { limit: 5 },
            LimitExceeded::Artefact { limit: 5, size: 7 },
            LimitExceeded::Entries { limit: 5 },
            LimitExceeded::Ratio { limit: 5, compressed: 7 },
            LimitExceeded::Depth { limit: 5 },
            LimitExceeded::Size { limit: 5, size: 9 },
        ];
        for e in all {
            let text = e.to_string();
            assert!(text.contains('5'), "{text}");
            assert!(text.starts_with("stopped") || text.starts_with("skipped"), "{text}");
        }
    }
}
