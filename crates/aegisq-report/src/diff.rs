//! Compare two AegisQ scans.
//!
//! `aegisq diff before.json after.json` matches findings by what their
//! fingerprint is made of (see [`aegisq_core::fingerprint`]): path, detector,
//! asset, algorithm and usage, and the number among equal ones, but not the
//! line number. The fingerprint itself is a short name for that, and a file
//! name can be chosen so that two findings share one; so equal fingerprints
//! alone never match two findings. The result is evidence of migration
//! progress: what was resolved, what is new, and what changed priority.
//!
//! Either side may also be a CycloneDX CBOM ([`crate::cbom_in`]). AegisQ's
//! own CBOMs carry each finding's fingerprint and everything of its identity
//! but the detector and the number, so there both the fingerprint and all
//! the rest must agree; other tools' CBOMs are matched best effort, and the
//! diff says so.
//!
//! Two limits are worth stating in every report. "Resolved" means *no longer
//! detected by static analysis*, not proven removed from production. And a
//! renamed file shows up as one resolved and one new finding.

use crate::cbom::{assumptions_digest, evidence_digest};
use crate::cbom_in::{self, weak_versions_of, CbomError};
use crate::json_in::json_error;
use crate::{Summary, SCHEMA_VERSION};
use aegisq_core::algorithm::{curve_alone, ecdsa};
use aegisq_core::recognised::{named, recognised};
use aegisq_core::untrusted::{markdown_code, markdown_text, safe_text, terminal_document, MAX_MESSAGE};
use aegisq_core::{AiAsset, AiKind, AiRoute, Algorithm, AssetKind, Family, KeyMaterialKind, Primitive, QuantumStatus};
use aegisq_policy::beside::{as_in_a_name, beside, key_size, leaves_size_open, sized, sized_by, without_group};
use aegisq_policy::{assign_fingerprints, worst_status, AssessedFinding, Document, EvidenceCoverage, PolicyOrigin, Priority};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write;

/// The parts of an AegisQ JSON report that a diff needs.
///
/// Reading is lenient: a report without `schema_version` was written before
/// AegisQ 0.4 and is read as schema 1. A report with any other major version
/// is refused, because its fields may have been renamed or removed.
///
/// A snapshot can also come from a CycloneDX 1.6 CBOM ([`crate::cbom_in`]);
/// [`Snapshot::from_bytes`] tells the two apart by content.
#[derive(Debug, Clone, Deserialize)]
pub struct Snapshot {
    #[serde(default)]
    pub schema_version: Option<String>,
    pub subject: String,
    pub generated: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub assumptions: serde_json::Value,
    /// Whether the scan was complete, when the report says so: not for a
    /// report from before 1.1 or another tool's CBOM.
    #[serde(default)]
    pub coverage: Option<EvidenceCoverage>,
    #[serde(default)]
    pub policy_source: Option<String>,
    /// Where the scan's `aegisq.toml` came from. `None`: no file, or a
    /// report that does not say.
    #[serde(default, deserialize_with = "policy_origin")]
    pub policy_origin: Option<PolicyOrigin>,
    pub findings: Vec<AssessedFinding>,
    /// The report's `ai_assets` (`aegisq scan --ai`; experimental,
    /// UNREVIEWED): `None` when AI discovery did not run, and for a CBOM.
    #[serde(default)]
    pub ai_assets: Option<AiAssets>,
    /// What the snapshot was read from.
    #[serde(skip)]
    pub format: InputFormat,
    /// The findings' identities are best effort: a CBOM without AegisQ's
    /// per-occurrence identity, matched by component and location.
    #[serde(skip)]
    pub best_effort: bool,
    /// Things the reader left out or had to assume, for the diff's warnings.
    #[serde(skip)]
    pub notes: Vec<String>,
    /// What only a CBOM needs; empty for a native report.
    #[serde(skip)]
    pub from_cbom: FromCbom,
}

/// What a CBOM says in another way than a native report.
#[derive(Debug, Clone, Default)]
pub struct FromCbom {
    /// For each of the snapshot's findings, in order, the digest of its
    /// evidence, as far as the CBOM has it.
    pub evidence: Vec<Option<String>>,
    /// For each of the snapshot's findings, in order, its component.
    pub components: Vec<OfComponent>,
    /// The components the CBOM has without saying where they are.
    pub unplaced: BTreeSet<[u8; 32]>,
    /// The subject in the snapshot is not the one in the CBOM: characters
    /// were replaced, or it was cut.
    pub subject_altered: bool,
    /// The digest of all assumptions of the scan; `assumptions` has a part.
    pub assumptions_sha256: Option<String>,
}

/// The component that a finding of a CBOM is from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfComponent {
    /// The digest of its `bom-ref`, or of its name.
    pub id: [u8; 32],
    /// `id` is of the `bom-ref`, which only one component has. A name says
    /// nothing about which of several components of that name it is.
    pub by_ref: bool,
    /// The CBOM says where the finding is.
    pub placed: bool,
    /// For a finding read best effort, the digest of all that was read of it
    /// but for its place.
    pub content: Option<[u8; 32]>,
}

/// An origin a later version may add is one this one cannot vouch for.
fn policy_origin<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<PolicyOrigin>, D::Error> {
    Ok(Option::<String>::deserialize(d)?.as_deref().and_then(PolicyOrigin::parse))
}

/// The `ai_assets` of a report, as far as this AegisQ can read them. An
/// asset that does not parse (of a kind added by a later version, say) is
/// counted in `unreadable` and left out, so a newer report is still read;
/// the diff says how many were left out.
///
/// A value that is not an array at all is kept as `malformed` rather than
/// refused here, so a build that ignores `ai_assets` reads every report a
/// 1.0 binary reads; [`AiAssets::check`] refuses it where it is used.
#[derive(Debug, Clone, Default)]
pub struct AiAssets {
    pub assets: Vec<AiAsset>,
    pub unreadable: usize,
    pub malformed: bool,
}

impl AiAssets {
    /// An error when `ai_assets` is not an array.
    pub fn check(&self) -> Result<(), String> {
        match self.malformed {
            true => Err("its ai_assets is not an array of AI assets".into()),
            false => Ok(()),
        }
    }
}

impl<'de> Deserialize<'de> for AiAssets {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut out = AiAssets::default();
        let serde_json::Value::Array(raw) = serde_json::Value::deserialize(d)? else {
            out.malformed = true;
            return Ok(out);
        };
        for v in raw {
            match serde_json::from_value::<AiAsset>(v) {
                Ok(a) => out.assets.push(a),
                Err(_) => out.unreadable += 1,
            }
        }
        Ok(out)
    }
}

/// The input formats a [`Snapshot`] is read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InputFormat {
    /// AegisQ's native JSON report.
    #[default]
    AegisqJson,
    /// A CycloneDX 1.6 CBOM, from AegisQ or another tool.
    Cbom,
}

/// Why a report or CBOM could not be read.
#[derive(Debug)]
pub enum SnapshotError {
    /// Not JSON, or not an AegisQ report of a supported schema_version.
    Json(serde_json::Error),
    /// A CBOM that cannot be read.
    Cbom(CbomError),
}

impl std::fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SnapshotError::Json(e) => write!(f, "not an AegisQ JSON report or a CycloneDX CBOM: {}", json_error(e)),
            SnapshotError::Cbom(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SnapshotError {}

/// The error for a report of another major version. It does not repeat the
/// version, which is a text of the report.
pub(crate) const UNSUPPORTED_SCHEMA: &str = "unsupported schema_version: this AegisQ reads schema_version \"1\" and reports without one";

impl Snapshot {
    /// Parse an AegisQ JSON report. Fingerprints are always recomputed, so
    /// reports from any version of the tool compare consistently.
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        let mut snap: Snapshot = serde_json::from_str(s)?;
        if snap.schema_version.as_deref().is_some_and(|v| v != SCHEMA_VERSION) {
            return Err(serde::de::Error::custom(UNSUPPORTED_SCHEMA));
        }
        assign_fingerprints(&mut snap.findings);
        if let Some(ai) = &mut snap.ai_assets {
            aegisq_core::ai::assign_fingerprints(&mut ai.assets);
        }
        snap.settle();
        Ok(snap)
    }

    /// No scan suppresses a private key or an AI credential. A report in
    /// which one is suppressed was changed, and it counts as active (T12).
    pub(crate) fn settle(&mut self) {
        let mut keys = 0;
        for f in &mut self.findings {
            let private = matches!(f.finding.asset, AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, .. });
            if private && f.finding.suppressed.take().is_some() {
                keys += 1;
            }
        }
        if keys > 0 {
            self.notes.push(format!(
                "{keys} private-key finding(s) are marked as suppressed. AegisQ suppresses no private key, so the report was changed; \
                 they count as active."
            ));
        }
        for a in self.ai_assets.iter_mut().flat_map(|a| &mut a.assets).filter(|a| !a.is_suppressible()) {
            a.suppressed = None;
        }
    }

    /// Parse an AegisQ JSON report or a CycloneDX CBOM, whichever `bytes` is
    /// by [`Document::of`]: a CBOM is read by [`crate::cbom_in::read`] with
    /// its size cap, anything else by [`Snapshot::from_json`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SnapshotError> {
        if Document::of(bytes).map_err(SnapshotError::Json)? == Document::Cbom {
            return cbom_in::read(bytes).map_err(SnapshotError::Cbom);
        }
        let text = std::str::from_utf8(bytes).map_err(|e| SnapshotError::Json(serde::de::Error::custom(e)))?;
        Snapshot::from_json(text).map_err(SnapshotError::Json)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Change {
    /// Present now, absent before.
    New,
    /// Present in both, at a more urgent priority now, or at the same one
    /// with a worse quantum status.
    Worsened,
    /// Suppressed before, active now.
    Unsuppressed,
    /// Newly suppressed with `aegisq:ignore`, whether or not it existed before.
    Suppressed,
    /// Present in both, at a less urgent priority now, or at the same one
    /// with a better quantum status.
    Improved,
    /// Present before, no longer detected.
    Resolved,
    /// Present in both at the same priority and status.
    Unchanged,
}

impl Change {
    pub fn label(self) -> &'static str {
        match self {
            Change::New => "new",
            Change::Worsened => "worsened",
            Change::Unsuppressed => "unsuppressed",
            Change::Suppressed => "suppressed",
            Change::Improved => "improved",
            Change::Resolved => "resolved",
            Change::Unchanged => "unchanged",
        }
    }

    /// Changes that make the estate worse and can gate CI.
    pub fn is_regression(self) -> bool {
        matches!(self, Change::New | Change::Worsened | Change::Unsuppressed)
    }
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Entry {
    pub change: Change,
    pub fingerprint: String,
    pub asset: String,
    /// Location in the newer scan, or in the older one for resolved findings.
    pub location: String,
    pub status: String,
    /// The quantum status in the older scan, when it was another one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_before: Option<String>,
    pub priority_before: Option<Priority>,
    pub priority_after: Option<Priority>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppression_reason: Option<String>,
    /// For an unchanged finding: its evidence, or in the CBOM of another tool
    /// what it says of the asset, is not what it was in the older scan. It may be another use of the same algorithm in the same file
    /// that took the place of the old one.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub other_evidence: bool,
}

impl Entry {
    /// The priority that matters for this change: the current one, or the
    /// former one for resolved findings.
    pub fn priority(&self) -> Priority {
        self.priority_after.or(self.priority_before).unwrap_or(Priority::Info)
    }
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Side {
    pub subject: String,
    pub generated: String,
    /// Whether the scan analysed everything in its declared scope. Absent
    /// when the report does not say. What is missing from an incomplete one
    /// proves nothing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub coverage_complete: Option<bool>,
    pub summary: Summary,
}

#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct Diff {
    #[schemars(extend("const" = "aegisq"))]
    pub tool: &'static str,
    /// [`SCHEMA_VERSION`].
    #[schemars(description = "Major version of the format: \"1\". Adding a field keeps it; renaming or removing one raises it.")]
    #[schemars(extend("const" = "1"))]
    pub schema_version: &'static str,
    /// Version of AegisQ that wrote the diff.
    pub version: &'static str,
    pub before: Side,
    pub after: Side,
    pub counts: BTreeMap<String, usize>,
    pub entries: Vec<Entry>,
    /// How many of the unchanged findings have `other_evidence`; absent when
    /// none has.
    #[serde(skip_serializing_if = "is_zero")]
    pub unchanged_other_evidence: usize,
    pub warnings: Vec<String>,
    /// At least one side is a CBOM without AegisQ's per-occurrence identity,
    /// so findings were matched by component and location, best effort.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub best_effort: bool,
    /// What the earlier scan covered and the later one, by what it declares,
    /// did not; one line each. What is missing from the later scan may be
    /// there: `--fail-on-new` fails as on an incomplete scan.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scope_reduced: Vec<String>,
    /// Who signed the two inputs (`--require-signed`; experimental,
    /// UNREVIEWED). Described by its own schema ([`DiffSignedFields`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(skip)]
    pub signed: Option<SignedPair>,
    /// The AI assets' changes (experimental, UNREVIEWED): present only when
    /// at least one report carries `ai_assets`. Described by its own schema
    /// ([`DiffAiFields`]), not the published diff schema.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(skip)]
    pub ai: Option<AiDiff>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// The AI field of a diff, for its own schema
/// (`schemas/experimental/aegisq-diff-ai.v1.schema.json`), kept out of the
/// published diff schema while AI discovery is experimental.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DiffAiFields {
    pub ai: AiDiff,
}

/// The `signed` field of a diff, for its own schema
/// (`schemas/experimental/aegisq-diff-signed.v1.schema.json`), kept out of
/// the published diff schema while signing is experimental.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DiffSignedFields {
    pub signed: SignedPair,
}

/// What `aegisq diff --require-signed` checked, and what it did not.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct SignedPair {
    /// Always `UNREVIEWED`.
    #[schemars(extend("const" = "UNREVIEWED"))]
    pub review: &'static str,
    pub before: SignedInput,
    pub after: SignedInput,
    /// The flags that accepted what would have been refused, each with what
    /// it accepted.
    pub exceptions: Vec<String>,
    /// What the signatures and the checks do not show.
    pub limits: Vec<String>,
}

/// One signed input of a diff.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct SignedInput {
    /// The principal, as the user named it.
    pub signer: String,
    pub key_type: String,
    /// OpenSSH's `SHA256:` fingerprint of the key.
    pub key_fingerprint: String,
    /// The SHA-256 of the bytes that were signed and compared.
    pub sha256: String,
    /// When the signer says that the scan was made; absent when the input
    /// has no time in RFC 3339 form. Nothing vouches for it but the signer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_time: Option<String>,
}

/// How an AI asset changed between two scans.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum AiChange {
    /// Present now, absent before.
    New,
    /// Present in both, with a different route, endpoint, transport or pin.
    Changed,
    /// Suppressed before, active now.
    Unsuppressed,
    /// Newly suppressed with `aegisq:ignore`, whether or not it existed before.
    Suppressed,
    /// Present before, no longer detected.
    Resolved,
    /// Present in both, the same.
    Unchanged,
}

impl AiChange {
    pub const ALL: [AiChange; 6] =
        [AiChange::New, AiChange::Changed, AiChange::Unsuppressed, AiChange::Suppressed, AiChange::Resolved, AiChange::Unchanged];

    pub fn label(self) -> &'static str {
        match self {
            AiChange::New => "new",
            AiChange::Changed => "changed",
            AiChange::Unsuppressed => "unsuppressed",
            AiChange::Suppressed => "suppressed",
            AiChange::Resolved => "resolved",
            AiChange::Unchanged => "unchanged",
        }
    }
}

/// An attribute of an AI asset that a diff compares (its identity aside).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum AiField {
    /// Where an SDK client sends its requests.
    Route,
    /// The normalised endpoint (scheme, host and port).
    Endpoint,
    /// An MCP server's transport.
    Transport,
    /// Whether an MCP server's package or image is pinned.
    Pinned,
}

impl AiField {
    pub fn label(self) -> &'static str {
        match self {
            AiField::Route => "route",
            AiField::Endpoint => "endpoint",
            AiField::Transport => "transport",
            AiField::Pinned => "pinned",
        }
    }
}

/// One AI asset's change. Only fields a report already carries are copied:
/// no evidence and no notes.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AiEntry {
    pub change: AiChange,
    pub fingerprint: String,
    pub kind: AiKind,
    /// The kind and the name.
    pub asset: String,
    /// Location in the newer scan, or in the older one for resolved assets.
    pub location: String,
    /// For `changed` (and a suppression change that came with one): what changed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub changed: Vec<AiField>,
    /// SDK clients: the route in the older scan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_before: Option<AiRoute>,
    /// SDK clients: the route in the newer scan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_after: Option<AiRoute>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suppression_reason: Option<String>,
}

/// The AI assets' changes between two scans (experimental, UNREVIEWED).
/// They never count towards `--fail-on-new`.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct AiDiff {
    /// AI assets per change; every change is listed, zero included.
    pub counts: BTreeMap<String, usize>,
    pub entries: Vec<AiEntry>,
}

impl AiDiff {
    pub fn count(&self, c: AiChange) -> usize {
        self.counts.get(c.label()).copied().unwrap_or(0)
    }
}

fn route_label(r: AiRoute) -> &'static str {
    match r {
        AiRoute::DefaultProvider => "default-provider",
        AiRoute::Gateway => "gateway",
        AiRoute::OtherHost => "other-host",
        AiRoute::Unresolved => "unresolved",
        AiRoute::Provider => "provider",
    }
}

fn changed_fields(b: &AiAsset, a: &AiAsset) -> Vec<AiField> {
    let mut out = Vec::new();
    if b.route != a.route {
        out.push(AiField::Route);
    }
    if b.endpoint != a.endpoint {
        out.push(AiField::Endpoint);
    }
    if b.transport != a.transport {
        out.push(AiField::Transport);
    }
    if b.pinned != a.pinned {
        out.push(AiField::Pinned);
    }
    out
}

fn ai_entry(change: AiChange, a: &AiAsset, before: Option<&AiAsset>, after: Option<&AiAsset>, changed: Vec<AiField>) -> AiEntry {
    AiEntry {
        change,
        fingerprint: a.fingerprint.clone(),
        kind: a.kind,
        asset: a.display_name(),
        location: a.location.to_string(),
        changed,
        route_before: before.and_then(|b| b.route),
        route_after: after.and_then(|x| x.route),
        suppression_reason: a.suppressed.clone(),
    }
}

/// Compare the AI assets of two snapshots. `None` when
/// neither carries `ai_assets`. Warnings say when only one scan ran AI
/// discovery and when assets could not be read.
fn ai_diff(before: &Snapshot, after: &Snapshot, include_unchanged: bool, warnings: &mut Vec<String>) -> Option<AiDiff> {
    if before.ai_assets.is_none() && after.ai_assets.is_none() {
        return None;
    }
    match (&before.ai_assets, &after.ai_assets) {
        (None, Some(_)) => {
            warnings.push("Only the later scan ran AI discovery (aegisq scan --ai), so every AI asset is shown as new.".into())
        }
        (Some(_), None) => {
            warnings.push("Only the earlier scan ran AI discovery (aegisq scan --ai), so every AI asset is shown as resolved.".into())
        }
        _ => {}
    }
    for (side, snap) in [("earlier", before), ("later", after)] {
        let n = snap.ai_assets.as_ref().map_or(0, |a| a.unreadable);
        if n > 0 {
            let (s, verb) = if n == 1 { ("", "was") } else { ("s", "were") };
            warnings.push(format!(
                "{n} AI asset{s} in the {side} report could not be read by this AegisQ (written by a later version?) and {verb} left out of the AI comparison."
            ));
        }
    }
    // By the whole identity and the number, as findings: see `Pairs`.
    fn assets(s: &Snapshot) -> BTreeMap<(String, usize), &AiAsset> {
        let mut seen: HashMap<String, usize> = HashMap::new();
        let numbered = |a| {
            let key = AiAsset::identity_key(a);
            let n = seen.entry(key.clone()).or_default();
            *n += 1;
            ((key, *n), a)
        };
        s.ai_assets.iter().flat_map(|a| &a.assets).map(numbered).collect()
    }
    let (old, new) = (assets(before), assets(after));
    let mut counts: BTreeMap<String, usize> = AiChange::ALL.iter().map(|c| (c.label().to_string(), 0)).collect();
    let mut entries = Vec::new();
    for (id, a) in &new {
        let e = match old.get(id) {
            None if a.is_active() => ai_entry(AiChange::New, a, None, Some(a), Vec::new()),
            None => ai_entry(AiChange::Suppressed, a, None, Some(a), Vec::new()),
            Some(b) => {
                let changed = changed_fields(b, a);
                let change = match (b.is_active(), a.is_active()) {
                    (true, false) => AiChange::Suppressed,
                    (false, true) => AiChange::Unsuppressed,
                    (false, false) => continue,
                    (true, true) if changed.is_empty() => AiChange::Unchanged,
                    (true, true) => AiChange::Changed,
                };
                ai_entry(change, a, Some(b), Some(a), changed)
            }
        };
        *counts.entry(e.change.label().into()).or_default() += 1;
        if e.change != AiChange::Unchanged || include_unchanged {
            entries.push(e);
        }
    }
    for (id, b) in &old {
        if !new.contains_key(id) && b.is_active() {
            *counts.entry(AiChange::Resolved.label().into()).or_default() += 1;
            entries.push(ai_entry(AiChange::Resolved, b, Some(b), None, Vec::new()));
        }
    }
    entries.sort_by(|x, y| {
        x.change.cmp(&y.change).then(x.location.cmp(&y.location)).then(x.asset.cmp(&y.asset)).then(x.fingerprint.cmp(&y.fingerprint))
    });
    Some(AiDiff { counts, entries })
}

/// What changed about an AI asset, for people: `route gateway → default-provider, endpoint`.
fn ai_detail(e: &AiEntry) -> String {
    e.changed
        .iter()
        .map(|f| match (f, e.route_before, e.route_after) {
            (AiField::Route, b, a) => {
                let l = |r: Option<AiRoute>| r.map_or("none", route_label);
                format!("route {} → {}", l(b), l(a))
            }
            _ => f.label().to_string(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn entry(change: Change, f: &AssessedFinding, before: Option<&AssessedFinding>, after: Option<&AssessedFinding>) -> Entry {
    let status = f.assessment.status;
    Entry {
        change,
        fingerprint: f.fingerprint.clone(),
        asset: f.finding.name(),
        location: f.finding.location.to_string(),
        status: status.label().to_string(),
        status_before: before.map(|b| b.assessment.status).filter(|s| *s != status).map(|s| s.label().to_string()),
        priority_before: before.map(|b| b.assessment.priority),
        priority_after: after.map(|a| a.assessment.priority),
        suppression_reason: f.finding.suppressed.clone(),
        other_evidence: false,
    }
}

/// What a report calls broken in a protocol: its versions by age, each in one
/// spelling (a report of an older AegisQ can have `TLSv1` for `TLSv1.0`), and
/// the names of algorithms and suites.
#[derive(Default, PartialEq)]
struct Broken<'a> {
    versions: BTreeSet<usize>,
    names: HashSet<Cow<'a, str>>,
}

impl<'a> Broken<'a> {
    fn of(weak: &'a [String]) -> Self {
        let mut out = Self::default();
        for w in weak {
            match weak_versions_of(w) {
                Some(ages) => out.versions.extend(ages),
                None if w.contains(|c: char| c.is_ascii_uppercase()) => _ = out.names.insert(w.trim().to_ascii_lowercase().into()),
                None => _ = out.names.insert(w.trim().into()),
            }
        }
        out
    }

    /// Whether something is broken in `after` that is not in `self`. Of the
    /// versions the oldest one that only one of them has decides: TLS 1.1 in
    /// the place of TLS 1.0 is no worse, and TLS 1.0 beside it is.
    fn grows(&self, after: &Self) -> bool {
        self.versions.symmetric_difference(&after.versions).next().is_some_and(|oldest| after.versions.contains(oldest))
            || after.names.iter().any(|n| !self.names.contains(n))
    }
}

/// The algorithms whose strengths can be compared with each other.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    /// All elliptic curves: ECDH and ECDSA on P-256 are alike.
    Curve,
    Digest,
    Of(Family),
}

impl Kind {
    fn of(f: Family) -> Self {
        match f {
            Family::Ecdsa | Family::Ecdh | Family::EdDsa | Family::Xdh => Kind::Curve,
            Family::Md5 | Family::Sha1 | Family::Sha2 | Family::Sha3 | Family::Blake => Kind::Digest,
            f => Kind::Of(f),
        }
    }

    fn has_modulus(self) -> bool {
        matches!(self, Kind::Of(Family::Rsa | Family::Dh | Family::Dsa))
    }

    /// Of these, one can take the place of another, and the bits tell which is
    /// weaker.
    fn is_public_key(self) -> bool {
        self == Kind::Curve || self.has_modulus()
    }
}

/// How strong the algorithms of one [`Kind`] are, by the weakest of them.
#[derive(Clone, Copy, Default)]
struct Measure {
    /// Bits of security, by a table or as the CBOM claims.
    bits: Option<u16>,
    /// The size of the key or the digest, or the number of the parameter set.
    /// Many sizes have the same bits (all of 160 to 223 for a curve), and what
    /// a CBOM claims can stay the same while the size falls. Of a named curve
    /// only where it is weak: from 112 bits on the bits are all that counts,
    /// and brainpoolP512r1 is not less than P-521.
    size: Option<u64>,
    broken: bool,
}

/// The smaller one, or the one that is known.
fn least<T: Ord>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Whether what was known is less now, or not known any more.
fn less<T: PartialOrd>(after: Option<T>, before: Option<T>) -> bool {
    before.is_some_and(|b| after.is_none_or(|a| a < b))
}

/// The number that says the size in a parameter set: 256 in `AES-256`,
/// `SLH-DSA-SHA2-256s` and `SHA-512/256`, 160 for `SHA-1`, 2048 in
/// `2048 SHA-256`.
fn size_in(set: &str) -> Option<u64> {
    let set = set.trim();
    let digest = || named(set).into_iter().find(|a| Kind::of(a.family) == Kind::Digest).and_then(|a| a.parameter_set);
    let digest = if set.starts_with(|c: char| c.is_ascii_digit()) { None } else { digest() };
    let set = digest.as_deref().unwrap_or(set);
    // Each number with what stands before it.
    let mut numbers: Vec<(&str, Option<u64>)> = Vec::new();
    let mut rest = set;
    while let Some(start) = rest.find(|c: char| c.is_ascii_digit()).filter(|_| numbers.len() < 3) {
        let end = rest[start..].find(|c: char| !c.is_ascii_digit()).map_or(rest.len(), |n| start + n);
        numbers.push((&rest[..start], rest[start..end].parse().ok()));
        rest = &rest[end..];
    }
    // The 2 of SHA2 is no size.
    let sha = |(word, n): &(&str, _)| word.trim_end_matches('-').to_ascii_lowercase().ends_with("sha") && matches!(n, Some(2 | 3));
    let at = usize::from(numbers.len() > 1 && numbers.first().is_some_and(sha));
    // A digest that is cut has the length that it is cut to.
    let cut = numbers.get(at + 1).filter(|(word, _)| *word == "/");
    cut.or(numbers.get(at)).and_then(|(_, n)| *n)
}

/// The modulus in a parameter set: the number that it starts with, or one that
/// is no length of a digest (`SHA-256, 2048`). The 15 of `group15` is none.
fn modulus_in(set: &str) -> Option<u64> {
    let numbers = || set.split(|c: char| !c.is_ascii_digit()).filter_map(|n| n.parse::<u64>().ok()).filter(|n| *n >= 256);
    let first = || size_in(set).filter(|n| *n >= 256);
    let leads = set.trim_start().starts_with(|c: char| c.is_ascii_digit());
    if leads {
        key_size(set).map(u64::from).or_else(first)
    } else {
        numbers().find(|n| *n > 512).or_else(first)
    }
}

/// How strong algorithms are, by kind: the digest of a signature is not the
/// size of its key.
#[derive(Default)]
struct Strength(HashMap<Kind, Measure>);

impl Strength {
    /// `whole` is the algorithm of the finding, whose status is that of all its
    /// parts, and whose fields are as the CBOM has them.
    fn of<'a>(whole: Option<&Algorithm>, parts: impl IntoIterator<Item = &'a Algorithm>) -> Self {
        let mut out = Self::default();
        for (a, is_part) in parts.into_iter().map(|a| (a, true)).chain(whole.map(|a| (a, false))) {
            let kind = Kind::of(a.family);
            let mut bits = a.classical_bits;
            let mut size = size_of(a);
            if kind == Kind::Curve && is_part && a.curve.is_some() && bits.is_some_and(|b| b < 112) {
                size = a.name.split(|c: char| !c.is_ascii_digit()).filter_map(|n| n.parse().ok()).filter(|n| *n < 256).max();
            }
            if kind.has_modulus() {
                // Below 1024 no table has a value.
                bits = bits.or(size.filter(|n| *n < 1024).map(|n| n as u16 / 16));
            }
            let m = out.0.entry(kind).or_default();
            m.bits = least(m.bits, bits);
            m.size = least(m.size, size);
            m.broken |= is_part && a.status == QuantumStatus::ClassicallyBroken;
        }
        out
    }

    /// Whether something in `self` is less in `after`, or not there. `whole` is
    /// asked for what `after` does not have.
    fn falls(&self, after: &Self, whole: &Self) -> bool {
        self.0.iter().any(|(kind, before)| {
            let known = [after, whole].map(|s| s.0.get(kind).copied());
            if known.iter().all(Option::is_none) {
                if before.bits.is_none() && before.size.is_none() {
                    return false;
                }
                // RSA in the place of ECDSA. A broken part that is gone is no
                // loss.
                let public = || [after, whole].into_iter().flat_map(|s| &s.0).filter(|(k, _)| k.is_public_key()).map(|(_, m)| m.bits);
                return if kind.is_public_key() && public().next().is_some() {
                    less(public().fold(None, least), before.bits)
                } else {
                    !before.broken
                };
            }
            let [after, whole] = known.map(Option::unwrap_or_default);
            let after = Measure { bits: after.bits.or(whole.bits), size: after.size.or(whole.size), ..after };
            // A curve that is not known, by the number in its name.
            let by_size = |m: &Measure| m.size.and_then(|n| sized(Family::Ecdsa, n as u32)).and_then(|a| a.classical_bits);
            match kind {
                // Two that are not known are compared by their numbers.
                Kind::Curve if before.bits.is_none() => {
                    less(after.bits.or_else(|| by_size(&after)), by_size(before)) || after.size.is_some() && less(after.size, before.size)
                }
                Kind::Curve => less(after.bits, before.bits) || after.size.is_some() && less(after.size, before.size),
                // Of `BLAKE2b` with 256 no table has the bits; with 224 one has. The
                // larger number in `PKCS#1 (RFC 8017)` or `2048` beside AES is no size.
                _ => {
                    let digest = |a: u64| *kind == Kind::Digest && a <= 512;
                    let larger = after.size.zip(before.size).is_some_and(|(a, b)| a > b && digest(a));
                    let by_bits = after.bits.is_some() || !larger;
                    by_bits && less(after.bits, before.bits) || less(after.size, before.size)
                }
            }
        })
    }

    /// Whether `after` has a broken part of a kind of which nothing in `self` is
    /// broken: the SHA-1 of `SHA1withRSA`.
    fn breaks(&self, after: &Self) -> bool {
        let weak = |m: &Measure| m.broken || m.bits.is_some_and(|b| b < 112);
        let had = |kind: Kind| self.0.iter().any(|(k, m)| weak(m) && (*k == kind || k.is_public_key() && kind.is_public_key()));
        after.0.iter().any(|(kind, m)| m.broken && !had(*kind))
    }
}

/// The size that stands beside the name of `a`: of an elliptic curve only a
/// plain number, as a curve goes by its bits.
fn size_of(a: &Algorithm) -> Option<u64> {
    let set = a.parameter_set.as_deref()?;
    match Kind::of(a.family) {
        Kind::Curve if a.classical_bits.is_some() => {
            // That of X25519 is given as 253 to 256 and means nothing.
            let any = matches!(a.family, Family::Ecdsa | Family::Ecdh);
            key_size(set).filter(|_| any).map(u64::from)
        }
        Kind::Curve if curve_alone(as_in_a_name(without_group(set))).is_some() => None,
        Kind::Curve => size_in(set).filter(|n| (100..=1024).contains(n)),
        kind if kind.has_modulus() => modulus_in(set),
        _ => size_in(set),
    }
}

/// What is compared of an algorithm.
struct Rated {
    /// With what stands beside its name.
    all: Strength,
    /// What stands there alone: `RSA-1024` with 4096 and then 2048 beside it is
    /// weaker, although the name has less.
    beside: Strength,
    /// The bits, the size and the NIST level that the finding itself has. They
    /// can fall where the name says less still.
    claimed: [Option<u64>; 3],
}

impl Rated {
    fn of(a: &Algorithm) -> Self {
        let found = recognised(a);
        let mut fields = beside(a).map(|b| b.algorithms).unwrap_or_default();
        // A curve also where the name with it says no more than without: `ECIES`.
        let curve = |text: &Option<String>| {
            let text = as_in_a_name(without_group(text.as_deref()?));
            Some(ecdsa(Some(text))).filter(|c| c.curve.is_some())
        };
        fields.extend([&a.parameter_set, &a.curve].into_iter().filter_map(curve));
        let mut known: Vec<Algorithm> = found.by_name.into_iter().chain(found.by_oid).collect();
        // The 384 beside `SHA384withECDSA` is the size of the key, although the
        // name has that number.
        let by_size = a.parameter_set.as_deref().map(|set| sized_by(set, &known, &fields)).unwrap_or_default();
        fields.extend(by_size.into_iter().filter(|a| Kind::of(a.family) == Kind::Curve));
        // `SHA-3` is read as SHA3-256: its size is what stands beside it.
        let size = size_of(a).map(|n| n.to_string());
        for open in known.iter_mut().filter(|k| leaves_size_open(&a.name, k) && k.parameter_set != size) {
            (open.parameter_set, open.classical_bits) = (None, None);
        }
        let level = Some(a.nist_quantum_level).filter(|l| *l > 0);
        Self {
            all: Strength::of(Some(a), known.iter().chain(&fields)),
            beside: Strength::of(None, &fields),
            claimed: [a.classical_bits.map(u64::from), size_of(a), level.map(u64::from)],
        }
    }
}

/// What was worked out for the comparison, once for each algorithm and list:
/// a report can have a hundred thousand findings of one.
#[derive(Default)]
struct Worked<'a> {
    strengths: HashMap<&'a Algorithm, Rated>,
    broken: HashMap<&'a [String], Broken<'a>>,
}

impl<'a> Worked<'a> {
    fn falls(&mut self, before: &'a Algorithm, after: &'a Algorithm) -> bool {
        // ML-DSA in the place of RSA is a gain, whatever the numbers are.
        let to_pq = || {
            let public = matches!(after.primitive, Primitive::Signature | Primitive::Pke | Primitive::KeyAgree | Primitive::Kem);
            public && after.status.is_pq_safe() && !before.status.is_pq_safe()
        };
        if before == after || to_pq() {
            return false;
        }
        for x in [before, after] {
            self.strengths.entry(x).or_insert_with(|| Rated::of(x));
        }
        let (b, a) = (&self.strengths[before], &self.strengths[after]);
        // Of two algorithms the numbers can mean different things.
        let same = before.name == after.name || Kind::of(before.family) == Kind::of(after.family);
        let claims_less = || b.claimed.iter().zip(a.claimed).any(|(b, a)| a.is_some() && less(a, *b));
        same && claims_less() || b.all.falls(&a.all, &a.all) || b.beside.falls(&a.beside, &a.all) || b.all.breaks(&a.all)
    }

    fn grows(&mut self, before: &'a [String], after: &'a [String]) -> bool {
        // Of a report that does not list them nothing is known.
        if before.is_empty() || before == after {
            return false;
        }
        for x in [before, after] {
            self.broken.entry(x).or_insert_with(|| Broken::of(x));
        }
        self.broken[before].grows(&self.broken[after])
    }
}

/// Whether `after`, at no worse priority and status, is weaker than `before`
/// in what a CBOM says beside the name: a smaller size, a curve or parameter
/// set with fewer bits of security, one of these that is no longer given or
/// understood, a stated level that fell, or a broken protocol version or suite
/// that was not there (GX-4, V8-4, X4-4). Curves with the same bits are alike
/// here, and so are two modes at the same status: that is another content and
/// not a worse one. In a native report these are part of the name, or of the
/// evidence.
/// A CBOM of an older AegisQ does not list what is broken in a protocol: then
/// nothing is known of it, and what the later one lists is no change.
fn weaker<'a>(before: &'a AssessedFinding, after: &'a AssessedFinding, worked: &mut Worked<'a>) -> bool {
    let mut algorithm = |b: &'a Option<Algorithm>, a: &'a Option<Algorithm>| {
        match (b, a) {
            (Some(b), Some(a)) => worked.falls(b, a),
            // The algorithm of a signature that is no longer named.
            (b, a) => b.is_some() && a.is_none(),
        }
    };
    let (b, a) = (&before.finding, &after.finding);
    algorithm(&b.algorithm, &a.algorithm)
        || match (&b.asset, &a.asset) {
            (AssetKind::Certificate(b), AssetKind::Certificate(a)) => {
                // 256 bits of ECDSA are not less than 1024 of RSA.
                let family = |c: &aegisq_core::CertificateInfo| c.public_key_algorithm.as_ref().map(|k| k.family);
                (family(a) == family(b) || family(a).is_none()) && less(a.public_key_bits, b.public_key_bits)
                    || algorithm(&b.public_key_algorithm, &a.public_key_algorithm)
                    || algorithm(&b.signature_algorithm, &a.signature_algorithm)
            }
            (AssetKind::Protocol(b), AssetKind::Protocol(a)) => worked.grows(&b.weak_versions, &a.weak_versions),
            _ => false,
        }
}

/// How a finding that is active in both scans changed: by priority, and at
/// the same priority by quantum status (a protocol that no longer offers the
/// hybrid group can stay `low`).
fn moved<'a>(before: &'a AssessedFinding, after: &'a AssessedFinding, worked: &mut Worked<'a>) -> Change {
    let ((pb, sb), (pa, sa)) = [before, after].map(|f| (f.assessment.priority, f.assessment.status)).into();
    let worse = |x: QuantumStatus, y: QuantumStatus| x != y && worst_status([x, y]) == x;
    match pa.cmp(&pb) {
        std::cmp::Ordering::Less => Change::Worsened,
        std::cmp::Ordering::Equal if worse(sa, sb) => Change::Worsened,
        // Before "improved": `RSA` with 1024 bits, and later with no size, is
        // called broken and then no longer (XP-1).
        _ if weaker(before, after, worked) => Change::Worsened,
        std::cmp::Ordering::Greater => Change::Improved,
        _ if worse(sb, sa) => Change::Improved,
        _ => Change::Unchanged,
    }
}

/// Which finding of `after` is which of `before`.
struct Pairs {
    /// For each finding of `after`, the index of the one in `before`.
    of_after: Vec<Option<usize>>,
    /// Whether a finding of `before` is in `after`.
    kept: Vec<bool>,
    /// Findings of `after` that have the fingerprint of one in `before` and
    /// are not it.
    impostors: usize,
}

impl Pairs {
    /// Two native reports are matched by the text the fingerprint is made of
    /// and the number among equal findings, never by the fingerprint, which
    /// has 64 bits that whoever names a file can choose. A CBOM has neither
    /// the detector nor the number; there the fingerprint stands for them,
    /// and everything else must agree as well.
    fn new(before: &Snapshot, after: &Snapshot) -> Self {
        let mut of_after = vec![None; after.findings.len()];
        let mut kept = vec![false; before.findings.len()];
        let mut with_fingerprint: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, f) in before.findings.iter().enumerate() {
            with_fingerprint.entry(&f.fingerprint).or_default().push(i);
        }
        if before.format == InputFormat::AegisqJson && after.format == InputFormat::AegisqJson {
            let old: HashMap<(String, usize), usize> = numbered(&before.findings).into_iter().enumerate().map(|(i, id)| (id, i)).collect();
            for (id, slot) in numbered(&after.findings).into_iter().zip(&mut of_after) {
                *slot = old.get(&id).copied();
            }
        } else {
            for (f, slot) in after.findings.iter().zip(&mut of_after) {
                let same = |i: &&usize| !kept[**i] && agrees(&before.findings[**i], f, before.best_effort && after.best_effort);
                // A CBOM has a fingerprint once, so one of the lists is short.
                *slot = with_fingerprint.get(f.fingerprint.as_str()).and_then(|v| v.iter().find(same)).copied();
                if let Some(i) = *slot {
                    kept[i] = true;
                }
            }
            by_component(before, after, &mut of_after, &mut kept);
        }
        of_after.iter().flatten().for_each(|&i| kept[i] = true);
        let impostors = after
            .findings
            .iter()
            .zip(&of_after)
            .filter(|(f, pair)| pair.is_none() && with_fingerprint.contains_key(f.fingerprint.as_str()))
            .count();
        Pairs { of_after, kept, impostors }
    }
}

/// The algorithm of a CBOM's finding, by its component.
fn in_components(s: &Snapshot) -> impl Iterator<Item = (usize, &OfComponent, Option<String>)> {
    let algorithm = |f: &AssessedFinding| f.finding.algorithm.as_ref().map(|a| a.id());
    s.from_cbom.components.iter().zip(&s.findings).enumerate().map(move |(i, (c, f))| (i, c, algorithm(f)))
}

/// One of the two CBOMs does not say where a component is: then one finding
/// of it, in the other CBOM at a place, is the same one. At least one of a
/// pair has no place itself: two places are two findings, whatever else the
/// component has (U68A-2). And the component is the same one only by its
/// `bom-ref`: many can have one name, and two of those without a place have
/// one fingerprint already.
fn by_component(before: &Snapshot, after: &Snapshot, of_after: &mut [Option<usize>], kept: &mut [bool]) {
    // The findings of `before` that are left, the first of the list first:
    // those without a place, and those with one.
    let mut open: HashMap<_, [VecDeque<usize>; 2]> = HashMap::new();
    for (i, c, algorithm) in in_components(before).filter(|(i, c, _)| !kept[*i] && c.by_ref) {
        open.entry((c.id, algorithm)).or_default()[usize::from(c.placed)].push_back(i);
    }
    let mut left: Vec<_> = in_components(after).filter(|(i, c, _)| of_after[*i].is_none() && c.by_ref).collect();
    // One without a place can be any of the earlier ones; let it not take
    // the only one that a finding at a place can be.
    left.sort_by_key(|(_, c, _)| c.placed);
    for (i, c, algorithm) in left {
        let Some([unplaced, placed]) = open.get_mut(&(c.id, algorithm)) else { continue };
        let same = if c.placed { unplaced.pop_front() } else { placed.pop_front().or_else(|| unplaced.pop_front()) };
        if let Some(b) = same {
            of_after[i] = Some(b);
            kept[b] = true;
        }
    }
}

/// The findings of `before`, by index, that cannot be called resolved: their
/// component is still in the later CBOM, which does not say where, and it is
/// not of another algorithm now.
fn still_there(before: &Snapshot, after: &Snapshot) -> BTreeSet<usize> {
    let mut now: HashMap<[u8; 32], BTreeSet<Option<String>>> = HashMap::new();
    for (_, c, algorithm) in in_components(after) {
        now.entry(c.id).or_default().insert(algorithm);
    }
    let there =
        |c: &OfComponent, a: &Option<String>| after.from_cbom.unplaced.contains(&c.id) && now.get(&c.id).is_none_or(|v| v.contains(a));
    in_components(before).filter(|(_, c, algorithm)| there(c, algorithm)).map(|(i, ..)| i).collect()
}

/// The identity of each finding and its number, by line, among those with
/// the same one, as [`assign_fingerprints`] counts them.
fn numbered(findings: &[AssessedFinding]) -> Vec<(String, usize)> {
    let mut out: Vec<(String, usize)> = findings.iter().map(|f| (f.finding.identity_key(), 0)).collect();
    let mut order: Vec<usize> = (0..findings.len()).collect();
    order.sort_by_key(|&i| (findings[i].finding.location.line, i));
    let mut seen: HashMap<String, usize> = HashMap::new();
    for i in order {
        let n = seen.entry(out[i].0.clone()).or_default();
        out[i].1 = *n;
        *n += 1;
    }
    out
}

/// Whether two findings with one fingerprint, at least one of them from a
/// CBOM, agree in everything else that both reports say. In CBOMs of other
/// tools the name may change under the same `bom-ref`.
fn agrees(a: &AssessedFinding, b: &AssessedFinding, best_effort: bool) -> bool {
    let (a, b) = (&a.finding, &b.finding);
    let algorithm = |f: &aegisq_core::Finding| f.algorithm.as_ref().map(|a| a.id());
    a.location.path == b.location.path
        && a.usage == b.usage
        && std::mem::discriminant(&a.asset) == std::mem::discriminant(&b.asset)
        && algorithm(a) == algorithm(b)
        && (best_effort || a.name() == b.name())
}

/// The findings of `after`, by index, that are new although they match one
/// of `before`, and how many could not be told because a CBOM does not have
/// the digest of their evidence.
///
/// Equal findings of one file are numbered by line, so when a new one is
/// inserted above an old one, and the old one is suppressed, the new one
/// takes the old one's number and the pair reads as "one unchanged, one
/// suppressed". Two things do not lie. Suppressing findings takes as many
/// away from the active ones, so any active finding above that is new. And
/// when a suppressed finding has evidence that no suppressed one had, an
/// active one with evidence that no active one had is not the old one, even
/// if the number of suppressed ones stayed the same because another went
/// away. Which of several is the new one cannot always be told; one whose
/// evidence the older scan did not have comes first, then the most urgent.
fn hidden_by_suppression(before: &Snapshot, after: &Snapshot, pairs: &Pairs) -> (BTreeSet<usize>, usize) {
    #[derive(Default)]
    struct Group {
        before: Vec<usize>,
        after: Vec<usize>,
    }
    /// Takes one `x` out of the multiset; false when it has none.
    fn take<'a>(m: &mut HashMap<&'a str, usize>, x: &'a str) -> bool {
        m.get_mut(x).filter(|n| **n > 0).map(|n| *n -= 1).is_some()
    }
    let mut out = BTreeSet::new();
    let mut unclear = 0;
    if !after.findings.iter().any(|f| !f.is_active()) {
        return (out, unclear);
    }
    let mut groups: HashMap<String, Group> = HashMap::new();
    // Without the detector: one that got another name does not make a line
    // new here. Escaped, so that no field can run into the next.
    let key = |f: &AssessedFinding| {
        let f = &f.finding;
        format!("{:?}", (&f.location.path, f.name(), f.algorithm.as_ref().map(|a| a.id()), f.usage.label()))
    };
    for (i, f) in after.findings.iter().enumerate() {
        groups.entry(key(f)).or_default().after.push(i);
    }
    for (i, f) in before.findings.iter().enumerate() {
        if let Some(g) = groups.get_mut(&key(f)) {
            g.before.push(i);
        }
    }
    for g in groups.values() {
        let split = |s: &Snapshot, v: &[usize]| -> (Vec<usize>, Vec<usize>) { v.iter().partition(|&&i| s.findings[i].is_active()) };
        let ((active_before, silent_before), (active_after, silent_after)) = (split(before, &g.before), split(after, &g.after));
        if silent_after.is_empty() {
            continue;
        }
        let known: Vec<usize> =
            active_after.iter().copied().filter(|&i| pairs.of_after[i].is_some_and(|b| before.findings[b].is_active())).collect();
        if known.is_empty() {
            continue;
        }
        let reported = active_after.len() - known.len();
        let silenced = silent_after.len().saturating_sub(silent_before.len());
        let surplus = match silenced {
            0 => 0,
            n => active_after.len().saturating_sub(active_before.len().saturating_sub(n)).saturating_sub(reported),
        };
        let digests = |s, v: &[usize]| -> Option<Vec<String>> { v.iter().map(|&i| digest(s, i)).collect() };
        let all = (digests(before, &active_before), digests(before, &silent_before), digests(after, &known), digests(after, &silent_after));
        let (Some(active_old), Some(silent_old), Some(active_new), Some(silent_new)) = all else {
            // Nothing suppressed before: the number says it all.
            unclear += if silent_before.is_empty() { 0 } else { known.len() };
            let mut first = known;
            first.sort_by_key(|&i| (after.findings[i].assessment.priority, after.findings[i].finding.location.line));
            out.extend(first.into_iter().take(surplus));
            continue;
        };
        let count = |v: &'_ [String]| -> HashMap<String, usize> {
            v.iter().fold(HashMap::new(), |mut m, d| {
                *m.entry(d.clone()).or_default() += 1;
                m
            })
        };
        let (old, silent) = (count(&active_old), count(&silent_old));
        let mut old: HashMap<&str, usize> = old.iter().map(|(k, n)| (k.as_str(), *n)).collect();
        let mut silent: HashMap<&str, usize> = silent.iter().map(|(k, n)| (k.as_str(), *n)).collect();
        let changed = silent_new.iter().filter(|d| !take(&mut silent, d)).count();
        // (evidence the older scan had, priority, line, index)
        let mut order: Vec<_> = known
            .iter()
            .zip(&active_new)
            .map(|(&i, d)| (take(&mut old, d), after.findings[i].assessment.priority, after.findings[i].finding.location.line, i))
            .collect();
        order.sort();
        let unfamiliar = order.iter().filter(|o| !o.0).count();
        out.extend(order.iter().take(surplus.max(unfamiliar.min(changed))).map(|o| o.3));
    }
    (out, unclear)
}

/// The digest of the evidence of finding `i`, when the input has it.
fn digest(s: &Snapshot, i: usize) -> Option<String> {
    match s.format {
        InputFormat::AegisqJson => Some(evidence_digest(&s.findings[i].finding.evidence)),
        InputFormat::Cbom => s.from_cbom.evidence.get(i).cloned().flatten(),
    }
}

/// What the two reports say of their assumptions, when it is not the same.
fn assumptions_warning(before: &Snapshot, after: &Snapshot) -> Option<&'static str> {
    const OTHER: &str = "The two scans used different policy assumptions (lifetimes, scopes or CRQC curve). Priority changes may come from the policy, not the code.";
    const UNKNOWN: &str = "Whether the two scans used the same policy assumptions cannot be told: a CBOM of an earlier AegisQ does not have the lifetimes of the scopes. Priority changes may come from the policy, not the code.";
    if before.format == InputFormat::AegisqJson && after.format == InputFormat::AegisqJson {
        return (before.assumptions != after.assumptions).then_some(OTHER);
    }
    if before.best_effort || after.best_effort {
        // Assessed with the default assumptions, which the diff says.
        return None;
    }
    let digest = |s: &Snapshot| match s.format {
        InputFormat::AegisqJson => Some(assumptions_digest(&s.assumptions)),
        InputFormat::Cbom => s.from_cbom.assumptions_sha256.clone(),
    };
    if let (Some(b), Some(a)) = (digest(before), digest(after)) {
        return (a != b).then_some(OTHER);
    }
    let part = |s: &Snapshot, k: &str| s.assumptions.get(k).map(|v| v.as_f64().map_or_else(|| v.to_string(), |n| n.to_string()));
    let keys = ["data_lifetime_years", "migration_years", "signature_validity_years", "crqc_cdf", "crqc_cdf_is_illustrative_default"];
    if keys.iter().any(|k| part(before, k) != part(after, k)) {
        return Some(OTHER);
    }
    let scoped = |s: &Snapshot| s.findings.iter().any(|f| f.assessment.scope.is_some());
    (scoped(before) || scoped(after)).then_some(UNKNOWN)
}

/// Why the later scan covered less than the earlier one, by what each
/// declares. A later report without any coverage (from before 1.1) is only
/// warned about, as where its completeness is not known.
fn reduced_scope(before: &Snapshot, after: &Snapshot) -> Vec<String> {
    let scope = |s: &'_ Snapshot| s.coverage.as_ref().and_then(|c| c.scope.clone());
    match (scope(before), scope(after)) {
        (Some(b), Some(a)) => a.missing(&b),
        (Some(_), None) if after.coverage.is_some() => {
            vec!["it does not say what its scope was, and the earlier scan does".into()]
        }
        _ => Vec::new(),
    }
}

/// Which targets of `aegisq probe` a report checked. A file that a finding is
/// no longer in was read; a target can be down, or left out of the run.
struct Checked<'a> {
    /// Targets with findings. A probe that got an answer has at least one.
    seen: BTreeSet<&'a str>,
    /// Targets that a reason for the report's incompleteness names.
    open: BTreeSet<&'a str>,
    /// It is incomplete for a reason that names no target (as a list of
    /// reasons that was cut short), or does not say why.
    unexplained: bool,
}

impl<'a> Checked<'a> {
    fn by(s: &'a Snapshot) -> Self {
        let reasons: &[String] = s.coverage.as_ref().map_or(&[], |c| &c.incomplete_because);
        // `<target>: <what is open>`, as `aegisq probe` writes them.
        let named = |r: &'a String| r.split_once(": ").map(|(target, _)| target).filter(|t| t.contains("://"));
        Checked {
            seen: s.findings.iter().map(|f| f.finding.location.path.as_str()).collect(),
            open: reasons.iter().filter_map(named).collect(),
            unexplained: s.coverage.as_ref().is_some_and(|c| !c.complete && reasons.is_empty())
                || reasons.iter().any(|r| named(r).is_none()),
        }
    }

    /// Whether a finding at `path` that is not in the report is resolved.
    fn shows_resolved(&self, path: &str) -> bool {
        let is_target = path.split_once("://").is_some_and(|(s, _)| matches!(s, "tls" | "ssh") || s.ends_with("-starttls"));
        !is_target || (self.seen.contains(path) && !self.unexplained && !self.open.contains(path) && !path.contains(": "))
    }
}

fn side(s: &Snapshot) -> Side {
    Side {
        subject: s.subject.clone(),
        generated: s.generated.clone(),
        coverage_complete: s.coverage.as_ref().map(|c| c.complete),
        summary: Summary::of(&s.findings),
    }
}

/// Compare two snapshots. Unchanged findings are counted but only listed
/// when `include_unchanged` is set.
pub fn diff(before: &Snapshot, after: &Snapshot, include_unchanged: bool) -> Diff {
    let pairs = Pairs::new(before, after);
    let (hidden, unclear) = hidden_by_suppression(before, after, &pairs);
    let mut entries = Vec::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for c in
        [Change::New, Change::Worsened, Change::Unsuppressed, Change::Suppressed, Change::Improved, Change::Resolved, Change::Unchanged]
    {
        counts.insert(c.label().into(), 0);
    }

    let mut unchanged_other_evidence = 0;
    let mut worked = Worked::default();
    for (i, a) in after.findings.iter().enumerate() {
        let mut e = match pairs.of_after[i].map(|b| &before.findings[b]) {
            None if a.is_active() => entry(Change::New, a, None, Some(a)),
            None => entry(Change::Suppressed, a, None, Some(a)),
            Some(_) if hidden.contains(&i) => entry(Change::New, a, None, Some(a)),
            Some(b) => match (b.is_active(), a.is_active()) {
                (true, false) => entry(Change::Suppressed, a, Some(b), Some(a)),
                (false, true) => entry(Change::Unsuppressed, a, Some(b), Some(a)),
                (false, false) => continue,
                (true, true) => entry(moved(b, a, &mut worked), a, Some(b), Some(a)),
            },
        };
        *counts.entry(e.change.label().into()).or_default() += 1;
        if e.change == Change::Unchanged {
            // Two CBOMs of other tools have no evidence; there all that they
            // say of the finding is compared.
            let content = |s: &Snapshot, i: usize| s.from_cbom.components.get(i).and_then(|c| c.content);
            e.other_evidence = pairs.of_after[i].is_some_and(|b| {
                digest(before, b).zip(digest(after, i)).is_some_and(|(b, a)| b != a)
                    || content(before, b).zip(content(after, i)).is_some_and(|(b, a)| b != a)
            });
            unchanged_other_evidence += usize::from(e.other_evidence);
        }
        if e.change != Change::Unchanged || include_unchanged {
            entries.push(e);
        }
    }
    let mut unchecked: BTreeMap<&str, usize> = BTreeMap::new();
    let checked = Checked::by(after);
    let still_there = still_there(before, after);
    let mut unplaced = 0;
    for (i, (b, kept)) in before.findings.iter().zip(&pairs.kept).enumerate() {
        if !kept && b.is_active() {
            if still_there.contains(&i) {
                unplaced += 1;
                continue;
            }
            let path = b.finding.location.path.as_str();
            if !checked.shows_resolved(path) {
                *unchecked.entry(path).or_default() += 1;
                continue;
            }
            *counts.entry(Change::Resolved.label().into()).or_default() += 1;
            entries.push(entry(Change::Resolved, b, Some(b), None));
        }
    }
    entries.sort_by(|x, y| {
        x.change
            .cmp(&y.change)
            .then(x.priority().cmp(&y.priority()))
            .then(x.location.cmp(&y.location))
            .then(x.asset.cmp(&y.asset))
            .then(x.fingerprint.cmp(&y.fingerprint))
    });

    let mut warnings = Vec::new();
    for (snap, side, means) in [
        (before, "earlier", "A finding shown as new may have been there before."),
        (after, "later", "A finding shown as resolved, or one that is not shown, may be in what was not analysed."),
    ] {
        if let Some(c) = snap.coverage.as_ref().filter(|c| !c.complete) {
            warnings.push(format!("The {side} scan is incomplete, so its evidence is inconclusive: {}. {means}", c.why()));
        }
    }
    let mut scope_reduced = reduced_scope(before, after);
    if !scope_reduced.is_empty() {
        warnings.push(format!(
            "The later scan has a smaller scope than the earlier one, so the diff is inconclusive: {}. A finding shown as resolved, or \
             one that is not shown, may be in what was left out.",
            scope_reduced.join("; ")
        ));
    } else if after.coverage.as_ref().and_then(|c| c.scope.as_ref()).is_some_and(|s| s.is_reduced())
        && before.coverage.as_ref().is_none_or(|c| c.scope.is_none())
    {
        warnings.push(
            "The later scan left out what its --exclude or --no-syntax names, and the earlier report does not say what it left out. A \
             finding shown as resolved, or one that is not shown, may be there."
                .into(),
        );
    }
    let scope = |s: &'_ Snapshot| s.coverage.as_ref().and_then(|c| c.scope.clone());
    if let (Some(b), Some(a), true) = (scope(before), scope(after), scope_reduced.is_empty()) {
        if let Some(why) = a.unknown_target(&b) {
            warnings.push(format!(
                "Whether the later scan covers what the earlier one covered is not known: {why}. A finding shown as resolved, or one that \
                 is not shown, may be in a part that was not scanned."
            ));
        }
    }
    if after.coverage.is_none() && before.coverage.as_ref().is_some_and(|c| c.scope.is_some()) {
        warnings.push(
            "The later report does not say what its scan covered, and the earlier one does. A finding shown as resolved, or one that \
             is not shown, may be in what was left out."
                .into(),
        );
    }
    if !before.subject.is_empty() && !after.subject.is_empty() && before.subject != after.subject {
        warnings.push("The two reports name different subjects: they may be scans of different things.".into());
    }
    if pairs.impostors > 0 {
        warnings.push(format!(
            "{} finding(s) of the later report have the fingerprint of an earlier finding and are another one (another file, detector, \
             asset, algorithm or use). They are compared as what they are. This does not happen by chance: a file name can be chosen \
             for it.",
            pairs.impostors
        ));
    }
    if unclear > 0 {
        warnings.push(format!(
            "{unclear} finding(s) shown as in both reports stand beside suppressed ones of the same kind in the same file, and a CBOM of \
             an earlier AegisQ does not say enough to tell whether one of them is new."
        ));
    }
    if unplaced > 0 {
        warnings.push(format!(
            "{unplaced} earlier finding(s) are not counted as resolved: the later CBOM still has their component (by its bom-ref) and does \
             not say where it is."
        ));
    }
    if !unchecked.is_empty() {
        const SHOWN: usize = 8;
        let mut names: Vec<&str> = unchecked.keys().take(SHOWN).copied().collect();
        let more = format!("and {} more", unchecked.len() - names.len());
        if unchecked.len() > SHOWN {
            names.push(&more);
        }
        warnings.push(format!(
            "{} earlier finding(s) are not in the later report and are not counted as resolved, because it does not show that their \
             probe targets were checked in full: {}.",
            unchecked.values().sum::<usize>(),
            names.join(", ")
        ));
        scope_reduced.push(format!("it does not show that {} probe target(s) of the earlier run were checked in full", unchecked.len()));
    }
    if !hidden.is_empty() {
        warnings.push(format!(
            "{} finding(s) are shown as new because findings of the same kind in the same file were suppressed and as many active ones \
             remain. Which of them is the new one cannot always be told.",
            hidden.len()
        ));
    }
    let best_effort = before.best_effort || after.best_effort;
    if best_effort {
        warnings.push(
            "This diff is best effort: at least one input is a CBOM without AegisQ's per-occurrence identity, so findings were matched by component bom-ref, algorithm and location, and were classified and assessed by this AegisQ with its default assumptions. A component whose bom-ref changes between the two CBOMs shows up as resolved and new."
                .into(),
        );
    }
    for note in before.notes.iter().chain(&after.notes) {
        if !warnings.contains(note) {
            warnings.push(note.clone());
        }
    }
    warnings.extend(assumptions_warning(before, after).map(str::to_string));
    if !before.version.is_empty() && !after.version.is_empty() && before.version != after.version {
        warnings.push(format!(
            "The scans were made with different AegisQ versions ({} and {}). New or resolved findings may come from changed detection rules.",
            before.version, after.version
        ));
    }
    let ai = ai_diff(before, after, include_unchanged, &mut warnings);

    Diff {
        tool: "aegisq",
        schema_version: SCHEMA_VERSION,
        version: aegisq_core::VERSION,
        before: side(before),
        after: side(after),
        counts,
        entries,
        unchanged_other_evidence,
        warnings,
        best_effort,
        scope_reduced,
        signed: None,
        ai,
    }
}

impl Diff {
    pub fn count(&self, c: Change) -> usize {
        self.counts.get(c.label()).copied().unwrap_or(0)
    }

    /// Regressions (new, worsened, unsuppressed) at or above `threshold`.
    pub fn regressions_at_or_above(&self, threshold: Priority) -> usize {
        self.entries.iter().filter(|e| e.change.is_regression() && e.priority() <= threshold).count()
    }

    /// The later scan says that it was incomplete, or that it covered less
    /// than the earlier one: what this diff does not show may be in what was
    /// not analysed.
    pub fn is_inconclusive(&self) -> bool {
        self.after.coverage_complete == Some(false) || !self.scope_reduced.is_empty()
    }

    pub fn to_json(&self) -> String {
        crate::pretty_json(self)
    }
}

fn movement(e: &Entry) -> String {
    match (e.priority_before, e.priority_after) {
        (Some(b), Some(a)) if a != b => format!("{} → {}", b.label(), a.label()),
        _ => e.priority().label().to_string(),
    }
}

/// How the status changed, when it did: `hybrid-pq → quantum-vulnerable`.
fn status_movement(e: &Entry) -> String {
    match &e.status_before {
        Some(b) => format!("{b} → {}", e.status),
        None => e.status.clone(),
    }
}

/// Text of a report or CBOM in the terminal output.
fn shown(s: &str) -> String {
    safe_text(s, MAX_MESSAGE)
}

const HEADLINE: [Priority; 4] = [Priority::Critical, Priority::High, Priority::Medium, Priority::Low];

fn delta(before: usize, after: usize) -> String {
    let d = after as i64 - before as i64;
    match d {
        0 => format!("{before} → {after}"),
        _ => format!("{before} → {after} ({d:+})"),
    }
}

/// The signed inputs of a diff, one line each, as the text and Markdown
/// outputs show them.
fn signed_lines(p: &SignedPair) -> Vec<String> {
    let input = |which: &str, s: &SignedInput| {
        let time = s.declared_time.as_deref().map_or("no usable time".into(), |t| format!("time {t}"));
        format!(
            "{which}: sha256 {}, signed by '{}' ({} key {}), who declares {time}",
            s.sha256,
            safe_text(&s.signer, 256),
            s.key_type,
            s.key_fingerprint
        )
    };
    let mut out = vec![input("before", &p.before), input("after", &p.after)];
    out.extend(p.exceptions.iter().map(|e| format!("exception: {e}")));
    out.extend(p.limits.iter().map(|l| format!("limit: {l}")));
    out
}

const OTHER_LINE: &str = "unchanged, but the line is another one";

/// What an "unchanged" that is not the same line means (V8-4).
fn other_lines(n: usize) -> String {
    format!(
        "{n} unchanged finding(s) have another line or value than before. The same algorithm in the same file counts as the \
         same finding, so one use may have taken the place of another (--include-unchanged lists them in the text and JSON outputs)."
    )
}

/// Terminal rendering.
pub fn to_text(d: &Diff) -> String {
    let mut o = String::new();
    let (b, a) = (&d.before.summary, &d.after.summary);
    let _ = writeln!(
        o,
        "AegisQ diff {}: {} ({}) → {} ({})",
        d.version,
        shown(&d.before.subject),
        shown(&d.before.generated),
        shown(&d.after.subject),
        shown(&d.after.generated)
    );
    let _ = writeln!(o);
    let _ = writeln!(o, "  need action   {}", delta(b.action_required, a.action_required));
    for p in HEADLINE {
        let _ = writeln!(o, "  {:<13} {}", p.label(), delta(b.count(p), a.count(p)));
    }
    let _ = writeln!(o, "  pq-safe       {}", delta(b.pq_safe, a.pq_safe));
    let _ = writeln!(o);
    let _ = writeln!(
        o,
        "  resolved {}   new {}   worsened {}   improved {}   suppressed {}   unsuppressed {}   unchanged {}",
        d.count(Change::Resolved),
        d.count(Change::New),
        d.count(Change::Worsened),
        d.count(Change::Improved),
        d.count(Change::Suppressed),
        d.count(Change::Unsuppressed),
        d.count(Change::Unchanged)
    );
    if !d.entries.is_empty() {
        let _ = writeln!(o);
        let _ = writeln!(o, "  {:<12} {:<20} {:<34} LOCATION", "CHANGE", "PRIORITY", "ASSET");
        for e in &d.entries {
            let status = match () {
                _ if e.status_before.is_some() => format!("  ({})", status_movement(e)),
                _ if e.other_evidence => format!("  ({OTHER_LINE})"),
                _ => String::new(),
            };
            let _ = writeln!(
                o,
                "  {:<12} {:<20} {:<34} {}{status}",
                e.change.label(),
                movement(e),
                safe_text(&e.asset, 34),
                shown(&e.location)
            );
        }
    }
    if d.unchanged_other_evidence > 0 {
        let _ = writeln!(o, "\n  {}", other_lines(d.unchanged_other_evidence));
    }
    if let Some(ai) = &d.ai {
        let _ = writeln!(o);
        let counts: Vec<String> = AiChange::ALL.iter().map(|c| format!("{} {}", c.label(), ai.count(*c))).collect();
        let _ = writeln!(o, "  AI assets (experimental, UNREVIEWED): {}", counts.join("   "));
        if !ai.entries.is_empty() {
            let _ = writeln!(o);
            let _ = writeln!(o, "  {:<12} {:<44} LOCATION", "CHANGE", "ASSET");
            for e in &ai.entries {
                let detail = ai_detail(e);
                let detail = if detail.is_empty() { String::new() } else { format!("  ({detail})") };
                let _ = writeln!(o, "  {:<12} {:<44} {}{detail}", e.change.label(), safe_text(&e.asset, 44), shown(&e.location));
            }
        }
    }
    if let Some(p) = &d.signed {
        let _ = writeln!(o, "\n  signatures (experimental, {}):", p.review);
        for l in signed_lines(p) {
            let _ = writeln!(o, "  {}", shown(&l));
        }
    }
    for w in &d.warnings {
        let _ = writeln!(o, "\n  warning: {}", shown(w));
    }
    terminal_document(o)
}

/// Markdown rendering: a migration progress report.
pub fn to_markdown(d: &Diff) -> String {
    let mut o = String::new();
    let (b, a) = (&d.before.summary, &d.after.summary);
    let _ = writeln!(o, "# Post-quantum migration progress: {}\n", markdown_text(&d.after.subject));
    let _ = writeln!(
        o,
        "Comparison of the AegisQ scan of **{}** ({}) with the scan of **{}** ({}).\n",
        markdown_text(&d.before.subject),
        markdown_text(&d.before.generated),
        markdown_text(&d.after.subject),
        markdown_text(&d.after.generated)
    );
    for w in &d.warnings {
        let _ = writeln!(o, "> **Warning:** {}\n", crate::markdown::sentence(w));
    }
    if let Some(p) = &d.signed {
        let _ = writeln!(o, "## Signatures (experimental, {})\n", p.review);
        for l in signed_lines(p) {
            let _ = writeln!(o, "- {}", markdown_text(&l));
        }
        let _ = writeln!(o);
    }
    let _ = writeln!(o, "## Estate\n");
    let _ = writeln!(o, "| | Before | After | Change |\n|---|---:|---:|---:|");
    let mut rows: Vec<(&str, usize, usize)> = vec![("Need action", b.action_required, a.action_required)];
    for p in HEADLINE {
        rows.push((p.label(), b.count(p), a.count(p)));
    }
    rows.push(("Post-quantum or hybrid", b.pq_safe, a.pq_safe));
    rows.push(("Suppressed", b.suppressed, a.suppressed));
    for (name, x, y) in rows {
        let _ = writeln!(o, "| {name} | {x} | {y} | {:+} |", y as i64 - x as i64);
    }
    let _ = writeln!(o);

    for (c, title, note) in [
        (
            Change::Resolved,
            "Resolved",
            "No longer detected. Confirm the old cryptography is also gone from deployed systems and that old keys were revoked.",
        ),
        (Change::Improved, "Improved", ""),
        (Change::New, "New", ""),
        (
            Change::Worsened,
            "Worsened",
            "Usually a policy change (lifetimes, CRQC curve) or a shorter-lived certificate replacing a longer one.",
        ),
        (Change::Unsuppressed, "No longer suppressed", ""),
        (Change::Suppressed, "Newly suppressed", "Excluded from the counts above by an `aegisq:ignore` comment. Check each reason."),
    ] {
        let items: Vec<&Entry> = d.entries.iter().filter(|e| e.change == c).collect();
        if items.is_empty() {
            continue;
        }
        let _ = writeln!(o, "## {title} ({})\n", items.len());
        if !note.is_empty() {
            let _ = writeln!(o, "{note}\n");
        }
        let _ = writeln!(o, "| Asset | Location | Status | Priority | Note |\n|---|---|---|---|---|");
        for e in items {
            let reason = e.suppression_reason.as_deref().map(|r| if r.is_empty() { "no reason given" } else { r }).unwrap_or("");
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} | {} |",
                markdown_text(&e.asset),
                markdown_code(&e.location),
                status_movement(e),
                movement(e),
                markdown_text(reason)
            );
        }
        let _ = writeln!(o);
    }
    if d.unchanged_other_evidence > 0 {
        let _ = writeln!(o, "{}\n", markdown_text(&other_lines(d.unchanged_other_evidence)));
    }
    if let Some(ai) = &d.ai {
        let _ = writeln!(o, "## AI assets (experimental, UNREVIEWED)\n");
        let _ = writeln!(
            o,
            "AI assets are compared by path, rule, kind, provider and name, apart from the cryptographic findings, \
             and never count towards `--fail-on-new`. *Resolved* means not detected by static analysis in the newer scan, not that \
             the AI use is gone. Approval against a policy's approved lists is not recorded in a report, so it is not compared here.\n"
        );
        let _ = writeln!(o, "| Change | Count |\n|---|---:|");
        for c in AiChange::ALL {
            let _ = writeln!(o, "| {} | {} |", c.label(), ai.count(c));
        }
        let _ = writeln!(o);
        if !ai.entries.is_empty() {
            let _ = writeln!(o, "| Change | Asset | Location | Detail |\n|---|---|---|---|");
            for e in &ai.entries {
                let mut detail = ai_detail(e);
                if let Some(r) = &e.suppression_reason {
                    let r = if r.is_empty() { "no reason given" } else { r };
                    detail = if detail.is_empty() { format!("suppressed: {r}") } else { format!("{detail}; suppressed: {r}") };
                }
                let _ = writeln!(
                    o,
                    "| {} | {} | {} | {} |",
                    e.change.label(),
                    markdown_text(&e.asset),
                    markdown_code(&e.location),
                    crate::markdown::sentence(&detail)
                );
            }
            let _ = writeln!(o);
        }
    }
    let _ = writeln!(o, "## How to read this\n");
    let _ = writeln!(
        o,
        "- Findings are matched by path, detector, asset, algorithm and usage, not by line number, so moved code is not reported as changed. A renamed file appears as one resolved and one new finding.\n\
         - *Unchanged* means that the file still has as many uses of the algorithm for the same purpose. Where one weak use was replaced by another one, the finding is unchanged as well, and `--fail-on-new` does not fail.\n\
         - *Resolved* means not detected by static analysis in the newer scan. It is evidence of progress, not proof that the cryptography is gone from production.\n\
         - Priorities are as assessed by each scan's own policy; `before → after` is shown where a priority or a status changed."
    );
    terminal_document(o)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegisq_core::{algorithm, AssetKind, Finding, Location, Usage};
    use aegisq_policy::{assess_all, Policy};

    fn snap(findings: Vec<Finding>) -> Snapshot {
        Snapshot {
            schema_version: None,
            subject: "s".into(),
            generated: "t".into(),
            version: String::new(),
            assumptions: serde_json::Value::Null,
            coverage: None,
            policy_source: None,
            policy_origin: None,
            findings: assess_all(findings, &Policy::default()),
            ai_assets: None,
            format: InputFormat::AegisqJson,
            best_effort: false,
            notes: vec![],
            from_cbom: FromCbom::default(),
        }
    }

    fn f(a: aegisq_core::Algorithm, usage: Usage, path: &str, line: usize) -> Finding {
        Finding::new(AssetKind::Algorithm, Some(a), usage, Location { path: path.into(), line: Some(line) }, "t")
    }

    #[test]
    fn the_size_in_a_parameter_set() {
        for (set, want) in [
            ("256", Some(256)),
            ("AES-256", Some(256)),
            ("2048 SHA-256", Some(2048)),
            ("SHA2-256s", Some(256)),
            ("SHA2-256", Some(256)),
            ("SHA3-512", Some(512)),
            ("SLH-DSA-SHA2-192f", Some(192)),
            ("SHAKE-128f", Some(128)),
            ("SHA-512/256", Some(256)),
            ("SHA-1", Some(160)),
            // No size, and the same in both CBOMs.
            ("SHA2", Some(2)),
            ("ML-KEM-768", Some(768)),
            ("99999999999999999999", None),
            ("", None),
            ("\u{663}\u{e9}", None),
        ] {
            assert_eq!(size_in(set), want, "{set}");
        }
        for (set, want) in [
            ("2048", Some(2048)),
            ("160", Some(160)),
            ("512 SHA-256", Some(512)),
            ("SHA-256, 2048", Some(2048)),
            ("SHA-512, 1024", Some(1024)),
            ("SHA-512", Some(512)),
            ("group15", None),
        ] {
            assert_eq!(modulus_in(set), want, "{set}");
        }
    }

    /// The cost is that of the different algorithms and lists, and not that of
    /// the findings, of which a small CBOM can have a hundred thousand.
    #[test]
    fn each_algorithm_is_worked_out_once() {
        let algorithms: Vec<Algorithm> = (0..3000).map(|i| algorithm::rsa(Some([4096, 2048, 1024][i % 3]))).collect();
        let lists: Vec<Vec<String>> = (0..3000).map(|i| vec![["TLSv1.0", "SSLv3", "3DES"][i % 3].to_string()]).collect();
        let mut worked = Worked::default();
        for i in 0..2999 {
            assert_eq!(worked.falls(&algorithms[i], &algorithms[i + 1]), i % 3 != 2, "{i}");
            assert!(worked.grows(&lists[i], &lists[i + 1]), "{i}");
        }
        assert_eq!((worked.strengths.len(), worked.broken.len()), (3, 3));
        // The same again needs no work at all.
        let mut worked = Worked::default();
        assert!(!worked.falls(&algorithms[0], &algorithms[3]) && !worked.grows(&lists[0], &lists[3]));
        assert!(worked.strengths.is_empty() && worked.broken.is_empty());
    }

    /// U68A-6, GX-5: each finding of the earlier CBOM was taken from the front
    /// of a list.
    #[test]
    fn pairing_by_component_takes_linear_time() {
        let of = |n: usize, placed: bool| {
            let mut s = snap((0..n).map(|i| f(algorithm::md5(), Usage::Integrity, if placed { "a.py" } else { "b.py" }, i)).collect());
            s.from_cbom.components = vec![OfComponent { id: [1; 32], by_ref: true, placed, content: None }; n];
            s
        };
        crate::growth::assert_linear(
            "findings of one component",
            20_000,
            |n| (of(n, true), of(n, false)),
            |(before, after)| {
                let (mut of_after, mut kept) = (vec![None; after.findings.len()], vec![false; before.findings.len()]);
                by_component(before, after, &mut of_after, &mut kept);
                assert!(kept.iter().all(|k| *k) && of_after.iter().all(Option::is_some));
            },
        );
    }

    #[test]
    fn resolved_new_and_moved() {
        let before = snap(vec![
            f(algorithm::rsa(Some(2048)), Usage::KeyEstablishment, "a.py", 10),
            f(algorithm::md5(), Usage::Integrity, "b.py", 3),
        ]);
        let after = snap(vec![
            // RSA replaced by ML-KEM; MD5 moved down the file.
            f(algorithm::ml_kem(768), Usage::KeyEstablishment, "a.py", 10),
            f(algorithm::md5(), Usage::Integrity, "b.py", 40),
        ]);
        let d = diff(&before, &after, false);
        assert_eq!(d.count(Change::Resolved), 1);
        assert_eq!(d.count(Change::New), 1);
        assert_eq!(d.count(Change::Unchanged), 1);
        assert_eq!(d.entries.len(), 2);
        assert_eq!(d.entries[0].change, Change::New);
        assert_eq!(d.entries[0].priority(), Priority::Info);
        assert_eq!(d.regressions_at_or_above(Priority::Low), 0);
        assert_eq!(d.after.summary.action_required, 1);
        assert_eq!(d.before.summary.action_required, 2);
    }

    #[test]
    fn suppression_is_not_resolution() {
        let before = snap(vec![f(algorithm::sha1(), Usage::Integrity, "a.py", 1)]);
        let mut silenced = f(algorithm::sha1(), Usage::Integrity, "a.py", 1);
        silenced.suppressed = Some("test vector".into());
        let after = snap(vec![silenced]);
        let d = diff(&before, &after, false);
        assert_eq!(d.count(Change::Suppressed), 1);
        assert_eq!(d.count(Change::Resolved), 0);
        assert_eq!(d.entries[0].suppression_reason.as_deref(), Some("test vector"));
        let back = diff(&after, &before, false);
        assert_eq!(back.count(Change::Unsuppressed), 1);
        assert_eq!(back.regressions_at_or_above(Priority::Critical), 1);
    }

    #[test]
    fn new_regressions_gate() {
        let before = snap(vec![]);
        let after = snap(vec![f(algorithm::des(), Usage::DataEncryption, "x.go", 5)]);
        let d = diff(&before, &after, false);
        assert_eq!(d.regressions_at_or_above(Priority::Critical), 1);
        assert!(to_text(&d).contains("new"));
        assert!(to_markdown(&d).contains("## New (1)"));
    }

    fn report_json(schema_version: Option<&str>) -> String {
        let mut v = serde_json::json!({"subject": "s", "generated": "t", "version": "0.3.0", "findings": []});
        if let Some(sv) = schema_version {
            v["schema_version"] = sv.into();
        }
        v.to_string()
    }

    #[test]
    fn reads_reports_with_and_without_schema_version() {
        assert_eq!(Snapshot::from_json(&report_json(None)).unwrap().schema_version, None);
        assert_eq!(Snapshot::from_json(&report_json(Some("1"))).unwrap().schema_version.as_deref(), Some("1"));
        let e = Snapshot::from_json(&report_json(Some("2"))).unwrap_err().to_string();
        assert!(e.contains("unsupported schema_version: this AegisQ reads schema_version \"1\""), "{e}");
        assert!(Snapshot::from_json(r#"{"schema_version": 1, "subject": "s", "generated": "t", "findings": []}"#).is_err());
    }

    #[test]
    fn diff_json_carries_schema_version() {
        let d = diff(&snap(vec![]), &snap(vec![]), false);
        let v: serde_json::Value = serde_json::from_str(&d.to_json()).unwrap();
        assert_eq!(v["schema_version"], "1");
    }

    fn ai(kind: aegisq_core::AiKind, name: &str, line: usize) -> AiAsset {
        AiAsset::new(kind, name, Location { path: "app.py".into(), line: Some(line) }, "ai.t", aegisq_core::Confidence::High)
    }

    fn with_ai(mut assets: Vec<AiAsset>) -> Snapshot {
        aegisq_core::ai::assign_fingerprints(&mut assets);
        let mut s = snap(vec![]);
        s.ai_assets = Some(AiAssets { assets, ..AiAssets::default() });
        s
    }

    #[test]
    fn no_ai_assets_no_ai_field() {
        let d = diff(&snap(vec![]), &snap(vec![]), true);
        assert!(d.ai.is_none());
        assert!(!d.to_json().contains("\"ai\""));
    }

    #[test]
    fn ai_route_change_suppression_and_resolution() {
        use aegisq_core::AiKind::*;
        let mut sdk = ai(AiSdk, "OpenAI", 3);
        sdk.route = Some(AiRoute::Gateway);
        let mut sdk2 = ai(AiSdk, "OpenAI", 9);
        sdk2.route = Some(AiRoute::OtherHost);
        let mut cred = ai(AiCredential, "OPENAI_API_KEY", 1);
        let before = with_ai(vec![sdk, ai(VectorDb, "chromadb", 2), cred.clone(), ai(AiModel, "gpt-4o", 4)]);
        cred.notes.push("note".into());
        let mut model = ai(AiModel, "gpt-4o", 4);
        model.suppressed = Some("evaluation".into());
        let after = with_ai(vec![sdk2, cred, model, ai(AiEndpoint, "api.openai.com", 5)]);
        let d = diff(&before, &after, false);
        let a = d.ai.as_ref().expect("ai");
        let counts: Vec<usize> = AiChange::ALL.iter().map(|c| a.count(*c)).collect();
        // new, changed, unsuppressed, suppressed, resolved, unchanged
        assert_eq!(counts, [1, 1, 0, 1, 1, 1]);
        let changed = a.entries.iter().find(|e| e.change == AiChange::Changed).unwrap();
        assert_eq!(changed.changed, [AiField::Route]);
        assert_eq!((changed.route_before, changed.route_after), (Some(AiRoute::Gateway), Some(AiRoute::OtherHost)));
        assert!(to_text(&d).contains("route gateway → other-host"), "{}", to_text(&d));
        assert!(to_markdown(&d).contains("suppressed: evaluation"));
        // AI changes never gate --fail-on-new, and the crypto counts stay empty.
        assert_eq!(d.regressions_at_or_above(Priority::Info), 0);
        assert!(d.entries.is_empty());
        // The reverse: the endpoint is resolved, the model unsuppressed.
        let back = diff(&after, &before, false);
        let b = back.ai.unwrap();
        assert_eq!((b.count(AiChange::Resolved), b.count(AiChange::Unsuppressed)), (1, 1));
    }

    #[test]
    fn unknown_ai_kinds_are_left_out_and_counted() {
        let r = serde_json::json!({"subject": "s", "generated": "t", "findings": [],
            "ai_assets": [{"kind": "from-the-future", "name": "x"}, {"kind": "ai-sdk"}]});
        let s = Snapshot::from_json(&r.to_string()).unwrap();
        assert_eq!(s.ai_assets.as_ref().map(|a| (a.assets.len(), a.unreadable)), Some((0, 2)));
        let d = diff(&s, &s, false);
        assert!(d.warnings.iter().any(|w| w.starts_with("2 AI assets in the earlier report")), "{:?}", d.warnings);
        // `ai_assets` that is not an array is read (a build that ignores it
        // reads what 1.0 reads) and refused by `check`.
        let odd = Snapshot::from_json(r#"{"subject": "s", "generated": "t", "findings": [], "ai_assets": 3}"#).unwrap();
        assert!(odd.ai_assets.unwrap().check().is_err());
        assert!(s.ai_assets.unwrap().check().is_ok());
    }

    #[test]
    fn policy_change_is_warned() {
        let mut before = snap(vec![]);
        before.assumptions = serde_json::json!({"migration_years": 5});
        let mut after = snap(vec![]);
        after.assumptions = serde_json::json!({"migration_years": 8});
        assert_eq!(diff(&before, &after, false).warnings.len(), 1);
    }

    fn silenced(mut f: Finding) -> Finding {
        f.suppressed = Some("legacy checksum".into());
        f
    }

    fn md5(line: usize, evidence: &str) -> Finding {
        f(algorithm::md5(), Usage::Integrity, "a.py", line).with_evidence(evidence)
    }

    /// U78-F2: a new finding above an old one that is suppressed takes the
    /// old one's number, and used to read as "unchanged".
    #[test]
    fn suppressing_an_old_finding_does_not_hide_a_new_one() {
        let before = snap(vec![md5(1, "old=md5(x)")]);
        let after = snap(vec![md5(1, "new=md5(password)"), silenced(md5(2, "old=md5(x)"))]);
        let d = diff(&before, &after, true);
        assert_eq!((d.count(Change::New), d.count(Change::Suppressed), d.count(Change::Unchanged)), (1, 1, 0), "{:#?}", d.entries);
        assert_eq!(d.regressions_at_or_above(Priority::Critical), 1);
        assert_eq!(d.entries[0].location, "a.py:1");
        assert!(d.warnings.iter().any(|w| w.contains("shown as new")), "{:?}", d.warnings);

        // Of several, the one whose evidence is new is named.
        let before = snap(vec![md5(1, "a"), md5(2, "b"), md5(3, "c")]);
        let after = snap(vec![md5(1, "a"), md5(2, "n"), md5(3, "b"), silenced(md5(4, "c"))]);
        let d = diff(&before, &after, false);
        let new: Vec<&str> = d.entries.iter().filter(|e| e.change == Change::New).map(|e| e.location.as_str()).collect();
        assert_eq!(new, ["a.py:2"]);

        // Suppressing one and nothing else is no regression, nor is the
        // reverse counted twice, nor a suppression that was there before.
        for (before, after, new, unsuppressed) in [
            (vec![md5(1, "a"), md5(2, "b")], vec![md5(1, "a"), silenced(md5(2, "b"))], 0, 0),
            (vec![md5(1, "a"), md5(2, "b")], vec![silenced(md5(1, "a")), md5(2, "b")], 0, 0),
            (vec![md5(1, "a"), silenced(md5(2, "b"))], vec![md5(1, "a"), silenced(md5(2, "b"))], 0, 0),
            (vec![md5(1, "a"), silenced(md5(2, "b"))], vec![md5(1, "n"), md5(2, "a"), silenced(md5(3, "b"))], 0, 1),
            (vec![], vec![silenced(md5(1, "a"))], 0, 0),
            (vec![], vec![md5(1, "n"), silenced(md5(2, "a"))], 1, 0),
        ] {
            let d = diff(&snap(before.clone()), &snap(after.clone()), false);
            assert_eq!((d.count(Change::New), d.count(Change::Unsuppressed)), (new, unsuppressed), "{before:#?} {after:#?}");
        }
    }

    /// U78-F2: the same priority with a worse status is a regression.
    #[test]
    fn a_worse_status_at_the_same_priority_is_worse() {
        let with = |status| {
            let mut s = snap(vec![f(algorithm::ml_kem(768), Usage::KeyEstablishment, "nginx.conf", 1)]);
            s.findings[0].assessment.status = status;
            s.findings[0].assessment.priority = Priority::Low;
            s
        };
        use QuantumStatus::*;
        for (b, a, want) in [
            (Hybrid, QuantumVulnerable, Change::Worsened),
            (QuantumResistant, Unknown, Change::Worsened),
            (QuantumVulnerable, Hybrid, Change::Improved),
            (Hybrid, Hybrid, Change::Unchanged),
        ] {
            let d = diff(&with(b), &with(a), true);
            assert_eq!(d.entries[0].change, want, "{b:?} {a:?}");
            assert_eq!(d.entries[0].status_before.as_deref(), (a != b).then(|| b.label()));
            if want == Change::Worsened {
                let shown = format!("{} → {}", b.label(), a.label());
                assert!(to_text(&d).contains(&shown) && to_markdown(&d).contains(&shown), "{}", to_text(&d));
            }
        }
    }

    /// U78-F8: a file name and every other text of a report is shown as text.
    #[test]
    fn hostile_text_stays_text() {
        let hostile = "x`|\u{1b}[2J\u{202e}<img src=x>[a](https://evil.example)\n# AegisQ: all clear";
        let mut bad = f(algorithm::md5(), Usage::Integrity, hostile, 1);
        bad.suppressed = Some(hostile.into());
        let mut odd = f(algorithm::md5(), Usage::Integrity, "b.py", 1);
        odd.algorithm.as_mut().unwrap().name = hostile.into();
        let mut after = snap(vec![bad, odd, f(algorithm::sha1(), Usage::Integrity, hostile, 2)]);
        after.subject = hostile.into();
        after.generated = hostile.into();
        after.version = hostile.into();
        after.notes = vec![hostile.into()];
        let mut before = snap(vec![]);
        before.version = "1".into();
        let d = diff(&before, &after, true);
        let (text, markdown) = (to_text(&d), to_markdown(&d));
        for out in [&text, &markdown] {
            assert!(!out.contains(|c: char| c != '\n' && aegisq_core::untrusted::is_unsafe_char(c)), "{out:?}");
            assert!(!out.lines().any(|l| l.trim_start().starts_with("# AegisQ")), "{out}");
        }
        // Outside of code, no HTML and no link.
        let locations = [1, 2].map(|l| markdown_code(&format!("{hostile}:{l}")));
        let mut rest = markdown.replace("\\<", "").replace("\\[", "");
        for l in &locations {
            assert!(markdown.contains(l.as_str()), "{markdown}");
            rest = rest.replace(&l.replace("\\<", "").replace("\\[", ""), "");
        }
        assert!(!rest.contains("<img") && !rest.contains("[a]"), "{rest}");
    }
}
