//! What `aegisq diff` calls the same finding (U78b-1), what a suppressed
//! finding can hide (U78b-5), and when two scans did not cover the same
//! (U78b-4, U78b-10).

use aegisq_core::{algorithm, Algorithm, AssetKind, Finding, KeyMaterialKind, Location, Usage};
use aegisq_policy::evidence::TargetKind;
use aegisq_policy::{assess_all, AssessedFinding, Policy, Priority};
use aegisq_report::cbom::to_cbom_reproducible;
use aegisq_report::diff::{diff, Change, Diff, Snapshot};
use aegisq_report::{Coverage, Report, Scope};
use serde_json::{json, Value};

/// The detector whose fingerprints [`CHOSEN`] was made for.
const DETECTOR: &str = "py.hashlib";

/// A file name chosen so that an MD5 finding in it has the fingerprint of
/// the first one of `a.py`.
const CHOSEN: &str = "vendor_7gvxxfl77x274yd5erlhgn7uet3sia.py";

fn md5(path: &str, line: usize, evidence: &str) -> Finding {
    let at = Location { path: path.into(), line: Some(line) };
    Finding::new(AssetKind::Algorithm, Some(algorithm::md5()), Usage::Integrity, at, DETECTOR).with_evidence(evidence)
}

fn silenced(mut f: Finding) -> Finding {
    f.suppressed = Some("legacy".into());
    f
}

fn assessed(findings: Vec<Finding>, policy: &Policy) -> Report {
    Report::new("app".into(), "2026-01-01T00:00:00Z".into(), policy, None, assess_all(findings, policy), json!({}), vec![])
}

fn report(findings: Vec<Finding>) -> Report {
    assessed(findings, &Policy::default())
}

fn native(r: &Report) -> Snapshot {
    Snapshot::from_bytes(r.to_json().as_bytes()).unwrap()
}

fn cbom(r: &Report) -> Snapshot {
    Snapshot::from_bytes(&serde_json::to_vec(&to_cbom_reproducible(r)).unwrap()).unwrap()
}

/// A CBOM as an AegisQ before 1.1 wrote it: without what was added since.
fn old_cbom(r: &Report) -> Snapshot {
    let mut doc = to_cbom_reproducible(r);
    for c in doc["components"].as_array_mut().unwrap() {
        for p in c["properties"].as_array_mut().into_iter().flatten().filter(|p| p["name"] == "aegisq:occurrenceIdentity") {
            let mut id: Value = serde_json::from_str(p["value"].as_str().unwrap()).unwrap();
            id.as_object_mut().unwrap().remove("evidence");
            p["value"] = id.to_string().into();
        }
    }
    let properties = doc["metadata"]["properties"].as_array_mut().unwrap();
    properties.retain(|p| p["name"] != "aegisq:mosca.assumptionsSha256");
    Snapshot::from_bytes(doc.to_string().as_bytes()).unwrap()
}

/// Every pair of formats of two reports.
fn each(before: &Report, after: &Report, check: impl Fn(&Diff, &str)) {
    for (b, x) in [(native(before), "json"), (cbom(before), "cbom"), (old_cbom(before), "old cbom")] {
        for (a, y) in [(native(after), "json"), (cbom(after), "cbom"), (old_cbom(after), "old cbom")] {
            check(&diff(&b, &a, true), &format!("{x} -> {y}"));
        }
    }
}

fn counts(d: &Diff) -> [usize; 4] {
    [Change::New, Change::Resolved, Change::Unchanged, Change::Suppressed].map(|c| d.count(c))
}

#[test]
fn a_file_name_chosen_for_a_fingerprint_hides_nothing() {
    let fingerprint = |f: &Finding| report(vec![f.clone()]).findings[0].fingerprint.clone();
    let (old, new) = (md5("a.py", 3, "md5(x)"), md5(CHOSEN, 3, "md5(password)"));
    assert_eq!(fingerprint(&old), fingerprint(&new), "the pair no longer collides, so this tests nothing");

    // Beside the old finding (a CBOM of both would have one fingerprint
    // twice, and is refused), and in its place.
    let d = diff(&native(&report(vec![old.clone()])), &native(&report(vec![old.clone(), new.clone()])), true);
    assert_eq!(counts(&d), [1, 0, 1, 0], "{:#?}", d.entries);
    each(&report(vec![old]), &report(vec![new]), |d, which| {
        assert_eq!(counts(d), [1, 1, 0, 0], "{which}: {:#?}", d.entries);
        assert!(d.regressions_at_or_above(Priority::Info) == 1 && d.entries[0].location.starts_with(CHOSEN), "{which}");
        assert!(d.warnings.iter().any(|w| w.contains("have the fingerprint of an earlier finding")), "{which}: {:?}", d.warnings);
    });
}

#[test]
fn equal_findings_are_matched_by_number() {
    let many = |n: usize| report((1..=n).map(|l| md5("a.py", l, "md5(x)")).collect());
    each(&many(5), &many(5), |d, which| assert_eq!(counts(d), [0, 0, 5, 0], "{which}"));
    each(&many(5), &many(7), |d, which| assert_eq!(counts(d), [2, 0, 5, 0], "{which}"));
    each(&many(7), &many(5), |d, which| assert_eq!(counts(d), [0, 2, 5, 0], "{which}"));
}

#[test]
fn a_new_finding_behind_a_new_suppression_is_new_when_an_old_one_leaves() {
    let before = report(vec![md5("a.py", 1, "old = md5(x)"), silenced(md5("a.py", 2, "leg = md5(y)  # aegisq:ignore legacy"))]);
    let after = report(vec![md5("a.py", 1, "new = md5(password)"), silenced(md5("a.py", 2, "old = md5(x)  # aegisq:ignore legacy"))]);
    each(&before, &after, |d, which| {
        if which.contains("old") {
            assert!(d.warnings.iter().any(|w| w.contains("does not say enough to tell")), "{which}: {:?}", d.warnings);
        } else {
            assert_eq!((d.count(Change::New), d.entries[0].location.as_str()), (1, "a.py:1"), "{which}: {:#?}", d.entries);
        }
    });

    // No false alarm: what was suppressed stays so, moves or is edited, and
    // the active finding is the same; or only the active one is edited.
    let base = [md5("a.py", 4, "old = md5(x)"), silenced(md5("a.py", 9, "leg = md5(y)  # aegisq:ignore"))];
    for after in [
        vec![md5("a.py", 4, "old = md5(x)"), silenced(md5("a.py", 9, "leg = md5(y)  # aegisq:ignore a reason"))],
        vec![md5("a.py", 40, "old = md5(x)"), silenced(md5("a.py", 9, "leg = md5(y)  # aegisq:ignore"))],
        vec![md5("a.py", 4, "old = md5(x)"), silenced(md5("a.py", 9, "leg = md5(z)  # aegisq:ignore"))],
        vec![md5("a.py", 4, "renamed = md5(x)"), silenced(md5("a.py", 9, "leg = md5(y)  # aegisq:ignore"))],
    ] {
        each(&report(base.to_vec()), &report(after), |d, which| assert_eq!(d.count(Change::New), 0, "{which}: {:#?}", d.entries));
    }
}

/// No scan suppresses a private key, so a report that says so was changed.
#[test]
fn a_private_key_is_never_suppressed() {
    let asset = AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, format: "PEM".into() };
    let key = Finding::new(asset, None, Usage::Unknown, Location { path: "k.pem".into(), line: Some(1) }, "material.key");
    each(&report(vec![]), &report(vec![silenced(key)]), |d, which| {
        assert_eq!((d.count(Change::New), d.count(Change::Suppressed)), (1, 0), "{which}");
        assert!(d.warnings.iter().any(|w| w.contains("suppresses no private key")), "{which}: {:?}", d.warnings);
    });
}

fn scope() -> Scope {
    Scope {
        statement: String::new(),
        include_vendored: false,
        exclude: vec![],
        include_tfstate: false,
        syntax_analysis: true,
        languages_with_rules: vec!["Go".into(), "Python".into()],
        target: Some(TargetKind::Directory),
        target_path: Some(".".into()),
        kms_exports: Some(0),
    }
}

/// U78b-4: `coverage.scope` of native reports. The statement in a CBOM is
/// tested with the CLI, which writes it.
#[test]
fn a_smaller_later_scope_is_inconclusive() {
    let scanned = |s: Scope| native(&report(vec![]).with_coverage(Coverage::new(s, vec![], vec![])));
    let excluded = |p: &[&str]| scanned(Scope { exclude: p.iter().map(|s| s.to_string()).collect(), ..scope() });
    for (before, after, reasons) in [
        (excluded(&[]), excluded(&[]), 0),
        (excluded(&["gen/**"]), excluded(&["gen/**"]), 0),
        (excluded(&["gen/**"]), excluded(&[]), 0),
        (excluded(&[]), excluded(&["gen/**"]), 1),
        (excluded(&["gen/**"]), excluded(&["src/**"]), 1),
        (scanned(scope()), scanned(Scope { syntax_analysis: false, ..scope() }), 1),
        (scanned(Scope { include_vendored: true, include_tfstate: true, ..scope() }), scanned(scope()), 2),
        (scanned(scope()), scanned(Scope { languages_with_rules: vec!["Go".into()], ..scope() }), 1),
        // V8-1: a part of the tree, and fewer exports.
        (scanned(scope()), scanned(Scope { target_path: Some("docs".into()), ..scope() }), 1),
        (scanned(Scope { target_path: Some("docs".into()), ..scope() }), scanned(scope()), 0),
        (scanned(Scope { kms_exports: Some(1), ..scope() }), scanned(scope()), 1),
        (native(&report(vec![])), scanned(scope()), 0),
    ] {
        let d = diff(&before, &after, false);
        let got = (d.is_inconclusive(), d.scope_reduced.len(), d.warnings.len());
        assert_eq!(got, (reasons > 0, reasons, usize::from(reasons > 0)), "{:?}", d.warnings);
    }
    // In no repository, or of an older AegisQ: a warning, no verdict.
    let nowhere = Scope { target_path: None, ..scope() };
    let old = Scope { target: None, target_path: None, ..scope() };
    for (before, after) in
        [(scope(), nowhere.clone()), (nowhere.clone(), nowhere), (old.clone(), scope()), (scope(), old.clone()), (old.clone(), old)]
    {
        let d = diff(&scanned(before), &scanned(after), false);
        assert!(!d.is_inconclusive() && d.warnings.len() == 1 && d.warnings[0].contains("is not known"), "{:?}", d.warnings);
    }
    // One of them does not say: a warning, no verdict.
    let d = diff(&scanned(scope()), &native(&report(vec![])), false);
    assert!(!d.is_inconclusive() && d.warnings.len() == 1, "{:?}", d.warnings);
    let d = diff(&native(&report(vec![])), &excluded(&["secret-name/**"]), false);
    assert!(!d.is_inconclusive() && d.warnings.len() == 1, "{:?}", d.warnings);
    assert!(!d.warnings[0].contains("secret-name"));
}

/// U78b-10: other assumptions are seen whatever the two formats are.
#[test]
fn other_assumptions_are_seen_in_a_cbom() {
    let mut zero = Policy::default();
    zero.defaults.data_lifetime_years = 0.0;
    let mut lax = Policy::default();
    lax.thresholds.high = 0.99;
    let one = || vec![md5("a.py", 1, "md5(x)")];
    let warned = |d: &Diff| d.warnings.iter().any(|w| w.contains("policy assumptions"));
    each(&report(one()), &report(one()), |d, which| assert!(!warned(d), "{which}: {:?}", d.warnings));
    each(&report(one()), &assessed(one(), &zero), |d, which| assert!(warned(d), "{which}"));
    each(&report(one()), &assessed(one(), &lax), |d, which| assert!(warned(d) || which.contains("old"), "{which}"));
}

/// An unclassified use, two assets on one line and two packages whose names
/// differ in one odd character are in the CBOM, each on its own.
#[test]
fn a_cbom_has_every_finding() {
    let at = |line| Location { path: "a.json".into(), line };
    let unknown = Finding::new(AssetKind::Algorithm, None, Usage::DataEncryption, at(None), "kms.aws").with_evidence("key_spec = x");
    let key = |format: &str| {
        let asset = AssetKind::KeyMaterial { kind: KeyMaterialKind::PublicKey, format: format.into() };
        Finding::new(asset, None, Usage::Unknown, at(Some(3)), "material.key")
    };
    let package = |name: &str| {
        let asset = AssetKind::Library(aegisq_core::LibraryInfo {
            ecosystem: "npm".into(),
            name: name.into(),
            version: None,
            purl: None,
            description: "d".into(),
            experimental: false,
        });
        Finding::new(asset, None::<Algorithm>, Usage::Unknown, at(Some(9)), "manifest.npm")
    };
    let r = report(vec![unknown, key("PEM"), key("DER"), package("@a/b"), package("_a/b")]);
    let of = |s: &Snapshot| {
        let mut v: Vec<(String, String)> = s.findings.iter().map(|f: &AssessedFinding| (f.fingerprint.clone(), f.finding.name())).collect();
        v.sort();
        v
    };
    assert_eq!(of(&cbom(&r)), of(&native(&r)));
    each(&r, &r, |d, which| assert_eq!(counts(d), [0, 0, 5, 0], "{which}: {:#?}", d.entries));
}
