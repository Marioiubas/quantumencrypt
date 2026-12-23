//! Which recorded fuzzing hours count towards the 24 CPU-hours per target
//! (fuzz/QUALIFICATION.md). `fuzz-ledger status` asks here for every target of
//! every ledger; whatever does not count is still listed, with the reason.
//!
//! A target's time in a ledger counts only if
//!
//! 1. the ledger is not a ComputeMesh one (a worker's own claims, kept apart
//!    by the owner's decision of 2026-12-22);
//! 2. it was fuzzed at the frozen implementation candidate;
//! 3. its worker is listed in fuzz/WORKERS.toml, which only the owner edits;
//! 4. the CPU time was measured from outside the fuzzer (`fuzz-ledger run`
//!    reads it from the kernel), not taken from the fuzzer's own summary;
//! 5. for a remote worker, a record made by someone other than the job covers
//!    that time. For `github-hosted`, that is GitHub's record of the job;
//! 6. the run did not crash or fail, and the run is not counted already.
//!
//! What counts is the smallest of the CPU time, the elapsed time and, for a
//! remote worker, the time the monitor saw.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::Deserialize;
use serde_json::Value;

use crate::common::read_capped;

pub(crate) const WORKERS: &str = "fuzz/WORKERS.toml";
pub(crate) const MONITORS: &str = "fuzz/ledgers/monitor";
const MAX_FILE: u64 = 16 << 20;
/// Seconds by which a run may outlast the step that ran it: GitHub's times
/// have no fraction.
const STEP_SLACK: f64 = 2.0;

/// How a worker is watched. Another kind of remote worker needs its own check
/// here before the owner can list one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Class {
    /// A machine the owner controls; the record is made there.
    Local,
    /// GitHub-hosted Actions runners; GitHub records every job.
    GithubHosted,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Worker {
    id: String,
    class: Class,
    monitoring: String,
    approved_by: String,
    approved_on: toml::value::Datetime,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkersFile {
    #[serde(default)]
    worker: Vec<Worker>,
}

/// What the ledgers are judged against. The default lets nothing count.
#[derive(Default)]
pub(crate) struct Basis {
    candidate: String,
    workers: BTreeMap<String, Worker>,
    monitors: BTreeMap<String, Value>,
}

fn workers(text: &str) -> Result<BTreeMap<String, Worker>, String> {
    let file: WorkersFile = toml::from_str(text).map_err(|e| format!("{WORKERS}: {e}"))?;
    let mut out = BTreeMap::new();
    for w in file.worker {
        for (key, v) in [("id", &w.id), ("monitoring", &w.monitoring), ("approved_by", &w.approved_by)] {
            if v.trim().is_empty() {
                return Err(format!("{WORKERS}: a worker without {key}"));
            }
        }
        if w.approved_on.date.is_none() {
            return Err(format!("{WORKERS}: {}: approved_on is not a date", w.id));
        }
        let id = w.id.clone();
        if out.insert(id.clone(), w).is_some() {
            return Err(format!("{WORKERS}: {id} is listed twice"));
        }
    }
    Ok(out)
}

impl Basis {
    pub(crate) fn load(root: &Path) -> Result<Basis, String> {
        let text = |p: &str| -> Result<String, String> {
            String::from_utf8(read_capped(&root.join(p), MAX_FILE)?).map_err(|e| format!("{p}: {e}"))
        };
        let mut monitors = BTreeMap::new();
        if let Ok(dir) = std::fs::read_dir(root.join(MONITORS)) {
            for entry in dir {
                let path = entry.map_err(|e| format!("{MONITORS}: {e}"))?.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let raw = read_capped(&path, MAX_FILE)?;
                let v = serde_json::from_slice(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
                monitors.insert(path.file_stem().unwrap_or_default().to_string_lossy().into_owned(), v);
            }
        }
        Ok(Basis { candidate: crate::candidate::pinned(root)?, workers: workers(&text(WORKERS)?)?, monitors })
    }

    /// Whether the ledger was made at the frozen candidate.
    pub(crate) fn at_candidate(&self, ledger: &Value) -> bool {
        !self.candidate.is_empty() && ledger.get("implementation_sha256").and_then(Value::as_str) == Some(&self.candidate)
    }

    /// The seconds of `target` in `ledger` that count, or why none does.
    /// `runs` holds the (run, target) pairs that counted so far.
    pub(crate) fn seconds(
        &self,
        ledger: &Value,
        target: &str,
        record: &Value,
        runs: &mut BTreeSet<(String, String)>,
    ) -> Result<f64, String> {
        let text = |k: &str| ledger.get(k).and_then(Value::as_str).unwrap_or("");
        if text("event") == crate::fuzz_campaign::EVENT {
            return Err("a ComputeMesh worker's own claim".into());
        }
        let number = |k: &str| record.get(k).and_then(Value::as_f64).filter(|x| x.is_finite() && *x >= 0.0);
        let (Some(cpu), Some(wall)) = (number("cpu_seconds"), number("wall_seconds")) else {
            return Err("CPU time not measured (the fuzzer's own elapsed time only)".into());
        };
        if !self.at_candidate(ledger) {
            return Err("not at the frozen candidate".into());
        }
        let id = text("worker");
        let Some(worker) = self.workers.get(id) else {
            return Err(format!("worker {id:?} is not listed in {WORKERS}"));
        };
        if record.get("exit_status").and_then(Value::as_i64) != Some(0) {
            return Err("the run crashed or failed".into());
        }
        let mut counted = cpu.min(wall);
        if worker.class == Class::GithubHosted {
            let seen = self.github_step(ledger, target)?;
            if wall > seen + STEP_SLACK {
                return Err(format!("claims {wall:.0} s, and GitHub recorded a step of {seen:.0} s"));
            }
            counted = counted.min(seen);
        }
        // The same run again, or the same measurement under another run ID.
        let field = |k: &str| record.get(k).and_then(Value::as_str).unwrap_or("");
        let measurement = format!("{id} {} {} {}", field("started_at"), field("finished_at"), field("binary_sha256"));
        if field("started_at").is_empty() || field("finished_at").is_empty() {
            return Err("no start and end time".into());
        }
        let new_run = runs.insert((format!("run {}", text("run_id")), target.to_string()));
        if !(runs.insert((measurement, target.to_string())) && new_run) {
            return Err(format!("run {} is counted already", text("run_id")));
        }
        Ok(counted)
    }

    /// How long GitHub saw the fuzzing step of `target` run, from its record
    /// of the run's jobs. The record must be of this run, attempt and commit,
    /// and of a job that succeeded on a runner of GitHub's.
    fn github_step(&self, ledger: &Value, target: &str) -> Result<f64, String> {
        let run = ledger.get("run_id").and_then(Value::as_str).unwrap_or("");
        let no = |why: &str| format!("GitHub's record of run {run}: {why}");
        let record = self.monitors.get(run).ok_or_else(|| format!("no monitor record {MONITORS}/{run}.json"))?;
        let (id, attempt) = run
            .split_once('.')
            .and_then(|(r, a)| Some((r.parse::<u64>().ok()?, a.parse::<u64>().ok()?)))
            .ok_or_else(|| no("not RUN.ATTEMPT"))?;
        let name = format!("Fuzz {target}");
        let mut jobs = record.get("jobs").and_then(Value::as_array).into_iter().flatten().filter(|j| j["name"] == name.as_str());
        let (Some(job), None) = (jobs.next(), jobs.next()) else { return Err(no(&format!("not exactly one job {name:?}"))) };
        if job["run_id"].as_u64() != Some(id) || job["run_attempt"].as_u64() != Some(attempt) {
            return Err(no("the job is of another run or attempt"));
        }
        if job["head_sha"].as_str().is_none() || job["head_sha"] != ledger["commit"] {
            return Err(no("the job ran another commit"));
        }
        if job["conclusion"] != "success" {
            return Err(no("the job did not succeed"));
        }
        if job["runner_group_name"] != "GitHub Actions" {
            return Err(no("the job did not run on a GitHub-hosted runner"));
        }
        let steps = job["steps"].as_array().into_iter().flatten();
        let mut steps = steps.filter(|s| s["name"].as_str().is_some_and(|n| n.starts_with("Fuzz ") && n.ends_with(" s")));
        let (Some(step), None) = (steps.next(), steps.next()) else { return Err(no("not exactly one fuzzing step")) };
        let at = |k: &str| step[k].as_str().and_then(unix_seconds);
        match (at("started_at"), at("completed_at")) {
            (Some(a), Some(b)) if b >= a => Ok((b - a) as f64),
            _ => Err(no("the fuzzing step has no times")),
        }
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ`, as GitHub writes times, in Unix seconds.
fn unix_seconds(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let shape = b.len() == 20 && [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':'), (19, b'Z')].iter().all(|&(i, c)| b[i] == c);
    if !shape || !s.is_ascii() {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r).filter(|t| t.bytes().all(|c| c.is_ascii_digit()))?.parse::<u16>().ok();
    let small = |r| n(r).and_then(|x| u8::try_from(x).ok());
    let date = time::Date::from_calendar_date(i32::from(n(0..4)?), time::Month::try_from(small(5..7)?).ok()?, small(8..10)?).ok()?;
    let time = time::Time::from_hms(small(11..13)?, small(14..16)?, small(17..19)?).ok()?;
    Some(time::OffsetDateTime::new_utc(date, time).unix_timestamp())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    const LISTED: &str = r#"
[[worker]]
id = "bench-1"
class = "local"
monitoring = "the owner's machine"
approved_by = "Test Owner"
approved_on = 2027-01-01

[[worker]]
id = "github-hosted"
class = "github-hosted"
monitoring = "GitHub's record of each job"
approved_by = "Test Owner"
approved_on = 2027-01-01
"#;

    fn job() -> Value {
        json!({"jobs": [
            {"name": "Select targets"},
            {"name": "Fuzz jar", "run_id": 7, "run_attempt": 1, "head_sha": "c1", "conclusion": "success", "runner_group_name": "GitHub Actions",
             "steps": [{"name": "Build", "started_at": "2027-01-01T00:00:00Z", "completed_at": "2027-01-01T00:10:00Z"},
                       {"name": "Fuzz 3600 s", "started_at": "2027-01-01T23:30:00Z", "completed_at": "2027-01-02T00:30:01Z"}]},
        ]})
    }

    pub(crate) fn basis() -> Basis {
        Basis { candidate: "f".repeat(64), workers: workers(LISTED).unwrap(), monitors: BTreeMap::from([("7.1".to_string(), job())]) }
    }

    pub(crate) fn ledger(worker: &str, run: &str) -> Value {
        json!({"event": "workflow_dispatch", "run_id": run, "commit": "c1", "worker": worker, "implementation_sha256": "f".repeat(64),
               "targets": {"jar": {"seconds": 3600, "exit_status": 0, "cpu_seconds": 3590.5, "wall_seconds": 3601.2,
                                   "started_at": "2027-01-01T23:30:00Z", "finished_at": format!("2027-01-02T00:30:01Z ({run})"), "binary_sha256": "b"}}})
    }

    fn judge(b: &Basis, l: &Value) -> Result<f64, String> {
        b.seconds(l, "jar", &l["targets"]["jar"], &mut BTreeSet::new())
    }

    #[test]
    fn measured_time_on_a_listed_worker_counts() {
        assert_eq!(judge(&basis(), &ledger("bench-1", "r1")), Ok(3590.5));
        assert_eq!(judge(&basis(), &ledger("github-hosted", "7.1")), Ok(3590.5));
        // The least of the measures: many threads do not make more hours.
        let mut l = ledger("bench-1", "r1");
        l["targets"]["jar"]["cpu_seconds"] = json!(9000.0);
        assert_eq!(judge(&basis(), &l), Ok(3601.2));
        // Counted once.
        let (b, l, mut runs) = (basis(), ledger("bench-1", "r1"), BTreeSet::new());
        assert!(b.seconds(&l, "jar", &l["targets"]["jar"], &mut runs).is_ok());
        assert!(b.seconds(&l, "jar", &l["targets"]["jar"], &mut runs).unwrap_err().contains("counted already"));
        // Also when the copy has another run ID.
        let mut copy = l.clone();
        copy["run_id"] = json!("r2");
        assert!(b.seconds(&copy, "jar", &copy["targets"]["jar"], &mut runs).unwrap_err().contains("counted already"));
        // The control: another run of the same worker counts.
        let other = ledger("bench-1", "r3");
        assert!(b.seconds(&other, "jar", &other["targets"]["jar"], &mut runs).is_ok());
    }

    #[test]
    fn nothing_else_counts() {
        type Edit = fn(&mut Value);
        let cases: [(&str, Edit); 11] = [
            ("no start and end", |l| l["targets"]["jar"]["started_at"] = Value::Null),
            ("ComputeMesh", |l| l["event"] = json!("computemesh")),
            ("not measured", |l| l["targets"]["jar"]["cpu_seconds"] = Value::Null),
            ("not measured", |l| l["targets"]["jar"]["wall_seconds"] = json!(-1.0)),
            ("not measured", |l| l["targets"]["jar"]["cpu_seconds"] = json!("3600")),
            ("frozen candidate", |l| l["implementation_sha256"] = json!("e".repeat(64))),
            ("frozen candidate", |l| l["implementation_sha256"] = Value::Null),
            ("not listed", |l| l["worker"] = json!("someone-else")),
            ("not listed", |l| l["worker"] = Value::Null),
            ("crashed or failed", |l| l["targets"]["jar"]["exit_status"] = json!(77)),
            ("no monitor record", |l| l["run_id"] = json!("8.1")),
        ];
        for (want, edit) in cases {
            let mut l = ledger("github-hosted", "7.1");
            edit(&mut l);
            let e = judge(&basis(), &l).unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
        }
        assert!(judge(&Basis::default(), &ledger("bench-1", "r1")).is_err(), "nothing counts without a candidate and workers");
    }

    #[test]
    fn a_remote_run_counts_only_as_github_recorded_it() {
        type Edit = fn(&mut Value);
        let cases: [(&str, Edit); 11] = [
            ("another run", |j| j["run_id"] = json!(8)),
            ("another run", |j| j["run_attempt"] = json!(2)),
            ("another commit", |j| j["head_sha"] = json!("c2")),
            ("another commit", |j| j["head_sha"] = Value::Null),
            ("did not succeed", |j| j["conclusion"] = json!("failure")),
            ("GitHub-hosted", |j| j["runner_group_name"] = json!("Default")),
            ("GitHub recorded a step of 60 s", |j| j["steps"][1]["completed_at"] = json!("2027-01-01T23:31:00Z")),
            ("has no times", |j| j["steps"][1]["completed_at"] = Value::Null),
            ("has no times", |j| j["steps"][1]["completed_at"] = json!("2027-01-01T23:00:00Z")),
            ("one fuzzing step", |j| j["steps"][1]["name"] = json!("Sleep")),
            ("exactly one job", |j| j["name"] = json!("Fuzz oci")),
        ];
        for (want, edit) in cases {
            let mut b = basis();
            edit(&mut b.monitors.get_mut("7.1").unwrap()["jobs"][1]);
            let e = judge(&b, &ledger("github-hosted", "7.1")).unwrap_err();
            assert!(e.contains(want), "{want}: {e}");
        }
        let mut b = basis();
        let twin = b.monitors["7.1"]["jobs"][1].clone();
        b.monitors.get_mut("7.1").unwrap()["jobs"].as_array_mut().unwrap().push(twin);
        assert!(judge(&b, &ledger("github-hosted", "7.1")).unwrap_err().contains("exactly one job"));
    }

    /// The committed hosted runs, against GitHub's own records as committed.
    /// The worker list here is the test's: it says that the records fit, not
    /// that the hours count.
    #[test]
    fn the_committed_hosted_runs_fit_githubs_records() {
        let root = crate::common::repo();
        let mut b = Basis::load(&root).unwrap();
        b.workers = workers(LISTED).unwrap();
        assert!(!b.monitors.is_empty());
        for run in b.monitors.keys() {
            let raw = std::fs::read(root.join(format!("fuzz/ledgers/workflow_dispatch-{run}.json"))).unwrap();
            let mut l: Value = serde_json::from_slice(&raw).unwrap();
            // Whatever the candidate is by now, the run named its own.
            b.candidate = l["implementation_sha256"].as_str().unwrap().to_string();
            // A run that crashed never counts, whatever GitHub recorded.
            let (names, crashed): (Vec<String>, Vec<String>) = {
                let targets = l["targets"].as_object().unwrap();
                targets.keys().cloned().partition(|t| targets[t]["exit_status"] == json!(0))
            };
            for t in &crashed {
                assert!(b.seconds(&l, t, &l["targets"][t], &mut BTreeSet::new()).is_err(), "{run} {t}");
            }
            assert!(names.len() >= 30, "{run}");
            for t in &names {
                let s = b.seconds(&l, t, &l["targets"][t], &mut BTreeSet::new()).unwrap();
                assert!(s > 0.0, "{run} {t}");
                // The same run claiming a day is refused.
                l["targets"][t]["wall_seconds"] = json!(86400.0);
                l["targets"][t]["cpu_seconds"] = json!(86400.0);
                let e = b.seconds(&l, t, &l["targets"][t], &mut BTreeSet::new()).unwrap_err();
                assert!(e.contains("GitHub recorded a step"), "{run} {t}: {e}");
            }
        }
    }

    #[test]
    fn a_worker_needs_an_approval_and_a_known_kind_of_monitoring() {
        assert!(workers("").unwrap().is_empty());
        for (from, to) in [
            ("approved_by = \"Test Owner\"\n", ""),
            ("approved_by = \"Test Owner\"", "approved_by = \" \""),
            ("approved_on = 2027-01-01\n", ""),
            ("approved_on = 2027-01-01", "approved_on = 10:00:00"),
            ("class = \"local\"", "class = \"computemesh\""),
            ("id = \"bench-1\"", "id = \"github-hosted\""),
            ("class = \"local\"", "class = \"local\"\ntrusted = true"),
        ] {
            assert!(LISTED.contains(from));
            assert!(workers(&LISTED.replacen(from, to, 1)).is_err(), "{from} -> {to}");
        }
    }

    #[test]
    fn github_times_are_read() {
        assert_eq!(unix_seconds("1970-01-02T00:00:01Z"), Some(86401));
        assert_eq!(unix_seconds("2026-12-08T02:06:19Z").unwrap() - unix_seconds("2026-12-08T02:05:47Z").unwrap(), 32);
        for bad in
            ["", "2026-13-08T02:06:19Z", "2026-12-08T02:06:19", "2026-12-08 02:06:19Z", "2026-12-08T25:06:19Z", "+026-12-08T02:06:19Z"]
        {
            assert_eq!(unix_seconds(bad), None, "{bad}");
        }
    }
}
