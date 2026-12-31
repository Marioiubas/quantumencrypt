//! `cargo xtask fuzz-ledger`: the fuzz run-hours ledger. Run a local
//! campaign, sum a run, write fuzz/STATUS.md (formerly fuzz/ledger.py).
//!
//! ```text
//! cargo xtask fuzz-ledger run --seconds 300 --jobs 3 --out /tmp/aegisq-fuzz-run
//! cargo xtask fuzz-ledger sum RUN_DIR                  # -> RUN_DIR/fuzz-run-hours.json
//! cargo xtask fuzz-ledger status LEDGER.json... [--write fuzz/STATUS.md]
//! ```
//!
//! A run leaves one run-time-<target>.json per target, the same record the
//! fuzz workflow writes ({"target", "seconds", "exit_status", "event",
//! "commit"}). `sum` turns them into a ledger, fuzz-run-hours.json, which the
//! workflow uploads as an artefact and `run` writes next to its records.
//! `status` reads any number of ledgers (downloaded artefacts and local runs;
//! the same ledger given twice counts once) and regenerates fuzz/STATUS.md:
//! per target, the accumulated fuzzing time, the runs, the open crashes (runs
//! that did not exit 0), and the progress towards the 24 CPU-hours per target
//! that 1.0 needs.
//!
//! Each target is fuzzed by one libFuzzer process (one core). Its `seconds`
//! are the elapsed time libFuzzer itself reports ("Done N runs in S
//! second(s)"), so the time `cargo fuzz run` spends building is not counted;
//! wall time is used only when the log has no such line. With --bin-dir on
//! Linux, `run` also measures the process from outside: `cpu_seconds`, the
//! user and system time the kernel accounts to it, and `wall_seconds`. Only
//! measured time can count towards the goal, and only under the conditions of
//! `fuzz_basis` (fuzz/QUALIFICATION.md); `status` lists the rest as recorded.
//! --worker names the machine as fuzz/WORKERS.toml does. `run` fuzzes up to --jobs targets at a time with
//! `cargo +nightly fuzz run`, or with the binaries in --bin-dir; new corpus
//! inputs go into the run directory, never into fuzz/corpus/, and crash
//! inputs into <run>/artifacts/<target>/.
//!
//! Exit status: 0 done; 1 a target crashed or failed (`run`); 2 on a usage
//! error or an unreadable record or ledger.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::common::{hex, py_str, read_capped, repo, split_flag};
use crate::fuzz_basis::{Basis, WORKERS};

const USAGE: &str = "usage: cargo xtask fuzz-ledger run --seconds N [--jobs N] --out DIR [--bin-dir DIR] [--worker ID] [--target T]...
       cargo xtask fuzz-ledger sum RUN_DIR [--run-id ID] [--event E] [--commit C] [--worker ID]
       cargo xtask fuzz-ledger status [LEDGER...] [--write FILE]";

const GOAL_HOURS: f64 = 24.0;
const MAX_FILE: u64 = 16 << 20;
const MAX_LOG: u64 = 1 << 30;

/// The status report's command line, as it appears in fuzz/STATUS.md.
const STATUS_COMMAND: &str = "cargo xtask fuzz-ledger status --write fuzz/STATUS.md LEDGER...";

pub(crate) fn all_targets(fuzz_dir: &Path) -> Result<Vec<String>, String> {
    let dir = fuzz_dir.join("fuzz_targets");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                out.push(stem.to_string());
            }
        }
    }
    out.sort();
    Ok(out)
}

/// `git rev-parse HEAD` in the repository, or "unknown".
pub(crate) fn commit(root: &Path) -> String {
    Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(root)
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".into())
}

/// The fuzzing seconds of the last libFuzzer summary in a log
/// (`^Done \d+ runs in (\d+) second`), or None.
pub(crate) fn fuzzed_seconds(log: &[u8]) -> Option<i64> {
    let digits = |s: &[u8]| s.iter().take_while(|b| b.is_ascii_digit()).count();
    let mut found = None;
    for line in log.split(|&b| b == b'\n') {
        let Some(rest) = line.strip_prefix(b"Done ") else { continue };
        let n = digits(rest);
        let Some(rest) = rest.get(n..).filter(|_| n > 0).and_then(|r| r.strip_prefix(b" runs in ")) else { continue };
        let n = digits(rest);
        if n > 0 && rest[n..].starts_with(b" second") {
            let text = std::str::from_utf8(&rest[..n]).unwrap_or("0");
            found = Some(text.parse::<i64>().unwrap_or(i64::MAX));
        }
    }
    found
}

/// JSON with sorted keys and two-space indentation, as Python's
/// `json.dumps(v, indent=2, sort_keys=True)` wrote it.
pub(crate) fn pretty(value: &Value) -> String {
    fn sorted(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let keys: BTreeSet<&String> = m.keys().collect();
                Value::Object(keys.into_iter().map(|k| (k.clone(), sorted(&m[k]))).collect::<Map<_, _>>())
            }
            Value::Array(a) => Value::Array(a.iter().map(sorted).collect()),
            other => other.clone(),
        }
    }
    serde_json::to_string_pretty(&sorted(value)).unwrap_or_default()
}

/// `round(x, 3)` as Python computes it (correctly rounded, ties to even).
pub(crate) fn round3(x: f64) -> f64 {
    format!("{x:.3}").parse().unwrap_or(x)
}

fn int_field(v: &Value, key: &str) -> Option<i64> {
    v.get(key).filter(|x| !x.is_boolean()).and_then(Value::as_i64)
}

/// What `run` measures of a target's process, carried into the ledger.
const MEASURED: [&str; 5] = ["cpu_seconds", "wall_seconds", "started_at", "finished_at", "binary_sha256"];

/// Name the implementation and the worker a ledger is about.
fn attribute(mut ledger: Value, root: &Path, worker: Option<&str>) -> Result<Value, String> {
    ledger["implementation_sha256"] = json!(crate::candidate::digest(root)?);
    if let Some(w) = worker {
        ledger["worker"] = json!(w);
    }
    Ok(ledger)
}

/// User plus system time, in clock ticks, from the text of /proc/PID/stat.
/// The command name, in parentheses, may itself hold spaces and parentheses.
fn cpu_ticks(stat: &str) -> Option<u64> {
    let mut fields = stat.get(stat.rfind(')')? + 1..)?.split_whitespace().skip(11);
    let mut next = || fields.next()?.parse::<u64>().ok();
    next()?.checked_add(next()?)
}

/// Clock ticks per second, or None where the kernel does not say.
fn ticks_per_second() -> Option<f64> {
    let o = Command::new("getconf").arg("CLK_TCK").stderr(Stdio::null()).output().ok().filter(|o| o.status.success())?;
    String::from_utf8(o.stdout).ok()?.trim().parse::<u32>().ok().filter(|t| *t > 0).map(f64::from)
}

/// Wait for `child`, watching the CPU time the kernel accounts to it. An
/// exited process keeps its account until it is waited for, so the last look,
/// which always comes just before the wait, is the final one.
fn watch(child: &mut std::process::Child) -> std::io::Result<(std::process::ExitStatus, Option<f64>)> {
    let stat = PathBuf::from(format!("/proc/{}/stat", child.id()));
    let mut ticks = None;
    loop {
        ticks = std::fs::read_to_string(&stat).ok().and_then(|s| cpu_ticks(&s)).or(ticks);
        if let Some(status) = child.try_wait()? {
            let cpu = ticks.zip(ticks_per_second()).map(|(t, hz)| round3(t as f64 / hz));
            return Ok((status, cpu));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ`, now.
fn now_text() -> String {
    let t = time::OffsetDateTime::now_utc();
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", t.year(), u8::from(t.month()), t.day(), t.hour(), t.minute(), t.second())
}

/// The ledger of one run, from its run-time-*.json records.
fn summarise(run_dir: &Path, run_id: &str, event: &str, rev: &str) -> Result<Value, String> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(run_dir).map_err(|e| format!("{}: {e}", run_dir.display()))? {
        let path = entry.map_err(|e| format!("{}: {e}", run_dir.display()))?.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.starts_with("run-time-") && name.ends_with(".json") && name.len() >= "run-time-.json".len() {
            paths.push(path);
        }
    }
    paths.sort();
    let mut targets = BTreeMap::new();
    let mut total: i64 = 0;
    for p in paths {
        let raw = read_capped(&p, MAX_FILE)?;
        let r: Value = serde_json::from_slice(&raw).map_err(|e| format!("{}: {e}", p.display()))?;
        let target = r.get("target");
        let (Some(seconds), Some(status), Some(target)) = (int_field(&r, "seconds"), int_field(&r, "exit_status"), target) else {
            return Err(format!("{}: not a run-time record", p.display()));
        };
        total = total.saturating_add(seconds);
        let mut entry = json!({"seconds": seconds, "exit_status": status});
        for key in MEASURED {
            if let Some(v) = r.get(key).filter(|v| !v.is_null()) {
                entry[key] = v.clone();
            }
        }
        targets.insert(py_str(Some(target)), entry);
    }
    Ok(json!({
        "commit": rev,
        "event": event,
        "run_id": run_id,
        "targets": Value::Object(targets.into_iter().collect()),
        "total_cpu_hours": round3(total as f64 / 3600.0),
    }))
}

/// Ledgers from files, each counted once (by content).
pub(crate) fn load_ledgers(paths: &[String]) -> Result<Vec<Value>, String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for p in paths {
        let raw = read_capped(Path::new(p), MAX_FILE)?;
        if !seen.insert(hex(&Sha256::digest(&raw))) {
            continue;
        }
        let led: Value = serde_json::from_slice(&raw).map_err(|e| format!("{p}: {e}"))?;
        let well_formed = led
            .get("targets")
            .and_then(Value::as_object)
            .is_some_and(|t| t.values().all(|r| int_field(r, "seconds").is_some() && int_field(r, "exit_status").is_some()))
            && ["commit", "event", "run_id"].iter().all(|k| led.get(k).is_some());
        if !well_formed {
            return Err(format!("{p}: not a fuzz-run-hours ledger"));
        }
        out.push(led);
    }
    Ok(out)
}

#[derive(Default)]
struct Acc {
    seconds: i64,
    runs: u64,
    crashes: u64,
    last: Option<String>,
    retired: bool,
    /// Seconds that count towards the goal, and an open crash at the
    /// candidate, which stops the target from qualifying.
    counted: f64,
    crashed_at_candidate: bool,
}

/// `status` over the repository's targets (tests of other modules).
#[cfg(test)]
pub(crate) fn status_for_tests(ledgers: &[Value]) -> String {
    status(ledgers, &all_targets(&repo().join("fuzz")).unwrap(), &Basis::default())
}

/// fuzz/STATUS.md for these ledgers.
fn status(ledgers: &[Value], targets: &[String], basis: &Basis) -> String {
    let mut acc: BTreeMap<String, Acc> = targets.iter().map(|t| (t.clone(), Acc::default())).collect();
    // What counts, and the hours that do not, by reason. A crash at the
    // candidate blocks its target whoever found it, a ComputeMesh worker too.
    let (mut runs, mut not_counted) = (BTreeSet::new(), BTreeMap::<String, f64>::new());
    for led in ledgers {
        for (t, r) in led.get("targets").and_then(Value::as_object).into_iter().flatten() {
            let Some(a) = acc.get_mut(t) else { continue };
            a.crashed_at_candidate |= basis.at_candidate(led) && int_field(r, "exit_status") != Some(0);
            match basis.seconds(led, t, r, &mut runs) {
                Ok(s) => a.counted += s,
                Err(why) => *not_counted.entry(why).or_default() += int_field(r, "seconds").unwrap_or(0) as f64,
            }
        }
    }
    // ComputeMesh hours are a worker's own claims (CI_FUZZING_RECOVERY_REPORT
    // section 3.2, ComputeMesh gap C-5): listed apart and never counted (the
    // owner's decision of 2026-12-22).
    let (claimed, counted): (Vec<&Value>, Vec<&Value>) =
        ledgers.iter().partition(|l| l.get("event").and_then(Value::as_str) == Some(crate::fuzz_campaign::EVENT));
    let ledgers = counted;
    for led in &ledgers {
        let Some(entries) = led.get("targets").and_then(Value::as_object) else { continue };
        for (t, r) in entries {
            let a = acc.entry(t.clone()).or_insert_with(|| Acc { retired: true, ..Acc::default() });
            a.seconds = a.seconds.saturating_add(int_field(r, "seconds").unwrap_or(0));
            a.runs += 1;
            if int_field(r, "exit_status") != Some(0) {
                a.crashes += 1;
                let commit: String = py_str(led.get("commit")).chars().take(12).collect();
                a.last = Some(format!("{} {} at {commit}", py_str(led.get("event")), py_str(led.get("run_id"))));
            }
        }
    }
    let total = acc.values().map(|a| a.seconds as f64).sum::<f64>() / 3600.0;
    let goal = GOAL_HOURS * 3600.0;
    let reached = targets.iter().filter(|t| acc[*t].seconds as f64 >= goal).count();
    let names: BTreeSet<String> = ledgers.iter().map(|l| format!("{} {}", py_str(l.get("event")), py_str(l.get("run_id")))).collect();
    let names = if names.is_empty() { "none".to_string() } else { names.into_iter().collect::<Vec<_>>().join(", ") };
    let crashes: u64 = acc.values().map(|a| a.crashes).sum();
    let n = targets.len();
    let qualifying = targets.iter().map(|t| acc[t].counted.min(goal)).sum::<f64>() / 3600.0;
    let qualified = targets.iter().filter(|t| acc[*t].counted >= goal && !acc[*t].crashed_at_candidate).count();
    let mut lines = vec![
        "# Fuzzing status".to_string(),
        String::new(),
        format!("Generated by `{STATUS_COMMAND}` from the `fuzz-run-hours` ledgers of the"),
        "fuzz workflow's artefacts and of local runs (`cargo xtask fuzz-ledger run`). Do not edit by hand. 1.0 needs at least 24"
            .to_string(),
        "CPU-hours per target with no open crash (docs/PLAN_1.0.md, 09-02).".to_string(),
        String::new(),
        "**Recorded** hours are the elapsed time libFuzzer reports for its one process. **Qualifying** hours are the part that".to_string(),
        format!("counts: CPU time measured from outside the fuzzer, at the frozen candidate, on a worker listed in `{WORKERS}`, and for"),
        "a remote worker covered by an outside record of the job ([QUALIFICATION.md](QUALIFICATION.md)).".to_string(),
        String::new(),
        format!("- Ledgers: {} ({names})", ledgers.len()),
        format!("- Total: {total:.2} recorded hours over {n} targets; {reached} of {n} have reached 24 hours"),
        format!("- Qualified: {qualifying:.2} of {:.0} CPU-hours; {qualified} of {n} targets qualified", GOAL_HOURS * n as f64),
        format!("- Runs that crashed or failed: {crashes} (each must be fixed with a regression input before the target counts)"),
    ];
    if !claimed.is_empty() {
        let secs: i64 = claimed
            .iter()
            .filter_map(|l| l.get("targets").and_then(Value::as_object))
            .flat_map(|t| t.values())
            .filter_map(|r| int_field(r, "seconds"))
            .fold(0i64, i64::saturating_add);
        lines.push(format!(
            "- ComputeMesh ledgers: {} with {:.2} CPU-hours claimed by workers, **not counted** above (kept apart by the owner's decision of 2026-12-22)",
            claimed.len(),
            secs as f64 / 3600.0
        ));
    }
    if !not_counted.is_empty() {
        lines.extend(["- Not counted towards qualification, by the first reason that applies:".to_string()]);
        lines.extend(not_counted.iter().map(|(why, s)| format!("  - {:.2} hours: {why}", s / 3600.0)));
    }
    lines.extend([
        String::new(),
        "| Target | Recorded hours | Qualifying CPU-hours | Of the goal | Runs | Crashed runs | Last crash |".to_string(),
        "|---|---:|---:|---:|---:|---:|---|".to_string(),
    ]);
    for (t, a) in &acc {
        let hours = a.seconds as f64 / 3600.0;
        let name = if a.retired { format!("{t} (no longer a target)") } else { t.clone() };
        let counted = a.counted / 3600.0;
        // Rounded down: 100% only when the goal is reached.
        let pct = (counted / GOAL_HOURS).min(1.0) * 100.0;
        let open = if a.crashed_at_candidate { " (open crash)" } else { "" };
        lines.push(format!(
            "| `{name}` | {hours:.2} | {counted:.2} | {:.0}%{open} | {} | {} | {} |",
            pct.floor(),
            a.runs,
            a.crashes,
            a.last.as_deref().unwrap_or("")
        ));
    }
    lines.join("\n") + "\n"
}

struct RunArgs {
    seconds: u64,
    jobs: usize,
    out: PathBuf,
    bin_dir: Option<PathBuf>,
    worker: Option<String>,
    targets: Vec<String>,
}

/// An input that takes longer than this is a crash. The slowest inputs known
/// take a few seconds in a build with AddressSanitizer.
const INPUT_SECONDS: u32 = 60;
/// One allocation larger than this is a crash: no reader needs one, since the
/// largest input is far smaller. libFuzzer also ends a run that uses 2048 MB.
const ALLOCATION_MB: u32 = 256;

fn fuzz_one(target: &str, a: &RunArgs, root: &Path, rev: &str) -> Result<Value, String> {
    let err = |p: &Path, e: std::io::Error| format!("{}: {e}", p.display());
    let grown = a.out.join("corpus").join(target);
    let artifacts = a.out.join("artifacts").join(target);
    std::fs::create_dir_all(&grown).map_err(|e| err(&grown, e))?;
    std::fs::create_dir_all(&artifacts).map_err(|e| err(&artifacts, e))?;
    let flags = [
        format!("-max_total_time={}", a.seconds),
        "-print_final_stats=1".to_string(),
        format!("-artifact_prefix={}/", artifacts.display()),
        format!("-dict={}", root.join("fuzz").join("aegisq.dict").display()),
        format!("-timeout={INPUT_SECONDS}"),
        format!("-malloc_limit_mb={ALLOCATION_MB}"),
    ];
    let corpora = [grown.display().to_string(), root.join("fuzz").join("corpus").join(target).display().to_string()];
    let mut cmd = match &a.bin_dir {
        Some(bin) => {
            let mut c = Command::new(bin.join(target));
            c.args(&flags).args(&corpora);
            c
        }
        None => {
            let mut c = Command::new("cargo");
            c.args(["+nightly", "fuzz", "run", target]).args(&corpora).arg("--").args(&flags);
            c
        }
    };
    let log_path = a.out.join(format!("{target}.log"));
    let log = std::fs::File::create(&log_path).map_err(|e| err(&log_path, e))?;
    let log2 = log.try_clone().map_err(|e| err(&log_path, e))?;
    let binary = match &a.bin_dir {
        Some(bin) => Some(hex(&Sha256::digest(read_capped(&bin.join(target), MAX_LOG)?))),
        None => None,
    };
    let (start, started_at) = (Instant::now(), now_text());
    let mut child = cmd.current_dir(root).stdin(Stdio::null()).stdout(log).stderr(log2).spawn().map_err(|e| format!("{target}: {e}"))?;
    let (status, cpu) = watch(&mut child).map_err(|e| format!("{target}: {e}"))?;
    let wall = round3(start.elapsed().as_secs_f64());
    // A process killed by a signal has no exit code; Python reported -signal.
    let code = status.code().map(i64::from).unwrap_or(-1);
    let logged = read_capped(&log_path, MAX_LOG).unwrap_or_default();
    let seconds = fuzzed_seconds(&logged).unwrap_or(start.elapsed().as_secs() as i64);
    let mut record = json!({"target": target, "seconds": seconds, "exit_status": code, "event": "local", "commit": rev});
    // Without --bin-dir the process is cargo, which also builds.
    if let (Some(sum), Some(cpu)) = (binary, cpu) {
        record["binary_sha256"] = json!(sum);
        record["cpu_seconds"] = json!(cpu);
        record["wall_seconds"] = json!(wall);
        record["started_at"] = json!(started_at);
        record["finished_at"] = json!(now_text());
    }
    let path = a.out.join(format!("run-time-{target}.json"));
    let compact = {
        let keys: BTreeMap<&str, &Value> = record.as_object().into_iter().flatten().map(|(k, v)| (k.as_str(), v)).collect();
        let parts: Vec<String> = keys.iter().map(|(k, v)| format!("{}: {v}", Value::from(*k))).collect();
        format!("{{{}}}\n", parts.join(", "))
    };
    std::fs::write(&path, compact).map_err(|e| err(&path, e))?;
    Ok(record)
}

fn run(a: RunArgs, root: &Path) -> Result<u8, String> {
    std::fs::create_dir_all(&a.out).map_err(|e| format!("{}: {e}", a.out.display()))?;
    let known = all_targets(&root.join("fuzz"))?;
    let targets = if a.targets.is_empty() { known.clone() } else { a.targets.clone() };
    let unknown: BTreeSet<&String> = targets.iter().filter(|t| !known.contains(t)).collect();
    if !unknown.is_empty() {
        let list: Vec<&str> = unknown.iter().map(|s| s.as_str()).collect();
        eprintln!("error: unknown targets: {}", list.join(", "));
        return Ok(2);
    }
    let rev = commit(root);
    let queue = Arc::new(Mutex::new(targets.into_iter().rev().collect::<Vec<_>>()));
    let failure: Arc<Mutex<Option<String>>> = Arc::default();
    std::thread::scope(|s| {
        for _ in 0..a.jobs {
            let (queue, failure, a, rev) = (Arc::clone(&queue), Arc::clone(&failure), &a, rev.as_str());
            s.spawn(move || loop {
                let next = queue.lock().ok().and_then(|mut q| q.pop());
                let Some(t) = next else { break };
                match fuzz_one(&t, a, root, rev) {
                    Ok(r) => println!(
                        "{}: {} s, exit status {}",
                        py_str(r.get("target")),
                        py_str(r.get("seconds")),
                        py_str(r.get("exit_status"))
                    ),
                    Err(e) => {
                        if let Ok(mut f) = failure.lock() {
                            f.get_or_insert(e);
                        }
                    }
                }
            });
        }
    });
    if let Some(e) = failure.lock().ok().and_then(|mut f| f.take()) {
        return Err(e);
    }
    let now = time::OffsetDateTime::now_utc();
    let run_id = format!(
        "local-{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    let ledger = attribute(summarise(&a.out, &run_id, "local", &rev)?, root, a.worker.as_deref())?;
    let path = a.out.join("fuzz-run-hours.json");
    std::fs::write(&path, pretty(&ledger) + "\n").map_err(|e| format!("{}: {e}", path.display()))?;
    let failed: Vec<&String> = ledger
        .get("targets")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(_, r)| int_field(r, "exit_status") != Some(0))
        .map(|(t, _)| t)
        .collect();
    if !failed.is_empty() {
        let list: Vec<&str> = failed.iter().map(|s| s.as_str()).collect();
        eprintln!("error: crashed or failed: {} (inputs in {}/artifacts/)", list.join(", "), a.out.display());
        return Ok(1);
    }
    Ok(0)
}

/// Each flag with its values, in the order given.
type Flags = BTreeMap<String, Vec<String>>;

/// Options of a subcommand: (flags with their values, positionals).
fn parse(args: &[String], valued: &[&str], repeat: &[&str]) -> Result<(Flags, Vec<String>), String> {
    let mut flags = Flags::new();
    let mut pos = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if arg == "--" {
            pos.extend(it.by_ref().cloned());
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            pos.push(arg.clone());
            continue;
        }
        let (flag, inline) = split_flag(arg);
        if !valued.contains(&flag.as_str()) {
            return Err(format!("unrecognized argument: {arg}"));
        }
        let value = match inline {
            Some(v) => v,
            None => it.next().cloned().ok_or_else(|| format!("{flag} expects a value"))?,
        };
        let slot = flags.entry(flag.clone()).or_default();
        if !repeat.contains(&flag.as_str()) {
            slot.clear();
        }
        slot.push(value);
    }
    Ok((flags, pos))
}

fn last(flags: &Flags, key: &str) -> Option<String> {
    flags.get(key).and_then(|v| v.last().cloned())
}

pub fn main(args: Vec<String>) -> u8 {
    main_in(args, &repo())
}

fn main_in(args: Vec<String>, root: &Path) -> u8 {
    let usage = |msg: &str| {
        eprintln!("error: {msg}\n{USAGE}");
        2
    };
    let Some((cmd, rest)) = args.split_first() else { return usage("a command is required") };
    if rest.iter().any(|a| a == "-h" || a == "--help") || cmd == "-h" || cmd == "--help" {
        println!("{USAGE}");
        return 0;
    }
    let result = match cmd.as_str() {
        "run" => {
            let (f, pos) = match parse(rest, &["--seconds", "--jobs", "--out", "--bin-dir", "--worker", "--target"], &["--target"]) {
                Ok(p) => p,
                Err(e) => return usage(&e),
            };
            if !pos.is_empty() {
                return usage(&format!("unrecognized arguments: {}", pos.join(" ")));
            }
            let (Some(seconds), Some(out)) = (last(&f, "--seconds"), last(&f, "--out")) else {
                return usage("run needs --seconds and --out");
            };
            let jobs = last(&f, "--jobs").unwrap_or_else(|| "1".into());
            let (Ok(seconds), Ok(jobs)) = (seconds.trim().parse::<i64>(), jobs.trim().parse::<i64>()) else {
                return usage("--seconds and --jobs take whole numbers");
            };
            if seconds < 1 || jobs < 1 {
                eprintln!("error: --seconds and --jobs must be positive");
                return 2;
            }
            let a = RunArgs {
                seconds: seconds as u64,
                jobs: jobs.min(1024) as usize,
                out: PathBuf::from(out),
                bin_dir: last(&f, "--bin-dir").map(PathBuf::from),
                worker: last(&f, "--worker"),
                targets: f.get("--target").cloned().unwrap_or_default(),
            };
            run(a, root)
        }
        "sum" => {
            let (f, pos) = match parse(rest, &["--run-id", "--event", "--commit", "--worker"], &[]) {
                Ok(p) => p,
                Err(e) => return usage(&e),
            };
            let [run_dir] = pos.as_slice() else { return usage("sum takes one RUN_DIR") };
            let rev = last(&f, "--commit").filter(|c| !c.is_empty()).unwrap_or_else(|| commit(root));
            let run_id = last(&f, "--run-id").unwrap_or_default();
            let event = last(&f, "--event").unwrap_or_else(|| "local".into());
            let worker = last(&f, "--worker");
            summarise(Path::new(run_dir), &run_id, &event, &rev).and_then(|l| attribute(l, root, worker.as_deref())).and_then(|ledger| {
                let text = pretty(&ledger) + "\n";
                let path = Path::new(run_dir).join("fuzz-run-hours.json");
                std::fs::write(&path, &text).map_err(|e| format!("{}: {e}", path.display()))?;
                print!("{text}");
                Ok(0)
            })
        }
        "status" => {
            let (f, pos) = match parse(rest, &["--write"], &[]) {
                Ok(p) => p,
                Err(e) => return usage(&e),
            };
            let text = match load_ledgers(&pos).and_then(|l| Ok(status(&l, &all_targets(&root.join("fuzz"))?, &Basis::load(root)?))) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("error: {e}");
                    return 2;
                }
            };
            match last(&f, "--write") {
                Some(w) => std::fs::write(&w, text).map(|_| 0).map_err(|e| format!("{w}: {e}")),
                None => {
                    print!("{text}");
                    Ok(0)
                }
            }
        }
        other => return usage(&format!("unknown command {other}")),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::TempDir;

    fn record(d: &Path, target: &str, seconds: i64, status: i64) {
        let rec = json!({"target": target, "seconds": seconds, "exit_status": status, "event": "schedule", "commit": "ab".repeat(32)});
        std::fs::write(d.join(format!("run-time-{target}.json")), format!("{rec}\n")).unwrap();
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn sums_the_records_of_a_run() {
        let d = TempDir::new("ledger-sum");
        record(&d.0, "jar", 1800, 0);
        record(&d.0, "oci", 1795, 77);
        let dir = d.0.display().to_string();
        let commit = "c".repeat(64);
        assert_eq!(main_in(s(&["sum", &dir, "--run-id", "42", "--event", "schedule", "--commit", &commit]), &repo()), 0);
        let led: Value = serde_json::from_slice(&std::fs::read(d.0.join("fuzz-run-hours.json")).unwrap()).unwrap();
        assert_eq!(led["targets"], json!({"jar": {"seconds": 1800, "exit_status": 0}, "oci": {"seconds": 1795, "exit_status": 77}}));
        assert_eq!(led["total_cpu_hours"], json!(0.999));
        assert_eq!(
            (led["run_id"].as_str(), led["event"].as_str(), led["commit"].as_str()),
            (Some("42"), Some("schedule"), Some(commit.as_str()))
        );
    }

    #[test]
    fn the_ledger_is_written_as_python_wrote_it() {
        let d = TempDir::new("ledger-format");
        record(&d.0, "b", 3600, 0);
        record(&d.0, "a", 61, 1);
        let led = summarise(&d.0, "7", "push", "c").unwrap();
        assert_eq!(
            pretty(&led),
            "{\n  \"commit\": \"c\",\n  \"event\": \"push\",\n  \"run_id\": \"7\",\n  \"targets\": {\n    \"a\": {\n      \"exit_status\": 1,\n      \"seconds\": 61\n    },\n    \"b\": {\n      \"exit_status\": 0,\n      \"seconds\": 3600\n    }\n  },\n  \"total_cpu_hours\": 1.017\n}"
        );
        let empty = TempDir::new("ledger-empty");
        assert_eq!(summarise(&empty.0, "", "local", "c").unwrap()["total_cpu_hours"].to_string(), "0.0");
    }

    #[test]
    fn refuses_what_is_not_a_record() {
        let d = TempDir::new("ledger-bad-record");
        for (i, bad) in [
            r#"{"target": "x", "seconds": "a lot", "exit_status": 0}"#,
            r#"{"target": "x", "seconds": true, "exit_status": 0}"#,
            r#"{"seconds": 1, "exit_status": 0}"#,
        ]
        .iter()
        .enumerate()
        {
            std::fs::write(d.0.join("run-time-x.json"), bad).unwrap();
            let err = summarise(&d.0, "", "local", "c").unwrap_err();
            assert!(err.contains("not a run-time record"), "{i}: {err}");
        }
        assert_eq!(main_in(s(&["sum", &d.0.display().to_string(), "--commit", "c"]), &repo()), 2);
    }

    fn led(run_id: &str, targets: Value, event: &str) -> Value {
        json!({"commit": "d".repeat(64), "event": event, "run_id": run_id, "targets": targets, "total_cpu_hours": 0})
    }

    fn rows(text: &str) -> BTreeMap<String, Vec<String>> {
        text.lines()
            .filter(|l| l.starts_with("| `"))
            .map(|l| {
                let cells: Vec<String> = l.split('|').map(|c| c.trim().to_string()).collect();
                (cells[1].clone(), cells[2..cells.len() - 1].to_vec())
            })
            .collect()
    }

    #[test]
    fn accumulates_hours_and_crashes_per_target() {
        let d = TempDir::new("ledger-status");
        let w = |name: &str, v: Value| {
            let p = d.0.join(name);
            std::fs::write(&p, v.to_string()).unwrap();
            p.display().to_string()
        };
        let a = w(
            "a.json",
            led("1", json!({"jar": {"seconds": 43200, "exit_status": 0}, "oci": {"seconds": 1800, "exit_status": 0}}), "schedule"),
        );
        let b = w(
            "b.json",
            led("2", json!({"jar": {"seconds": 43200, "exit_status": 0}, "oci": {"seconds": 1800, "exit_status": 1}}), "schedule"),
        );
        let dup = w(
            "b-again.json",
            led("2", json!({"jar": {"seconds": 43200, "exit_status": 0}, "oci": {"seconds": 1800, "exit_status": 1}}), "schedule"),
        );
        let old = w("old.json", led("0", json!({"retired_target": {"seconds": 60, "exit_status": 0}}), "push"));
        let targets = s(&["jar", "oci", "pem"]);
        let text = status(&load_ledgers(&[a, b, dup, old]).unwrap(), &targets, &Basis::default());
        let r = rows(&text);
        assert_eq!(r["`jar`"][..5], s(&["24.00", "0.00", "0%", "2", "0"]));
        assert_eq!(r["`oci`"][..5], s(&["1.00", "0.00", "0%", "2", "1"]));
        assert!(r["`oci`"][5].contains("schedule 2"));
        assert_eq!(r["`retired_target (no longer a target)`"][..3], s(&["0.02", "0.00", "0%"]));
        assert_eq!(r["`pem`"][..5], s(&["0.00", "0.00", "0%", "0", "0"]));
        assert!(text.contains("- Ledgers: 3 (push 0, schedule 1, schedule 2)"));
        assert!(text.contains("1 of 3 have reached 24 hours"));
        assert!(text.contains("Runs that crashed or failed: 1"));
        assert!(text.contains("- Qualified: 0.00 of 72 CPU-hours; 0 of 3 targets qualified"));
        assert!(text.contains("  - 25.00 hours: CPU time not measured"), "{text}");
        assert!(status(&[], &targets, &Basis::default()).contains("- Ledgers: 0 (none)"));
    }

    #[test]
    fn a_target_qualifies_on_counted_hours_and_no_open_crash() {
        use crate::fuzz_basis::tests::{basis, ledger};
        let day = |run: &str| {
            let mut l = ledger("bench-1", run);
            l["targets"]["jar"] = json!({"seconds": 43200, "exit_status": 0, "cpu_seconds": 43200.0, "wall_seconds": 43201.0,
                "started_at": run, "finished_at": run});
            l
        };
        let targets = s(&["jar", "oci"]);
        let text = status(&[day("a"), day("b")], &targets, &basis());
        assert!(text.contains("- Qualified: 24.00 of 48 CPU-hours; 1 of 2 targets qualified"), "{text}");
        assert_eq!(rows(&text)["`jar`"][..3], s(&["24.00", "24.00", "100%"]));
        // A little short is not enough, and is not shown as 100%.
        let mut short = day("b");
        short["targets"]["jar"]["cpu_seconds"] = json!(43199.0);
        let text = status(&[day("a"), short], &targets, &basis());
        assert!(text.contains("0 of 2 targets qualified"), "{text}");
        assert_eq!(rows(&text)["`jar`"][2], "99%");
        // The same run again adds nothing.
        let text = status(&[day("a"), day("a")], &targets, &basis());
        assert!(text.contains("- Qualified: 12.00 of 48") && text.contains("run a is counted already"), "{text}");
        // One target's surplus does not stand in for another's hours.
        let text = status(&[day("a"), day("b"), day("c")], &targets, &basis());
        assert!(text.contains("- Qualified: 24.00 of 48 CPU-hours; 1 of 2"), "{text}");
        // A crash at the candidate blocks, even one a ComputeMesh worker found.
        let mut crash = ledger("", "cm");
        crash["event"] = json!("computemesh");
        crash["targets"]["jar"]["exit_status"] = json!(1);
        let text = status(&[day("a"), day("b"), crash.clone()], &targets, &basis());
        assert!(text.contains("0 of 2 targets qualified") && text.contains("100% (open crash)"), "{text}");
        // One at another implementation does not.
        crash["implementation_sha256"] = json!("0".repeat(64));
        let text = status(&[day("a"), day("b"), crash], &targets, &basis());
        assert!(text.contains("1 of 2 targets qualified"), "{text}");
    }

    #[test]
    fn cpu_time_is_read_from_the_kernel_not_from_the_fuzzer() {
        let stat = "42 (a) b (c)) R 1 42 42 0 -1 4194304 100 0 0 0 250 50 7 8 20 0 1 0 999 1 1";
        assert_eq!(cpu_ticks(stat), Some(300));
        for bad in ["", "42 (x", "42 (x) R 1 2", "42 (x) R 1 42 42 0 -1 4194304 100 0 0 0 a 50"] {
            assert_eq!(cpu_ticks(bad), None, "{bad:?}");
        }
        #[cfg(target_os = "linux")]
        {
            // A process that sleeps uses no CPU time, however long it takes;
            // one that spins uses about as much as elapses.
            let run = |script: &str| {
                let mut c = Command::new("sh").args(["-c", script]).spawn().unwrap();
                watch(&mut c).unwrap()
            };
            let (st, cpu) = run("exec sleep 0.6");
            assert!(st.success() && cpu.unwrap() < 0.2, "{cpu:?}");
            let (st, cpu) = run("i=0; while [ $i -lt 400000 ]; do i=$((i+1)); done; exit 3");
            assert_eq!(st.code(), Some(3));
            assert!(cpu.unwrap() > 0.05, "{cpu:?}");
        }
    }

    #[test]
    fn refuses_what_is_not_a_ledger() {
        let d = TempDir::new("ledger-bad");
        for bad in [json!({"targets": []}), json!({"targets": {}}), led("1", json!({"x": {"seconds": "1", "exit_status": 0}}), "push")] {
            let p = d.0.join("bad.json");
            std::fs::write(&p, bad.to_string()).unwrap();
            let err = load_ledgers(&[p.display().to_string()]).unwrap_err();
            assert!(err.contains("not a fuzz-run-hours ledger"), "{err}");
        }
        assert_eq!(main_in(s(&["status", &d.0.join("bad.json").display().to_string()]), &repo()), 2);
    }

    #[test]
    fn the_committed_status_is_current() {
        let root = repo();
        let mut ledgers: Vec<String> = ["fuzz/ledgers", "fuzz/ledgers/computemesh"]
            .iter()
            .filter_map(|d| std::fs::read_dir(root.join(d)).ok())
            .flatten()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
            .map(|p| p.display().to_string())
            .collect();
        ledgers.sort();
        assert!(!ledgers.is_empty(), "fuzz/ledgers/ holds no ledger");
        let text = status(&load_ledgers(&ledgers).unwrap(), &all_targets(&root.join("fuzz")).unwrap(), &Basis::load(&root).unwrap());
        assert_eq!(
            std::fs::read_to_string(root.join("fuzz/STATUS.md")).unwrap(),
            text,
            "fuzz/STATUS.md is stale: cargo xtask fuzz-ledger status --write fuzz/STATUS.md fuzz/ledgers/*.json (and fuzz/ledgers/computemesh/*.json)"
        );
    }

    #[test]
    fn fuzzing_seconds_come_from_the_last_libfuzzer_summary() {
        assert_eq!(fuzzed_seconds(b"Compiling x\nDone 9 runs in 3 second(s)\nDone 99 runs in 361 second(s)\n"), Some(361));
        assert_eq!(fuzzed_seconds(b"error: could not compile\n"), None);
        assert_eq!(fuzzed_seconds(b" Done 9 runs in 3 second(s)\nDone runs in 3 second\nDone 1 runs in  2 second"), None);
    }

    /// A stand-in fuzz binary: records its arguments, adds a corpus input,
    /// prints a libFuzzer summary and, for $STUB_CRASH, writes a crash input
    /// and exits 77.
    #[cfg(unix)]
    fn stubs(dir: &Path, log: &Path, crash: &str) {
        use std::os::unix::fs::PermissionsExt;
        for t in ["jar", "oci"] {
            let script = format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{log}/{t}.argv'\nfor a in \"$@\"; do case \"$a\" in -artifact_prefix=*) p=\"${{a#-artifact_prefix=}}\";; -*) ;; *) [ -z \"$c\" ] && c=\"$a\";; esac; done\nprintf x > \"$c/new-input\"\necho 'Done 1234 runs in 5 second(s)'\nif [ '{t}' = '{crash}' ]; then printf boom > \"${{p}}crash-1\"; exit 77; fi\n",
                log = log.display()
            );
            let p = dir.join(t);
            std::fs::write(&p, script).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[cfg(unix)]
    fn go(tmp: &Path, crash: &str) -> (u8, PathBuf, PathBuf) {
        let bins = tmp.join("bin");
        std::fs::create_dir_all(&bins).unwrap();
        stubs(&bins, &bins, crash);
        let out = tmp.join("run");
        let args = s(&[
            "run",
            "--seconds",
            "7",
            "--jobs",
            "2",
            "--worker",
            "w-1",
            "--bin-dir",
            &bins.display().to_string(),
            "--target",
            "jar",
            "--target",
            "oci",
            "--out",
            &out.display().to_string(),
        ]);
        (main_in(args, &repo()), out, bins)
    }

    #[cfg(unix)]
    #[test]
    fn runs_each_target_into_the_run_directory() {
        let root = repo();
        let list = |p: &Path| {
            let mut v: Vec<_> = std::fs::read_dir(p).unwrap().map(|e| e.unwrap().file_name()).collect();
            v.sort();
            v
        };
        let before = list(&root.join("fuzz/corpus/jar"));
        let tmp = TempDir::new("ledger-run");
        let (code, out, bins) = go(&tmp.0, "");
        assert_eq!(code, 0);
        let argv = std::fs::read_to_string(bins.join("jar.argv")).unwrap();
        let argv: Vec<&str> = argv.lines().collect();
        assert!(argv.contains(&"-max_total_time=7"));
        assert!(argv.contains(&"-timeout=60") && argv.contains(&"-malloc_limit_mb=256"), "{argv:?}");
        let dict = argv.iter().find_map(|a| a.strip_prefix("-dict=")).expect("a dictionary");
        assert!(std::fs::read_to_string(dict).unwrap().contains("@tcp("), "{dict}");
        let corpora: Vec<&str> = argv.iter().copied().filter(|a| !a.starts_with('-')).collect();
        let want = [out.join("corpus/jar").display().to_string(), root.join("fuzz/corpus/jar").display().to_string()];
        assert_eq!(corpora, want.iter().map(String::as_str).collect::<Vec<_>>());
        assert!(out.join("corpus/jar/new-input").exists());
        assert_eq!(list(&root.join("fuzz/corpus/jar")), before);
        let led: Value = serde_json::from_slice(&std::fs::read(out.join("fuzz-run-hours.json")).unwrap()).unwrap();
        assert_eq!(led["targets"].as_object().unwrap().keys().collect::<Vec<_>>(), ["jar", "oci"]);
        assert_eq!(led["event"], "local");
        // The fuzzing time libFuzzer reports, not the wall time of the run.
        assert_eq!(led["targets"]["jar"]["seconds"], 5);
        // What was measured says otherwise: the stand-in only claims 5 s.
        #[cfg(target_os = "linux")]
        {
            let jar = &led["targets"]["jar"];
            assert!(jar["cpu_seconds"].as_f64().unwrap() < 2.0 && jar["wall_seconds"].as_f64().unwrap() < 5.0, "{jar}");
            assert_eq!(jar["binary_sha256"], hex(&Sha256::digest(std::fs::read(bins.join("jar")).unwrap())));
        }
        assert_eq!(led["worker"], "w-1");
        assert_eq!(led["implementation_sha256"], crate::candidate::digest(&root).unwrap());
        let rec = std::fs::read_to_string(out.join("run-time-jar.json")).unwrap();
        // One line, keys in order.
        assert!(rec.starts_with('{') && rec.ends_with("}\n") && rec.lines().count() == 1, "{rec}");
        assert!(rec.contains("\"commit\": ") && rec.contains("\"seconds\": 5, "), "{rec}");
        assert!(rec.find("\"commit\"") < rec.find("\"event\"") && rec.find("\"event\"") < rec.find("\"target\": \"jar\""), "{rec}");
    }

    #[cfg(unix)]
    #[test]
    fn a_crash_fails_the_run_and_keeps_the_input() {
        let tmp = TempDir::new("ledger-crash");
        let (code, out, _) = go(&tmp.0, "oci");
        assert_eq!(code, 1);
        assert_eq!(std::fs::read(out.join("artifacts/oci/crash-1")).unwrap(), b"boom");
        let led: Value = serde_json::from_slice(&std::fs::read(out.join("fuzz-run-hours.json")).unwrap()).unwrap();
        assert_eq!(led["targets"]["oci"]["exit_status"], 77);
    }

    #[test]
    fn refuses_an_unknown_target_and_bad_numbers() {
        let tmp = TempDir::new("ledger-unknown");
        let out = tmp.0.display().to_string();
        assert_eq!(main_in(s(&["run", "--seconds", "1", "--target", "nope", "--out", &out]), &repo()), 2);
        assert_eq!(main_in(s(&["run", "--seconds", "0", "--out", &out]), &repo()), 2);
        assert_eq!(main_in(s(&["run", "--seconds", "1", "--jobs", "0", "--out", &out]), &repo()), 2);
        assert_eq!(main_in(s(&["run", "--seconds", "x", "--out", &out]), &repo()), 2);
        assert_eq!(main_in(s(&["run", "--out", &out]), &repo()), 2);
        assert_eq!(main_in(s(&["sum"]), &repo()), 2);
        assert_eq!(main_in(s(&["nope"]), &repo()), 2);
        assert_eq!(main_in(vec![], &repo()), 2);
    }
}
