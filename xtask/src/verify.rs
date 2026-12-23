//! `cargo xtask verify [--full]`: run the CI gates locally, in the same
//! order and with the same flags as .github/workflows/ci.yml. Every build
//! agent runs this before handing back, and the lead runs it again before
//! integrating. `scripts/verify.sh` is a thin shim that runs this command.
//!
//! Each gate is written below as the command line CI runs, so the
//! repository-hygiene tests can compare the two texts: `{name}` stands for a
//! value found at run time (the temporary output directory, the experimental
//! feature list, the OpenSSL prefix), substituted after the line is split on
//! whitespace, and leading `NAME=value` words set the environment. Nothing
//! goes through a shell.
//!
//! Missing tools are errors, never skips: a gate that did not run did not
//! pass.
//!
//! Exit status: 0 when every gate passes, 1 at the first failure, 2 on a
//! usage error.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::common::{repo, TempDir};

const USAGE: &str = "\
usage: cargo xtask verify [--full]
       scripts/verify.sh [--full]

Run the CI gates locally, in the same order and with the same flags as
.github/workflows/ci.yml.

  (default)   lint, test, pure-rust, experimental, msrv, deny, cbom, perf
  --full      also the acvp-full job (downloads the pinned NIST ACVP vector
              sets), the interop-openssl35 job (builds the pinned OpenSSL 3.5
              on first use) and the corpus job (fetches the pinned corpus
              archives on first use; AEGISQ_CORPUS_MIRROR names a directory
              of them for offline use)

Needs: a Rust stable toolchain with rustfmt and clippy, the 1.90 toolchain
(rustup toolchain install 1.90), Go 1.24 or later, cargo-deny 0.22.3
(cargo install --locked cargo-deny@0.22.3) and GNU time at /usr/bin/time
(apt-get install time) for the performance smoke; --full also needs a C
toolchain (gcc, make, perl) for OpenSSL.

Exit status: 0 when every gate passes, non-zero at the first failure.";

/// A failed gate: printed as `error: ...`, exit status 1.
struct Fail(String);

type Gate = Result<(), Fail>;

fn fail<T>(msg: impl Into<String>) -> Result<T, Fail> {
    Err(Fail(msg.into()))
}

pub fn main(args: Vec<String>) -> u8 {
    let mut full = false;
    for arg in &args {
        match arg.as_str() {
            "--full" => full = true,
            "-h" | "--help" => {
                println!("{USAGE}");
                return 0;
            }
            other => {
                eprintln!("error: unknown argument: {other}\n{USAGE}");
                return 2;
            }
        }
    }
    let mut v = Verify { root: repo(), vars: BTreeMap::new() };
    match v.all(full) {
        Ok(()) => 0,
        Err(Fail(msg)) => {
            eprintln!("error: {msg}");
            1
        }
    }
}

struct Verify {
    root: PathBuf,
    /// The `{name}` values substituted into command lines.
    vars: BTreeMap<&'static str, String>,
}

/// What to do with a command's standard output.
#[derive(Clone, Copy, PartialEq)]
enum Out {
    Inherit,
    Null,
}

impl Verify {
    fn all(&mut self, full: bool) -> Gate {
        self.tools()?;

        step("lint: rustfmt");
        self.run("cargo fmt --all --check")?;

        step("lint: Go helpers format and vet");
        for dir in ["tools/interop/go-tls", "tools/providers/go-mlkem"] {
            let unformatted = self.capture_in(dir, "gofmt -l .", None)?;
            if !unformatted.trim().is_empty() {
                return fail(format!("gofmt would change in {dir}: {}", unformatted.trim()));
            }
            self.run_in(dir, "go vet .", Out::Inherit, &[])?;
        }

        step("lint: repository tooling tests (cargo xtask), and format, clippy and protocol tests of the libcrux provider");
        self.run("cargo test --locked -p xtask")?;
        self.run("cargo fmt --manifest-path tools/providers/libcrux-pq/Cargo.toml --check")?;
        self.run("cargo clippy --locked --manifest-path tools/providers/libcrux-pq/Cargo.toml --target-dir target/libcrux-pq --all-targets -- -D warnings")?;
        self.run("cargo test --locked --manifest-path tools/providers/libcrux-pq/Cargo.toml --target-dir target/libcrux-pq")?;

        // Its unit tests need a helper crate that is not published with it.
        step("lint: the published tests of the patched HCL parser (vendor/README.md)");
        self.run("cargo test --locked --manifest-path vendor/hcl-edit/Cargo.toml --target-dir target/vendor --test *")?;

        step("lint: the implementation is the frozen candidate (docs/CANDIDATE.md)");
        self.run("cargo xtask candidate")?;

        step("lint: review gates (the check is advisory)");
        self.run("cargo xtask review-gates")?;

        step("lint: fuzz target selection self-test");
        self.run("cargo xtask fuzz-targets --self-test")?;

        // cargo-fuzz has no --locked, so a stale fuzz/Cargo.lock is silently
        // rewritten at build time (CI-9 in docs/CI_FUZZING_RECOVERY_REPORT.md).
        // The fuzz workflow has the same check; this one does not need CI.
        // The fuzz binaries must also be built from the versions that ship.
        step("lint: fuzz/Cargo.lock is current and holds the workspace's versions");
        self.quiet("cargo metadata --locked --format-version 1 --manifest-path fuzz/Cargo.toml")?;
        let read = |p: &str| std::fs::read_to_string(self.root.join(p)).map_err(|e| Fail(format!("{p}: {e}")));
        let drift = crate::fuzz_targets::lock_drift(&read("Cargo.lock")?, &read("fuzz/Cargo.lock")?).map_err(Fail)?;
        if !drift.is_empty() {
            return fail(format!("fuzz/Cargo.lock resolves crates to other versions than Cargo.lock: {}", drift.join("; ")));
        }

        step("lint: clippy (default features)");
        self.run("cargo clippy --locked --all-targets -- -D warnings")?;

        step("test: workspace tests (Go interop required)");
        self.run("AEGISQ_REQUIRE_INTEROP=1 AEGISQ_REQUIRE_STRACE=1 cargo test --locked --workspace")?;

        step("pure-rust: clippy and tests without default features");
        self.run("cargo clippy --locked --workspace --exclude aegisq-probe --exclude aegisq-bench --all-targets --no-default-features -- -D warnings")?;
        self.run("cargo test --locked --workspace --exclude aegisq-probe --exclude aegisq-bench --no-default-features")?;

        step("pure-rust: no C dependencies in the CLI without default features");
        let tree = self.capture("cargo tree -p aegisq-cli --no-default-features -e normal --locked", None)?;
        no_c_code(&tree, "the pure-Rust CLI depends on C code (above)")?;

        step("pure-rust: experimental-signing (attest, verify, diff --require-signed)");
        self.run("cargo clippy --locked -p aegisq-report -p aegisq-cli --all-targets --no-default-features --features aegisq-cli/experimental-signing -- -D warnings")?;
        self.run("cargo test --locked -p aegisq-report -p aegisq-cli --no-default-features --features aegisq-cli/experimental-signing")?;
        let tree =
            self.capture("cargo tree -p aegisq-cli --no-default-features --features experimental-signing -e normal --locked", None)?;
        no_c_code(&tree, "experimental-signing depends on C code (above)")?;

        // Every experimental-* feature of the CLI at once (docs/PLAN_2.0.md,
        // W1-07-ci): `cargo xtask feature-matrix` reads them from Cargo.toml,
        // so a new feature joins the matrix without a change here, and it
        // fails when there is none or when default features enable one. Each
        // experimental feature must build without C code when the default
        // features are off. ci.yml has no matching job until the lead applies
        // the patch proposed with W1-07-ci; until then this is local only.
        step("experimental: every experimental feature with default features (clippy, tests with Go interop required)");
        let metadata = self.capture("cargo metadata --locked --format-version 1 --no-deps", None)?;
        let experimental = self.capture("cargo xtask feature-matrix --qualified", Some(&metadata))?;
        let experimental_cli = self.capture("cargo xtask feature-matrix", Some(&metadata))?;
        self.set("experimental", experimental.trim());
        self.set("experimental_cli", experimental_cli.trim());
        println!("features: {}", experimental_cli.trim());
        self.run("cargo clippy --locked --workspace --all-targets --features {experimental} -- -D warnings")?;
        self.run("AEGISQ_REQUIRE_INTEROP=1 AEGISQ_REQUIRE_STRACE=1 cargo test --locked --workspace --features {experimental}")?;

        step("experimental: every experimental feature without default features (clippy, tests, no C dependencies)");
        self.run("cargo clippy --locked --workspace --exclude aegisq-probe --exclude aegisq-bench --all-targets --no-default-features --features {experimental} -- -D warnings")?;
        self.run(
            "cargo test --locked --workspace --exclude aegisq-probe --exclude aegisq-bench --no-default-features --features {experimental}",
        )?;
        let tree = self.capture("cargo tree -p aegisq-cli --no-default-features --features {experimental_cli} -e normal --locked", None)?;
        no_c_code(&tree, "the experimental features without default features depend on C code (above)")?;

        step("msrv: cargo +1.90 check, with and without default features, and with every experimental feature");
        self.run("cargo +1.90 check --locked --workspace --all-targets")?;
        self.run("cargo +1.90 check --locked --workspace --all-targets --no-default-features")?;
        self.run("cargo +1.90 check --locked -p aegisq-cli --all-targets --features experimental-signing")?;
        self.run("cargo +1.90 check --locked --workspace --all-targets --features {experimental}")?;
        self.run("cargo +1.90 check --locked --workspace --all-targets --no-default-features --features {experimental}")?;

        step("deny: advisories, licences, bans, sources");
        self.run("cargo deny --all-features --locked check")?;
        self.run(
            "cargo deny --manifest-path tools/providers/libcrux-pq/Cargo.toml --config tools/providers/libcrux-pq/deny.toml --locked check",
        )?;

        step("cbom: the simulated bank's CBOM, and native JSON against the published schemas");
        let out = TempDir::try_new("aegisq-verify").map_err(|e| Fail(format!("cannot create a temporary directory: {e}")))?;
        self.set("out", &out.0.to_string_lossy());
        self.quiet("cargo run --locked --release -q -p aegisq-cli -- scan examples/simulated-bank --cbom {out}/bank.cbom.json --sarif {out}/bank.sarif --json {out}/bank.json")?;
        self.run("cargo xtask validate-cbom {out}/bank.cbom.json")?;
        // The native JSON formats against schemas/aegisq-*.v1.schema.json: the
        // bank's report, a diff from the v0.4.0 compat report, both bench
        // reports, a policy check, and the v0.4.0 and v0.8.0 reports themselves.
        self.run("cargo run --locked --release -q -p aegisq-cli -- diff tests/compat/v0.4.0/simulated-bank.json {out}/bank.json --include-unchanged --format json --output {out}/bank.diff.json")?;
        self.run("cargo run --locked --release -q -p aegisq-cli -- bench kat --format json --output {out}/bench-kat.json")?;
        self.run("cargo run --locked --release -q -p aegisq-cli -- bench sizes --format json --output {out}/bench-sizes.json")?;
        // Exit 1 is expected: the bank's private-key fixture is always a policy violation.
        self.run_allowing(
            "cargo run --locked --release -q -p aegisq-cli -- policy check --policy crates/aegisq-cli/tests/policy/archive-key-transport.toml {out}/bank.json --as-of 2027-07-01 --format json --output {out}/bank.policy.json",
            &[0, 1],
        )?;
        self.run("cargo xtask validate-report {out}/bank.json {out}/bank.diff.json {out}/bench-kat.json {out}/bench-sizes.json {out}/bank.policy.json tests/compat/v0.4.0/simulated-bank.json tests/compat/v0.8.0/simulated-bank.json")?;
        // experimental-ai (W1-01): the AIBOM against CycloneDX 1.6 and its own
        // invariants, a report with AI fields against both report schemas and
        // (W1-03) every line of the inventory feed against its record schema.
        self.quiet("cargo run --locked --release -q -p aegisq-cli --features experimental-ai -- scan examples/ai-manifests --ai --reproducible --json {out}/ai.json --aibom {out}/ai.aibom.json --inventory-feed {out}/ai.feed.jsonl")?;
        self.run("cargo xtask validate-cbom --aibom {out}/ai.aibom.json")?;
        self.run("cargo xtask validate-report {out}/ai.json")?;
        self.run("cargo xtask validate-report --kind inventory {out}/ai.feed.jsonl")?;
        // (W1-08b) a diff with the AI field against both diff schemas.
        self.run("cargo run --locked --release -q -p aegisq-cli --features experimental-ai -- diff {out}/ai.json {out}/ai.json --include-unchanged --format json --output {out}/ai.diff.json")?;
        self.run("cargo xtask validate-report {out}/ai.diff.json")?;

        step("policy packs: the example timeline packs against the rule schema, with a source on every entry");
        self.run("cargo xtask policy-packs")?;

        step("perf: scan the pinned 50,000-line synthetic repository within the smoke bound (docs/PERFORMANCE.md)");
        self.run("cargo build --locked --release -p aegisq-cli")?;
        let metadata = self.capture("cargo metadata --locked --format-version 1 --no-deps", None)?;
        self.set("target_dir", &target_directory(&metadata)?);
        self.quiet("cargo xtask synth-repo measure --aegisq {target_dir}/release/aegisq --lines 50000 --max-seconds 60 --max-rss-mib 512 --work {out}/perf --record {out}/perf-50k.json")?;

        if full {
            self.full()?;
        }

        step("all gates passed");
        Ok(())
    }

    /// The `--full` jobs: acvp-full, interop-openssl35 and corpus.
    fn full(&mut self) -> Gate {
        step("acvp-full: known-answer tests on the full ACVP vector sets");
        self.run("cargo xtask acvp-vectors fetch --out {out}/acvp --manifest crates/aegisq-bench/vectors/MANIFEST.json")?;
        self.run("cargo run --locked --release -q -p aegisq-cli -- bench kat --vectors {out}/acvp")?;

        step("interop-openssl35: pinned OpenSSL 3.5 build and rustls <-> OpenSSL interop");
        // Builds into ~/.cache/aegisq/openssl-3.5 (or AEGISQ_OPENSSL35_PREFIX)
        // on first use and reuses it afterwards.
        let prefix = self.capture("cargo xtask openssl-build", None)?;
        self.set("prefix", prefix.trim());
        self.run("AEGISQ_REQUIRE_OPENSSL35=1 AEGISQ_OPENSSL35={prefix}/bin/openssl cargo test --locked -p aegisq-bench --test interop_openssl -- --nocapture")?;

        step("interop-openssl35: OpenSSL 3.5 KAT harness (normal and ASan/UBSan builds)");
        let harness = self.capture("cargo xtask openssl-harness --out {out}/openssl35-kat {prefix}", None)?;
        self.set("harness", harness.trim());
        self.quiet("cargo xtask openssl-harness --sanitize --out {out}/openssl35-kat-asan {prefix}")?;
        self.run("AEGISQ_REQUIRE_OPENSSL35=1 AEGISQ_OPENSSL35={prefix}/bin/openssl cargo test --locked -p aegisq-bench --test openssl35_kat -- --nocapture")?;
        self.run("OPENSSL_CONF={prefix}/ssl/openssl.cnf cargo run --locked --release -q -p aegisq-cli -- bench kat --vectors {out}/acvp --provider aws-lc-rs --provider-cmd {harness} --provider-timeout 120 --format json --output {out}/openssl35-kat.json")?;
        self.run("cargo xtask openssl-report {out}/openssl35-kat.json --min-pass 1500")?;

        step("corpus: precision and recall on the labelled corpus, no regression from the baseline");
        // Fetches into ~/.cache/aegisq/corpus (or AEGISQ_CORPUS_CACHE),
        // verified by SHA-256, and reuses verified trees afterwards.
        let mirror: Vec<String> = match std::env::var_os("AEGISQ_CORPUS_MIRROR") {
            Some(m) if !m.is_empty() => vec!["--mirror".into(), m.to_string_lossy().into_owned()],
            _ => Vec::new(),
        };
        self.run_in(".", "cargo xtask corpus fetch", Out::Inherit, &mirror)?;
        self.run("cargo xtask corpus-eval --aegisq target/release/aegisq")?;
        // The AI corpus (experimental): the same gate with an experimental-ai build.
        self.run_in(".", "cargo xtask corpus --manifest tests/corpus/AI_MANIFEST.toml fetch", Out::Inherit, &mirror)?;
        self.run("cargo build --locked --release -q -p aegisq-cli --features experimental-ai")?;
        self.run("cargo xtask corpus-eval-ai --aegisq target/release/aegisq")
    }

    /// The tools the gates need, checked before any gate runs.
    fn tools(&self) -> Gate {
        if !probe("go", &["version"]) {
            return fail("go not found (gofmt, go vet, and the interop and external provider tests need Go 1.24+)");
        }
        if !probe("cargo", &["+1.90", "--version"]) {
            return fail("Rust 1.90 not installed (rustup toolchain install 1.90)");
        }
        if !probe("cargo", &["deny", "--version"]) {
            return fail("cargo-deny not installed (cargo install --locked cargo-deny@0.22.3)");
        }
        if !is_executable(Path::new("/usr/bin/time")) {
            return fail("GNU time not found at /usr/bin/time (apt-get install time); the performance smoke needs it");
        }
        if cfg!(target_os = "linux") && !probe("strace", &["-V"]) {
            return fail("strace not found (apt-get install strace); the tests that a scan runs nothing and connects nowhere need it");
        }
        Ok(())
    }

    fn set(&mut self, name: &'static str, value: &str) {
        self.vars.insert(name, value.to_string());
    }

    fn run(&self, line: &str) -> Gate {
        self.run_in(".", line, Out::Inherit, &[])
    }

    /// Run with standard output discarded (`>/dev/null` in the old script).
    fn quiet(&self, line: &str) -> Gate {
        self.run_in(".", line, Out::Null, &[])
    }

    fn run_in(&self, dir: &str, line: &str, out: Out, extra: &[String]) -> Gate {
        self.run_status(dir, line, out, extra, &[0])
    }

    fn run_allowing(&self, line: &str, ok: &[i32]) -> Gate {
        self.run_status(".", line, Out::Inherit, &[], ok)
    }

    fn run_status(&self, dir: &str, line: &str, out: Out, extra: &[String], ok: &[i32]) -> Gate {
        let mut cmd = self.command(dir, line)?;
        cmd.args(extra);
        if out == Out::Null {
            cmd.stdout(Stdio::null());
        }
        flush();
        let status = cmd.status().map_err(|e| Fail(format!("cannot run `{line}`: {e}")))?;
        match status.code() {
            Some(code) if ok.contains(&code) => Ok(()),
            Some(code) => fail(format!("`{line}` exited with status {code}")),
            None => fail(format!("`{line}` was killed by a signal")),
        }
    }

    fn capture(&self, line: &str, stdin: Option<&str>) -> Result<String, Fail> {
        self.capture_in(".", line, stdin)
    }

    /// Run and return standard output; standard error passes through.
    fn capture_in(&self, dir: &str, line: &str, stdin: Option<&str>) -> Result<String, Fail> {
        let mut cmd = self.command(dir, line)?;
        cmd.stdout(Stdio::piped());
        cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::inherit() });
        flush();
        let mut child = cmd.spawn().map_err(|e| Fail(format!("cannot run `{line}`: {e}")))?;
        if let Some(input) = stdin {
            let mut pipe = child.stdin.take().expect("piped stdin");
            // A child that exits early closes the pipe; its status reports that.
            let _ = pipe.write_all(input.as_bytes());
        }
        let output = child.wait_with_output().map_err(|e| Fail(format!("cannot run `{line}`: {e}")))?;
        if !output.status.success() {
            return fail(format!("`{line}` failed ({})", output.status));
        }
        String::from_utf8(output.stdout).map_err(|_| Fail(format!("`{line}` printed output that is not UTF-8")))
    }

    fn command(&self, dir: &str, line: &str) -> Result<Command, Fail> {
        let parsed = parse(line, &self.vars)?;
        let mut cmd = Command::new(&parsed.program);
        cmd.args(&parsed.args).current_dir(self.root.join(dir));
        for (k, v) in parsed.env {
            cmd.env(k, v);
        }
        Ok(cmd)
    }
}

#[derive(Debug, PartialEq)]
struct Parsed {
    env: Vec<(String, String)>,
    program: String,
    args: Vec<String>,
}

/// Split a gate's command line on whitespace, take leading `NAME=value`
/// words as the environment, and substitute `{name}` in every word.
fn parse(line: &str, vars: &BTreeMap<&'static str, String>) -> Result<Parsed, Fail> {
    let mut words = Vec::new();
    for word in line.split_whitespace() {
        words.push(substitute(word, vars).ok_or_else(|| Fail(format!("unset placeholder in `{line}`")))?);
    }
    let mut env = Vec::new();
    let mut rest = words.into_iter().peekable();
    while let Some(word) = rest.peek() {
        match word.split_once('=') {
            Some((name, _)) if !name.is_empty() && name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') => {
                let (name, value) = word.split_once('=').unwrap();
                env.push((name.to_string(), value.to_string()));
                rest.next();
            }
            _ => break,
        }
    }
    let program = rest.next().ok_or_else(|| Fail(format!("no program in `{line}`")))?;
    Ok(Parsed { env, program, args: rest.collect() })
}

/// `{name}` replaced by its value; `None` when a name has no value.
fn substitute(word: &str, vars: &BTreeMap<&'static str, String>) -> Option<String> {
    let mut out = String::new();
    let mut rest = word;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let close = after.find('}')?;
        out.push_str(vars.get(&after[..close])?);
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// The crates that bring C code into a build, as `cargo tree` prints them:
/// ` (tree-sitter[a-z-]*|aws-lc-[a-z]+|ring|cc) v` in the old script.
fn c_crate(name: &str) -> bool {
    let lower = |s: &str, extra: bool| s.bytes().all(|b| b.is_ascii_lowercase() || (extra && b == b'-'));
    name == "ring"
        || name == "cc"
        || name.strip_prefix("tree-sitter").is_some_and(|r| lower(r, true))
        || name.strip_prefix("aws-lc-").is_some_and(|r| !r.is_empty() && lower(r, false))
}

/// The `cargo tree` lines that name a C crate.
fn c_lines(tree: &str) -> Vec<&str> {
    tree.lines()
        .filter(|line| {
            // A crate name follows a space and is followed by ` v<version>`.
            let words: Vec<&str> = line.split(' ').collect();
            (1..words.len().saturating_sub(1)).any(|i| c_crate(words[i]) && words[i + 1].starts_with('v'))
        })
        .collect()
}

fn no_c_code(tree: &str, msg: &str) -> Gate {
    let lines = c_lines(tree);
    if lines.is_empty() {
        return Ok(());
    }
    for line in lines {
        println!("{line}");
    }
    fail(msg)
}

fn target_directory(metadata: &str) -> Result<String, Fail> {
    let value: serde_json::Value =
        serde_json::from_str(metadata).map_err(|e| Fail(format!("the workspace metadata is not valid JSON: {e}")))?;
    match value.get("target_directory").and_then(|v| v.as_str()) {
        Some(dir) if !dir.is_empty() => Ok(dir.to_string()),
        _ => fail("no target_directory in the workspace metadata"),
    }
}

fn step(msg: &str) {
    println!("\n==> {msg}");
    flush();
}

fn flush() {
    let _ = std::io::stdout().flush();
}

fn probe(program: &str, args: &[&str]) -> bool {
    Command::new(program).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    path.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&'static str, &str)]) -> BTreeMap<&'static str, String> {
        pairs.iter().map(|(k, v)| (*k, v.to_string())).collect()
    }

    #[test]
    fn parse_takes_the_environment_and_substitutes_after_splitting() {
        let v = vars(&[("prefix", "/a dir/ssl"), ("out", "/tmp/o")]);
        let p = parse("A_1=x OPENSSL_CONF={prefix}/c.cnf cargo run --out {out}/r.json -- -D warnings", &v).ok().unwrap();
        assert_eq!(p.env, [("A_1".to_string(), "x".to_string()), ("OPENSSL_CONF".into(), "/a dir/ssl/c.cnf".into())]);
        assert_eq!(p.program, "cargo");
        assert_eq!(p.args, ["run", "--out", "/tmp/o/r.json", "--", "-D", "warnings"]);
        // A lower-case `name=value` is an argument, not the environment.
        let p = parse("cargo x=1", &v).ok().unwrap();
        assert!(p.env.is_empty() && p.args == ["x=1"]);
    }

    #[test]
    fn an_unset_placeholder_is_an_error() {
        assert!(parse("cargo test --features {experimental}", &vars(&[])).is_err());
        assert!(parse("X=1", &vars(&[])).is_err(), "no program");
        assert!(substitute("{open", &vars(&[])).is_none());
    }

    #[test]
    fn the_c_crate_check_matches_the_old_regex() {
        let tree = "aegisq-cli v2.0.0 (/repo)\n├── ring v0.17.8\n│   └── cc v1.2.0\n├── tree-sitter-rust v0.23.0\n├── tree-sitter v0.25\n├── aws-lc-rs v1.13.0\n├── aws-lc-sys v0.29.0\n├── aws-lc-x v0\n├── ringbuf v0.4\n├── ccm v0.5.0\n├── aws-lc-1 v0\n└── serde v1.0.0\n";
        let hits = c_lines(tree);
        assert_eq!(
            hits,
            [
                "├── ring v0.17.8",
                "│   └── cc v1.2.0",
                "├── tree-sitter-rust v0.23.0",
                "├── tree-sitter v0.25",
                "├── aws-lc-rs v1.13.0",
                "├── aws-lc-sys v0.29.0",
                "├── aws-lc-x v0"
            ]
        );
        assert!(c_lines("aegisq-cli v2.0.0 (/repo)\n└── rustls v0.23 (*)\n").is_empty());
    }

    #[test]
    fn target_directory_comes_from_the_metadata() {
        assert_eq!(target_directory(r#"{"target_directory":"/r/target","packages":[]}"#).ok().unwrap(), "/r/target");
        assert!(target_directory("{}").is_err());
        assert!(target_directory("not json").is_err());
    }

    #[test]
    fn usage_errors_exit_2() {
        assert_eq!(main(vec!["--fast".into()]), 2);
        assert_eq!(main(vec!["--help".into()]), 0);
    }

    #[test]
    fn every_gate_line_parses() {
        // Every command line in this file, with each placeholder set.
        let src = include_str!("verify.rs");
        let v =
            vars(&[("out", "o"), ("experimental", "e"), ("experimental_cli", "c"), ("target_dir", "t"), ("prefix", "p"), ("harness", "h")]);
        let mut n = 0;
        for line in src.lines().filter(|l| !l.trim_start().starts_with("//")) {
            // The odd pieces between quotes are the string literals.
            for lit in line.split('"').skip(1).step_by(2) {
                let first = lit.split_whitespace().find(|w| !w.contains('='));
                // Messages (`format!` text, "go not found") are not gate lines.
                let message = lit.contains("{}") || lit.contains(": ") || lit.contains(" not ");
                if matches!(first, Some("cargo" | "go" | "gofmt")) && lit.contains(' ') && !message {
                    let p = parse(lit, &v).unwrap_or_else(|Fail(m)| panic!("{m}"));
                    assert!(!p.args.iter().any(|a| a.contains(['{', '}', '\'', '$'])), "{lit}");
                    n += 1;
                }
            }
        }
        assert!(n > 40, "found only {n} gate lines");
    }
}
