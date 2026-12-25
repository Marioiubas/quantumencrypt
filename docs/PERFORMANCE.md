# Performance

How long `aegisq scan` takes and how much memory it needs on a large repository, the bound CI holds it to, and what happens when a parser fails. Timing output is not part of the stability contract ([PLAN_1.0.md](PLAN_1.0.md)); the bound is a regression guard, not a promise about any machine.

## The workload

`cargo xtask synth-repo generate --lines N OUT` writes a deterministic repository of exactly N lines: Python, Java, Go, TypeScript, TSX, JavaScript, C# and Rust files of 150 to 1,000 lines (so every syntax grammar runs), and per service of 24 files an `nginx.conf`, an `sshd_config` and four dependency manifests. About one line in twenty calls a cryptographic API or configures one, and a few comments and strings only name an algorithm. The content depends only on N and `--seed` (the generator has its own splitmix64 sequence), so every machine scans the same bytes; the summary prints the tree's SHA-256, and the xtask tests (`xtask/src/synth_repo.rs`) pin the SHA-256 of the 50,000-line tree, so a change to the generator is a deliberate one, re-measured in the same commit. The repository holds no key material and no PEM block.

| Lines | Files | Bytes | SHA-256 of the tree (seed 1) |
|---:|---:|---:|---|
| 50,000 | 112 | 1,593,624 | `5c52ab87254628d82e8263e8e0464f17856d844a53c4e99510aedbb5a53198f6` |
| 1,000,000 | 2,168 | 31,890,313 | `d82ef2ba32329c51dde6cfff628a08aa9459b944305bd737ef03abae19b350aa` |

`cargo xtask synth-repo measure --aegisq BIN --lines N [--max-seconds S] [--max-rss-mib M] [--record FILE]` generates the tree, runs `/usr/bin/time -v BIN scan TREE --reproducible --format json --output REPORT` and writes a JSON record: the workload, wall, user and system time, peak resident set size (GNU time's "Maximum resident set size"), the number of findings, files scanned, files analysed with syntax rules and fallbacks to line rules, and the machine. It fails (exit 1) if the scan fails, misses a file, reports nothing, or exceeds a bound.

## The bound

| Workload | Wall time | Peak RSS | Where it is checked |
|---|---:|---:|---|
| 1,000,000 lines | at most 180 s | at most 1,024 MiB | `.github/workflows/perf.yml`, nightly on `ubuntu-latest` (4 vCPUs, 16 GiB), record uploaded as the `perf-scan` artefact |
| 50,000 lines | at most 60 s | at most 512 MiB | the `cbom` job of `.github/workflows/ci.yml` on every push, and `scripts/verify.sh` |

Both bounds are generous on purpose (for 1,000,000 lines, about 12 times the time and 6 times the memory measured below; the 50,000-line smoke more, because a sub-second scan on a shared runner is mostly noise), so that a slow shared runner does not fail the job while a change that makes the scan quadratic, or holds every file in memory, does.

## Measurements

Release build of `aegisq` 0.9.0-dev (workstream 09-02), `--reproducible`, default features (syntax analysis on), on the build machine: a Linux x86_64 virtual machine (kernel 6.18) with 4 vCPUs of an Intel Xeon @ 2.10 GHz and 16,087 MiB of memory, Rust 1.97.0, the tree and the report on a tmpfs, and no other load. Each row is the median of three runs; the three runs differed by under 10 % in time and under 1 % in memory.

| Lines | Wall time | User time | System time | Peak RSS | Findings | Files scanned | Analysed with syntax rules | Fallbacks |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 50,000 | 0.71 s | 0.69 s | 0.01 s | 43.4 MiB | 2,667 | 112 of 112 | 88 | 0 |
| 1,000,000 | 14.35 s | 13.96 s | 0.18 s | 169.0 MiB | 53,049 | 2,168 of 2,168 | 1,730 | 0 |

The scan reads one file at a time on one thread, so time grows linearly with the lines and memory with the findings held for the report, not with the size of the tree. Files over 2 MiB are not parsed, and syntax analysis of a file stops after 750 ms and falls back to line rules (THREAT_MODEL T5b); the synthetic files are far below both, and no run fell back.

Not yet measured, and blocked on the owner: GitHub Actions has refused to start any job since 2026-12-08 (account billing), so the nightly perf job and the push-time smoke have not run on `ubuntu-latest`. Until they have, the bound rests on the measurements above. The first green run of `perf.yml` on the default branch is the evidence 1.0 needs.

## Failure isolation: what `catch_unwind` does and does not contain

AegisQ is built with the default `panic = "unwind"`, and every crate is `#![forbid(unsafe_code)]`.

- **The parser process.** `aegisq scan` runs `ast::analyze` (the tree-sitter parse and AegisQ's walks over the tree) in a process of its own, `aegisq parser-process`. A crash there, on Linux also the use of more than 1 GiB of address space, or no answer within 5 seconds costs one file its syntax analysis: it is scanned with line rules only, counted in `stats.syntax_fallbacks`, and makes the scan incomplete. The next file gets a new process ([THREAT_MODEL.md](THREAT_MODEL.md), T5b). `crates/aegisq-cli/tests/parser_process.rs` pins the limits and that the results are the same as without the process. The cost is about 0.1 s for a small tree and, for AegisQ's own `crates/` directory, 2.8 s instead of 2.0 s.
- **Syntax analysis.** `ast::analyze` runs inside `std::panic::catch_unwind` (`analyze_guarded` in `crates/aegisq-discovery/src/lib.rs`). A panic in AegisQ's own analysis code is a bug, but it does not end the scan: that file is scanned with line rules only, it is counted in `stats.syntax_fallbacks`, and a warning says so without the text of the panic.
- **Everything else that reads the files of a scan** runs inside `catch_unwind` too, since the ninth candidate: every file, archive member and KMS export (`guarded_file` in `crates/aegisq-discovery/src/lib.rs`). A panic there costs that file: it is counted in `stats.skipped_unreadable`, a warning names it without the text of the panic, and the scan is incomplete. The walker of image layers outside their members, the report writers and the rest of the command line are not guarded: a panic there ends the run with exit status 101. Findings are gathered before any output is written, so it leaves no report. Every parser is fuzzed for exactly this ([fuzz/README.md](../fuzz/README.md)); the target `scan_file` fails when the guard had to act.
- **What `catch_unwind` cannot catch.** An abort is not an unwind, so it ends the process whatever is around it: a panic while panicking, a stack overflow (AegisQ's tree walks are iterative, and nesting is bounded by the 2 MiB file cap), running out of memory (the archive readers' caps in `binary::Limits` and the 2 MiB text cap bound what is held), and anything that happens inside **C code**. The C code is tree-sitter's runtime and grammars (the `ast` feature: all eight source languages) and AWS-LC (through rustls and aws-lc-rs in `probe` and `bench`). An abort, out-of-bounds access or other memory error in that code can end the process or, in the worst case, corrupt its memory before it ends; `catch_unwind` does not help, and Rust's guarantees do not extend into it. For tree-sitter that process is the parser process, not the scan. On macOS and Windows its memory is not limited: scan code that you do not trust under a memory limit there. The other mitigations are the size cap and time budget per file, AegisQ's own fuzz targets over every grammar (`ast_*`), the grammars' upstream fuzzing (OSS-Fuzz), and builds without the C parsers: `aegisq scan --no-syntax`, or `aegisq-discovery` without its default `ast` feature (the pure-Rust CLI, `--no-default-features`, has no C dependency; CI checks this).
- **Out-of-process code.** Providers named with `bench kat --provider-cmd`, including the OpenSSL 3.5 C harness, run as separate processes ([PROVIDER_PROTOCOL.md](PROVIDER_PROTOCOL.md)): a crash or abort there ends only that process; the case it was answering and every later case of that provider fail, and the run exits with status 1 (THREAT_MODEL T29). The C harness is also run under AddressSanitizer and UndefinedBehaviorSanitizer in CI.
- **Probe.** A panic or abort during `aegisq probe` ends the run; the audit log already holds the `attempt` line written before each contact ([ALLOWLIST.md](ALLOWLIST.md)).
