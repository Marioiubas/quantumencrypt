# V5: experimental signing and one reading (G-CRYPTO), commit 98982a7

This is an AI review. The author and the reviewers are AI models and may share blind spots.

**Phase 1 was not blind.** My first command printed the old unit report (both dates of C2-attest.md) by mistake, before I had read the code. RESPONSE.md was opened only after the phase 1 findings were written down. Treat the phase 1 findings as informed by the old report; V5-1 in particular is the mirror image of the old C2b-2.

## Files and verdicts

| File | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-report/src/attest.rs` | `f7e9b0a152904e6f3561a5580894e24fd84d2d74f1f918827707bb76243672b3` | **approved** (all lines read; no finding) |
| `crates/aegisq-cli/src/cmd/attest.rs` | `7dda07f7f00d89581e3883f298a0eca1975fb1b2932b21aa192d4dc2740e0ae7` | **changes requested** (V5-1) |
| `crates/aegisq-core/src/one_reading.rs` | `4a218ce59d2194092c866db08634f71605d20500a3cce342d8ff1c2ddb048582` | **approved** (all lines read; info only) |

Also read, without a verdict: `cmd/diff.rs` (all), the changes of `cmd/mod.rs`, `Snapshot::from_bytes` and `from_json` in `diff.rs`, the output macros in `main.rs`, `docs/design/signing.md`, row T28.

**Binary.** The supplied `aegisq-6` has no `verify` or `attest`: it was built without `experimental-signing`. I used a debug build of the same commit with that feature, produced by running the `signed_diff` test target with `--list`. Times below are for a debug build. `aegisq-pin` has the feature.

## Findings

| ID | Severity | File:line | In short | Since 4cfb921 |
|---|---|---|---|---|
| V5-1 | medium | `cmd/attest.rs:396-418` | An older signed report as the *earlier* input hides a regression with every new flag set, and the output does not list this limit | Behaviour older; the incomplete list of limits is new |
| V5-2 | low | `cmd/attest.rs:256-270` | `diff --require-signed` accepts a signed report with keys that differ only in case; another reader sees other findings | Older for reports; fixed only for statements |
| V5-3 | info | `cmd/attest.rs:185-229` | `verify` exits 0 for a signed report that repeats a key; `diff` refuses the same file | Older |
| V5-4 | info | `one_reading.rs:36-40` | JSON nested deeper than 128 is reported as "it is not JSON" (by reading, and the unit test asserts it) | New |
| V5-5 | info | `cmd/mod.rs`, `to_stdout` | With standard output closed (`>&-`), `verify` exits 0 and the result is lost. `/dev/full` and a closed pipe give 2 | Not compared |

### V5-1 (medium): an old baseline passes, and nothing says so

Three reports of subject `sys`, all signed by `a@x`: b0 (time 500, has two findings), b1 (time 1000, they are fixed), b2 (time 3000, they are back). The right baseline for b2 is b1. Somebody without a key puts b0 in its place:

```
aegisq diff b0.json b2.json --require-signed --allowed-signers al --signer a@x --fail-on-new low \
  --after-sha256 <sha256 of b2> --subject sys --after-not-before 1970-01-01T00:50:00Z
```

| Earlier input | Exit | Limits in the output |
|---|---|---|
| b1 (right) | 1, "2 new or worsened finding(s)" | |
| b0 (older) | **0** | only "the times and subjects are what the signers declared; nothing else vouches for them" |

- **Cause.** `check_signed_pair` names the missing freshness of the later input only. There is no flag that says which earlier report is meant, and `--after-sha256` removes the last note about freshness.
- **Why medium.** It needs no key, every protective flag is set, and the gate passes. `signing.md:141` honestly lists the earlier input as "Not stopped". But line 143 says that the diff names the limits in every format, and this one is not named. The old C2b-2 was rated medium for the same gap on the other side. An owner who counts `signing.md:141` as enough would call this low.
- **Fix.** Add `--before-sha256`, and without it always add a limit such as "nothing shows that the earlier input is the baseline you mean". The limit alone would close the finding.

### V5-2 (low): case of keys in a signed report

`case.json` is a clean signed report with a second member `"Findings"` that holds the findings of the bad one. `casegen.json` adds `"Generated"` and `"Subject"`.

| Input | `diff --require-signed --fail-on-new low` | Go `encoding/json` reads |
|---|---|---|
| `case.json` | exit 0, no note about it | 3 findings (AegisQ: 1) |
| `casegen.json` | exit 0 | subject `zzz`, time 2030 (AegisQ: `sys`, 1970) |
| CBOM with `"Timestamp"` beside `"timestamp"` | exit 0 | not run |
| CBOM with `"Components"` | exit 2, unknown field | |

- **Cause.** `one_reading::check` compares exact keys. The folding is only in `check_statement`. The comment at line 256 says the bytes "must have one reading"; `signing.md` promises only that repeated keys are refused, so the document is not wrong. T28 says "Keys that differ only in case are refused too", which reads as if it covered reports.
- **Why low.** The signer must have signed such a file, and AegisQ never writes one. The same fault in statements was rated medium in the old report, partly because a document claimed the opposite.
- **Fix.** Move the folded check into `one_reading` and use it for signed reports too, or limit the comment and T28 to statements.

## Old findings (second date; all were in these files)

| Old | Now | Checked by |
|---|---|---|
| C2b-1 case of keys in a statement | fixed for statements; the same in reports is V5-2 | unit test run, code read |
| C2b-2 stale later input | fixed as answered: note without flags; `--after-sha256` and `--after-not-before` refuse (exit 2). The earlier input is V5-1 | stale report, equal bound, other offset, one nanosecond later, wrong and empty digest |
| C2b-3 weak subject | answer accepted: `scan --subject`, `diff --subject`, note otherwise. A later scan with `--exclude` exits 1 | other case, trailing space, look-alike letter, invisible character |
| C2b-4 reversal with `--allow-unordered` | fixed: exit 2; `aegisq-pin` exits 0 | swapped pair |
| C2b-5 compressed key, invalid lines | fixed | unit tests run; wrong type names against `ssh-keygen` |
| C2b-6 cut CBOM subjects | fixed | two subjects of 1,102 characters: exit 2, and 0 with a warning under `--allow-subject-change` |
| C2b-7 saved diff | fixed, except the limit missing in V5-1 | JSON and Markdown |
| C2b-8 output errors | fixed: exit 2 on `/dev/full`; `aegisq-pin` 101 | `verify`, `attest`, `diff`, stdout and stderr |
| C2b-9 memory of `attest` | fixed: 20 MB version 53 MiB; 96 MB report 198 MiB, 3.5 s | measured |
| C2b-10 FIFO, repeated key, array | fixed: default path exits 2 at once (`aegisq-pin` waits); a repeated key is refused by `diff`. `verify` is V5-3 | FIFO, directory, symbolic link, hard link as `attest -o` |

First date: C2-F1, F3 and F9 were run again as variants, and F5, F6 and F8 through the unit tests; all are fixed. The others were not run again.

**What did the fixes break?** I found no regression. Files with CRLF, tabs, RSA and P-384 lines beside a usable key still work.

## What held

Compared with `ssh-keygen -Y verify` (OpenSSH 9.6p1):

| Set | Cases | AegisQ accepts what OpenSSH refuses |
|---|---|---|
| Hand-written signers lines, options, validity times, keys, namespaces | 55 | 0 |
| Signature armour and blob variants | 15 | 0 |
| Random changes of a signature blob | 700 (all refused by both) | 0 |
| Random changes of a signers line | 700 (21 accepted by both) | 0 |

- AegisQ is stricter in known ways: RSA and P-384, any `valid-after` or `valid-before` (exit 2 even when the window is open), namespace patterns, text after the armour, a blank line in it, version 0. These match `signing.md`, except that text after the armour and a blank line are not mentioned there.
- `--signer`, `--before-signer` and `--after-signer`: a wrong, swapped, missing or half-given signer is refused.
- A line break in a file name cannot forge a `verified:` line. A private key as report, signature or signers file exits 2 and is not echoed.
- JSON errors did not repeat a value placed in a field of the wrong type (two cases).
- A signers file of about 1 MB took 0.5 s; a signed report of 10 MB with 700,000 keys took 1.7 s.
- Tests run and passed: 15 in `attest::tests`, 2 in `one_reading`, 8 in `signed_diff`. None covers an older earlier input, or case in a signed report.

## Not checked

The source of the `ssh-key` crate (held out), the curve crates, other OpenSSH versions, hardware keys, certificates that are really signed, Windows and macOS, cosign and in-toto libraries, the fuzz targets, side channels. `attest_cli.rs` was not run. The use of `one_reading` in the bench crate was not judged.

## Lead's check and severity
The lead read `check_signed_pair` and the threat table of `docs/design/signing.md`; the inputs of V5-1 were not run again. The cause is as described: no limit is ever printed for the earlier input.

**The lead lowers V5-1 from medium to low.** The design document says plainly that an old signed report as the earlier input is "Not stopped", and that the gate must fetch the right one. What is false is the next promise, that the diff names its limits in every format. A stated rule that is false in practice is enough for the verdict, so `cmd/attest.rs` stays at **changes requested**. Printing the limit closes it; `--before-sha256` would be better.
