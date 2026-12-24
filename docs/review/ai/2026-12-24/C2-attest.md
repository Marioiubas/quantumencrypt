# C2: experimental signing (G-CRYPTO)

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [C2-r1](reviewers/C2-r1.md) (cryptographer), [C2-r2](reviewers/C2-r2.md) (protocol engineer), [C2-adv](reviewers/C2-adv.md) (adversary). None saw another's result.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-report/src/attest.rs` | `be287ed37967e34c068e052a185fefd21081f6b712b4833c00ad35ad0765e327` | **changes requested** (r1 and the adversary; r2 approved, with C2b-1 as a borderline low) |
| `crates/aegisq-cli/src/cmd/attest.rs` | `e705a46f08279c0b2e5642bc255fa1b89228f707a9e885e9c60170a77ad2dfd7` | **changes requested** (r2; r1 and the adversary approved, see Dissent) |

**What held:** nobody got exit 0 for bytes that the named signer did not sign. Against OpenSSH 9.6p1, about 50,000 changed allowed-signers and signature files gave one accept-difference (C2b-5, a compressed P-256 key that is harmless). Swapped files, races, FIFOs, wrong keys, namespaces and principals failed as they should. Both files are far better than on 2026-12-23.

## Findings (consolidated)

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| C2b-1 | medium (r2: low) | A signed statement can still have two readings, by the case of a key. With an extra `"Subject"` (or `"Digest"`, `"Predicate"`, `"PredicateType"`), `verify` exits 0 for one report, and Go's `encoding/json`, which ignores case, reads another (`attest.rs:389-432`). `signing.md` and T28 say one reading. Tested with Go's standard library, not with cosign. The signer must have signed such a statement | Refuse a key that equals a defined or DSSE name when case is ignored | r1-1, r2-3, adv-1 |
| C2b-2 | medium | `diff --require-signed` accepts a stale report as the later input. With reports of three times t0 < t1 < t2 and a regression in t2, passing t1 in place of t2 exits 0 without a warning (`cmd/attest.rs:252`). No key is needed. `signing.md:93` and its threat table say that the order check stops "an old signed report … passed as the new one"; the row that admits missing freshness names only `verify` and the earlier input. Reproduced by the lead | Correct the documents and say it in the output; or let the caller give the digest or a lower bound of the time of the later report | r2-1 |
| C2b-3 | medium | The subject that must be equal is only the base name of the scanned directory, and `scan` cannot set it. Reports of two systems that are both scanned in `app/` compare as the same (`cmd/attest.rs:258`, `cmd/scan.rs:306`). A later scan with `--exclude` shows regressions as resolved without a warning | Let `scan` take a subject; compare the scan scope; say in the documents that the check is weak | r2-2 |
| C2b-4 | low | `--allow-unordered` also accepts a proven reversal: swapped inputs with `--fail-on-new low` exit 0 | Accept only equal or missing times | r1-6, r2-5 |
| C2b-5 | low | A compressed P-256 key is accepted where OpenSSH refuses the line; some lines that OpenSSH calls invalid are skipped, not refused | Refuse both | r1-3, r1-4 |
| C2b-6 | low | CBOM subjects are compared after cleaning and cutting at 1024 characters, so different ones can be equal | Compare the raw values | r1-5, adv-4 |
| C2b-7 | low | The saved diff names neither the signers nor the exceptions used, nor `UNREVIEWED`; only stderr does | Put them in the diff | r1-8, r2-4 |
| C2b-8 | low | A failed write to stdout panics with exit 101. It never exits 0 | Return exit 2 | all three |
| C2b-9 | low | `attest` reads the fields of a report in full: 20 MB took 1.9 GB of memory, 100 MB failed under a limit of 8 GB | Skip the values | adv-2 |
| C2b-10 | low | A FIFO at the default signature path makes `verify` wait for ever; a repeated key in unread fields of a signed report is accepted; a JSON array is attested as a report | See the reports | adv-3, r1-7, r2-6 |

## The questions of the package

1. **One reading?** Yes for repeated, escaped and deep keys and trailing data. No for the case of keys (C2b-1).
2. **One line for key, namespace and principal?** Yes.
3. **Is AQ-12 closed except for freshness?** No: C2b-2 is a part of freshness that the documents claim to stop, and C2b-3 weakens "same subject".
4. **Are the exceptions visible?** On stderr only (C2b-7), and one is too wide (C2b-4).
5. **Exit codes?** No failure exits 0. Output errors exit 101 (C2b-8).

## The findings of 2026-12-23

C2-F1 and C2-F3 to F13: **fixed**, with the original inputs and variants. C2-F2: **partly**; every form reported then is refused, the case of keys is open (C2b-1). C2-F4 is fixed as reported; C2b-2 and C2b-3 are new cases of the same subject.

## Dissent

- `cmd/attest.rs`: r1 and the adversary count the missing freshness as documented and approved the file. The lead follows r2, because the sentence in `signing.md` is wrong for the later input and a pipeline built on it lets a regression pass. If the owner prefers, correcting the documents closes C2b-2 without a code change, but the ledger entry then needs a new look.
- C2b-1: r2 rated it low, because the signer must cooperate.

## Not checked

The correctness of ed25519-dalek and p256, side channels, hardware tokens, cosign and in-toto libraries, Windows, other OpenSSH versions, the fuzz targets.
