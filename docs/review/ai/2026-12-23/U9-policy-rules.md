# U9: policy rules and configuration

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [U9-r1](reviewers/U9-r1.md) (reviewer), [U9-adv](reviewers/U9-adv.md) (adversary). Neither saw the other's result.

| Path | SHA-256 | Gate | Verdict |
|---|---|---|---|
| `crates/aegisq-policy/src/rules.rs` | `43396454a855e26302103fd9753b096d69e9ce5d4e2d9a92859901846dee4a75` | G-SEC | **changes requested** (2 of 2) |
| `crates/aegisq-policy/src/config.rs` | `d665e0e4d609106ed00f6fca5586c4d14b4ca08aa9cb617119067ae8cf185d6c` | none | **changes requested** (r1 approve, adversary changes) |

What held: no waiver, ignore, date, severity, threshold, scope or edited suppression cleared a private-key finding that was in the report. Misspelt keys, empty lists and wrong dates in a rule file are refused with exit 2. The pattern-length bound of `6ee797e` works for one pattern and one set.

## Findings (consolidated)

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| U9-F1 | medium | `policy check` passes a report whose scan was incomplete (`rules.rs:1393`, `cmd/policy.rs:85`). The scan says `coverage.complete = false`, and the check exits 0 with no message. A private key moved to `vendor/` or `dist/` passes the documented pipeline. Contradicts D-1. Reproduced by the lead | Read `coverage`; fail when incomplete unless a flag allows it; say so in every format | r1-1, adv-3 |
| U9-F2 | medium | A pull request can loosen a rule file pinned with `--policy-sha256`: it puts a `[[scope]]` with a waived name first in its own `aegisq.toml` (`rules.rs:511`, `config.rs:208`). Exit 1 becomes 0 with the same pin. POLICY.md says the pin prevents this. Private-key findings are not affected. Reproduced by the lead | Record in the report where the policy came from, and refuse or warn when a rule uses `scope` and it came from the scanned tree. Correct POLICY.md, T26 and trust note 2 | r1-2, adv-1 |
| U9-F3 | medium | The number of scopes is not bounded (`config.rs:184`, `risk.rs:125,177`). 184 KB of `aegisq.toml` and 2,000 findings take about 27 s instead of under 1 s; larger inputs passed 60 s. The file is loaded from the scanned tree. `6ee797e` does not cover this | Cap scopes and patterns; look a scope up once per path | adv-5, r1-4 (low) |
| U9-F4 | low | Rules times findings is not bounded in the check: an abort on a 6.3 GB allocation under a 6 GB limit | Share rule text between entries; cap entries with exit 2 | r1-4, adv-8 |
| U9-F5 | low | Errors about `aegisq.toml` print its text and raw escape bytes; a scope name also reaches stderr raw | The line number and `scrub`, as in `rules.rs` | r1-3, adv-9 |
| U9-F6 | low | Rules that can never match (`./src/**`, `src/`, a mistyped scope or algorithm) load silently, and `*` in `paths` crosses `/` without the documentation saying so | Refuse impossible globs, list rules that matched nothing, document `*` | r1-6, adv-6, adv-7 |
| U9-F7 | low | A file name can put HTML into the Markdown output (`cmd/policy.rs:189,292`) | Escape it | r1-5 |

Outside these two paths: a CBOM private-key component without occurrences passes, and a 0.9 MB CBOM exhausts memory (`cbom_in.rs`, see the U8 report); a key in `__pycache__` passes `scan --fail-on` as declared scope (`lib.rs:81`).

## Dissent

r1 rated the scope bound low (it fails by timeout, never by passing) and approved `config.rs`. The adversary rated it medium. The lead takes medium: the file is loaded automatically from an untrusted tree, and `6ee797e` was made to stop exactly that kind of hang.

## Not checked

Builds without `experimental-ai`, Windows and macOS, `policy lint`, `resolve` and `test`, and any fix. Times come from a loaded machine, so read the growth and not the values.
