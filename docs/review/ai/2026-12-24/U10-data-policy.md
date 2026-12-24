# U10: the data-policy engine

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [U10-r1](reviewers/U10-r1.md) (`engine.rs`, `resolve.rs`), [U10-r2](reviewers/U10-r2.md) (all five files), [U10-adv](reviewers/U10-adv.md) (adversary, all five). None saw another's result before its own first pass was written. The feature is experimental and nothing enforces its decisions online yet.

| Path (`crates/aegisq-policy/src/data/`) | SHA-256 | Verdict |
|---|---|---|
| `engine.rs` | `4211e8a5e3c574f0aebf7919f8d3c2dcd5b40b7d65da6fe58512c84a196a5b7f` | **changes requested** (3 of 3) |
| `resolve.rs` | `c11b7664ae7d931b71525c7320ec55f73df45f57c02835c9f20cf7bf2354bfc0` | **approved** (3 of 3) |
| `format.rs` | `147358845d7837aca6578e9c930338d6891969f8c22db2895b98bb9f4a8502cb` | **changes requested** (2 of 2) |
| `fixture.rs` | `c5e8d7f9e039e2a53a91b167946cda4c455686461731781586dbfaba3b5dcec6` | **approved** (2 of 2), low findings open |
| `replay.rs` | `06427091809ffdfdccf1ad71958c1146bfbb9aacb3fd929b7bc7868b57e3630f` | **changes requested** (2 of 2) |

**What held: the main claim.** The outcome of a request was never weaker than the organisation's own file gives. Three separate generators compared more than 2 million decisions, most of them with arbitrary merged rules, which is more than a real project file can do. No obligation was lost and no reroute moved. `restricted` was never lowered. Missing counters deny. Changed, missing or nested organisation parts were refused.

## Findings (consolidated)

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| U10b-1 | medium | `merge_obligations` (`engine.rs:370`) is quadratic in the transform flows, for each part, and has no work limit. A policy of 352 KB and a fixture of 874 bytes with **one** request gave no decision in 110 s in the lead's run. All caps are kept. FP-14 calls this work "linear or bounded". Not a regression | Collect flows and categories in sets for each part and kind; add a work limit | r1-1, r2-1, adv-1 |
| U10b-2 | medium | A waiver that turned a deny into a release is not named when a part of another class is stricter (`engine.rs:1705-1712`). With a mode waiver the record says `fail-closed`, `would_be: deny` and `allow-with-transform`, with no waiver. The design (6.3) promises the name. Reproduced by the lead | Unite the waivers of every cell that would have been stricter without them | r1-2 |
| U10b-3 | medium | Two classes that reroute to different targets are denied, but `would_be` says `reroute`, also in `observe` (`evaluate`, `merge_equal`). I-18 and T42 say the opposite | Set `would_be` to deny when the targets differ | r2-2 |
| U10b-4 | medium (adversary: low) | A table header given twice prints a key of the input in the error (`format.rs:1601`, `scrub`). In `policy lint`, `policy test` and `policy check` this is a **new fault**: the old candidate printed `(value)`. `scan` with `aegisq.toml` does it too; there the old candidate printed the whole line. Reproduced by the lead with both programs | Remove the prefix `invalid table header` before the kind is chosen | r2-3, adv-4 |
| U10b-5 | medium | The comparison with a baseline leaves out the request's `class` (`replay.rs:152-176`). A source lowered from confidential to internal passes `--fail-on-change any` | Compare `class` | r2-5, adv-3 |
| U10b-6 | medium | The report of `policy test` is built in memory: 405 KB of policy and 335 KB of fixtures took 4.0 GB, and JSON stopped at a limit of 6 GB | Cap the coverage entries for each case, or write the report as a stream | adv-2 |
| U10b-7 | low | A baseline without cases, or with another `schema_version`, passes both change gates. The lead lowered this from medium: every case is listed as "added" | Refuse such a file | r2-4 |
| U10b-8 | low | A request without a project or environment gets the default mode, although a stricter scope exists (`engine.rs:1373`); a label that no map names is not recorded (`:603`); one set of counters serves limits with different windows (`:222,1289`) | See the reports | r1-3, 5, 6 |
| U10b-9 | low | The merged endpoints of an effective file are not compared with the organisation's part it carries (`format.rs:2368,2417`). The recorded mode can be lower than the organisation's, against S-10.4 (`engine.rs:1738`) | Check them; correct T40 and S-10.4 | r1-4, adv-6 |
| U10b-10 | low | Two spellings of one endpoint are accepted; several credential shapes are missed in fixtures; a token as a rule id of a baseline is repeated; a flow that is always overridden counts as exercised; `expect = allow` passes in `observe` whatever the flows say | See the reports | r2-6 to 10, adv-5, 7, 8 |

## The findings of 2026-12-23

| Finding | Result | Why |
|---|---|---|
| U10-F1 to F9 | fixed | Original inputs. The organisation floor removes the common cause of F2 to F8 |
| U10-F10, F12, F13, F15 | fixed | Original inputs and variants. F13: a bare 40-character secret and a few new forms are still missed (low) |
| U10-F11 | **partly**; answer not accepted | The nine original inputs are clean; a repeated header still prints a key (U10b-4) |
| U10-F14 | fixed for path patterns | The same kind of cost remains in U10b-1 |
| U10-F16 | **partly** | "A destination waiver that decides is recorded" is false for a mixed request (U10b-2) |

## Dissent

- `engine.rs` speed: all three say medium. It is not rated high, because today only the offline `policy test` runs it. It must be fixed before any online use.
- `format.rs`: the adversary called the error text low, but also asked for changes, because the code states the opposite.

## Not checked

`lint.rs`, SARIF and Markdown output, the resolver near its step limit, whether longer Mosca times move a finding out of an organisation rule, the author's tests. Reviewer 2 saw the author's answers for F10 to F13 and F15 before testing them again.
