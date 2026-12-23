# U10: data policy (format, resolver, engine, fixtures, replay)

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [U10-r1](reviewers/U10-r1.md) and [U10-r2](reviewers/U10-r2.md) (reviewers of `engine.rs` and `resolve.rs`), [U10-r3](reviewers/U10-r3.md) (reviewer of the other three), [U10-adv](reviewers/U10-adv.md) (adversary, all five). None saw another's result. All paths are G-SEC, behind `experimental-data-policy`.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-policy/src/data/resolve.rs` | `4b34a02baa2947f4d3247e0d49c21db8415bcb31aea80eaa89d176fc0e7a3b92` | **changes requested** (3 of 3) |
| `crates/aegisq-policy/src/data/engine.rs` | `41abc181770aab6404deb9a4a9b17b9807d9ca90791d3cf982371f125a363ca3` | **changes requested** (r1 and r2; the adversary approved, see Dissent) |
| `crates/aegisq-policy/src/data/format.rs` | `e7b17d11269aa1c1c7c1165fea86177627bd323ae6295a6e20b5231b15b9d5bb` | **changes requested** (2 of 2) |
| `crates/aegisq-policy/src/data/fixture.rs` | `2a7ab7c83d7fbfd6b5721f2106d28f72267e6e892ce0aabb3c9ada7e73433bb9` | **changes requested** (2 of 2) |
| `crates/aegisq-policy/src/data/replay.rs` | `49de76ba09992148688e1d65b4b2d1eed9bf6596bb421c0432a40cfa0f5048bc` | **changes requested** (2 of 2) |

**The main result:** the resolver accepts project files that loosen their org policy, although I-10 and T40 say it cannot. All three reviewers of `resolve.rs` found this independently.

What held: no path was found past the credential rule or an active kill switch. Missing counters count as exceeded. A waiver in a project file is refused. Expired waivers do nothing. Unknown keys and duplicate keys are refused. Project flows alone, in `fail-closed` mode, gave no loosening in 294,150 random requests. No panic in about 3,960 mutated inputs. Transform flows apply per part as FP-6 says, and the grouping of FP-7 hides no loosening, by a written argument of r2 that r1 agrees with.

## Findings (consolidated)

"Org" is the decision of the org policy alone, "effective" the one after `policy resolve` accepted the project. The lead reproduced the findings so marked through the command line.

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| U10-F1 | **high** (r2: medium) | `engine.rs:1377-1400,1233-1250`: a reroute target is judged only at the class whose flow reroutes. One detection turns "redact at A" into "reroute to B" without redaction, and B **denies** the same request when it is sent there directly. A project can add such a reroute. Reproduced by the lead | Judge the target at every class of the request; deny if one denies; keep the obligations of every class. The reference model has the same gap | r1-1, r2-10 |
| U10-F2 | **high** | In `transform` mode a project turns an org deny into allow-with-transform (`resolve.rs:1111`). Reproduced by the lead in three forms | Compare the decision after `transform` mode too | r1-3, r2-1, adv-1 |
| U10-F3 | **high** (r2: medium) | A project binding, class raise or deny flow without lists brings a default deny into the reach of an org waiver: deny becomes allow in `fail-closed` (`resolve.rs:1904,2033`). Reproduced by the lead in three forms | Search with the waivers applied; a flow without categories meets every grant | r1-4, r2-6, r2-7, adv-2 |
| U10-F4 | **high** (r2: medium) | Raising a class loosens a request with two parts: deny becomes allow in `fail-closed`. This is a counterexample to the argued step in S-11.5. Reproduced by the lead | Model a second part and the class range, or refuse the raise | r2-8, adv-3 |
| U10-F5 | medium (r2: high) | `hide_destinations` removes the org's `fail-closed` scope of that destination; under default `observe` deny becomes allow (`resolve.rs:859`). Reproduced by the lead | Keep the scope, or deny a hidden destination in every mode | r1-5, r2-2, adv-4 |
| U10-F6 | medium | A class raise can narrow the redacted categories, drop a carried redaction, or change the reroute target; the resolver compares only the kind of transform. The lead saw one form resolve | Compare obligations and targets | r1-7, r2-3, r2-4, adv-5 |
| U10-F7 | medium | Adding a category takes data out of a limit keyed on `uncategorised` | Refuse when a limit names it and none of the new categories | r1-6, r2-5 |
| U10-F8 | medium | The search is not exact, as T40 says: a deny from two conflicting reroutes is missed (`resolve.rs:1545-1656`) | Add pairs of reroute flows; correct the claim | r1-8, r2-9 |
| U10-F9 | medium | `engine.rs:976-1108`: in `transform` mode the alternative above the ceiling drops the transform of another matching flow | Offer it only when every matching transform flow qualifies | r1-2 |
| U10-F10 | medium | `policy test --fail-on-change loosening` exits 0 when a redaction is lost or a reroute moves outside, if `would_be` got stricter (`replay.rs:481-490`) | "Tightening" only when nothing else got weaker | r3-1, adv-6 |
| U10-F11 | medium (r3: low) | Parse errors repeat input that contains a quote or backtick (`format.rs:1509`). A credential used as a case id or key is printed whole (`fixture.rs:428,496`). Both contradict stated rules | Fixed texts by kind of error, with position only | r3-2, r3-3, adv-7 |
| U10-F12 | medium | The function that cleans error texts is quadratic (`format.rs:1526`): a 50 KB file took the lead 7.5 s, 100 KB passed 60 s in a debug build | Cut the message first | adv-8 |
| U10-F13 | medium (r3: low) | Common credential forms pass the check of fixtures: PGP private-key headers, `npm_`, `ya29.`, Azure account keys, `hvs.`, JSON passwords (`fixture.rs:92`) | Add them | r3-4, adv-9 |
| U10-F14 | low | Globs are compiled again for every part, outside the step limit; 32 KB of policy and 12 KB of fixtures ran over 50 s | Compile once; count the work | r2-11, r3-8, adv-11 |
| U10-F15 | low | `waivers.max_days` is enforced only by lint. Endpoints accept `/v1/..`, port `00443` and `127.1` | Refuse at parse | r3-6, r3-7, adv-10, adv-12 |
| U10-F16 | low | A session taint or an asserted label can lift a default deny; a used destination waiver is not recorded; `effective_class` can read public with restricted data in the request; `--require-coverage` mixes up equal ids of different kinds | See the reports | r1-9, r1-10, r2-12, r3-5 |

## Dissent

- `engine.rs`: the adversary found only low problems and approved it. It did not find F1 or F9. F1 was found by r1 and r2 independently and reproduced by the lead, so the verdict follows them.
- F1, F3 and F4: r2 rated them medium. The lead takes high, because a deny of the org becomes an allow, or unredacted data leaves. The feature is experimental and no gateway uses the engine today, which limits the present effect.
- F5: two of three rate it medium, because a gateway may have no route to a hidden destination.

## Not checked

`[crypto]` inheritance beyond reading, waiver files in a separate pinned file, the fuzz targets, and any fix. The random tests are small, and their zero results are weak evidence: they did not find most of the cases above.
