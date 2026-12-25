# U9: policy rules and evidence

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `cfbac697ac59ca816ea62907801be9f7a2492d13c9781c2cf50d05dd46da70d2`, compared with `98982a7`. Reports of the reviewers, with inputs, lines and fixes for every finding: [GX](reviewers/GX.md), [U9A](reviewers/U9A.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-core/src/recognised.rs` | `a21e31bc1a9d9f7b76389530aff54eff39cd53f2fc9ae3da7b1db546c07f88c8` | approved | none | U9A-4 low |
| `crates/aegisq-policy/src/rules.rs` | `777a9326d126f03b3f5e9d6743025a6eaa9e2a98515158a94900640f54021c9e` | **changes requested** | none | U9A-1, U9A-2, GX-1 medium; GX-2, U9A-8 low; GX-6 info |
| `crates/aegisq-policy/src/evidence.rs` | `91c220c829e29f027a56f72a4236971fb0d2014e9bd622c6a1907046922bb13c` | approved | none | U68A-4, U9A-3 (new), U9A-6 low |

## Read and checked

The three gated files and `cmd/policy.rs` in full, by one reviewer, and an adversary. The rule engine for findings did **not** have two reviewers blind to each other; the data policy engine (unit U10) did.

Held: a finding about a private key was never waived.

## Findings

### U9A-1, medium, older: a waiver with a wildcard covers an algorithm that it does not name
`crates/aegisq-policy/src/rules.rs`, `names_all`. Run by the lead. The finding `SHA1withRSA`, the waiver `algorithm = ["SHA*"]`: RSA is waived too, exit 0. The documents say that a waiver must name everything.
**Fix:** a part counts as a spelling of the name only when the rule gives the name in full.

### U9A-2, medium, older: a misspelled pattern is silent beside one that matches
`rules.rs`, `evaluate_counted`, `hint`. The rest of V11-3. Run by the lead. Deny `["SHA1*", "MD5"]`, MD5 waived: SHA-1 passes, exit 0, no hint.
**Fix:** check every pattern of every deny rule.

### GX-1, medium
See [U7 and U8](U7-U8-vectors-reports.md). Half of it is in `rules.rs`.

### Low and info
U9A-3 (NEW, `evidence.rs`: the note on `--exclude` is lost in a CBOM with many patterns), U9A-4 (`recognised.rs`, forms of an OID), U9A-5 (NEW, `cmd/policy.rs:201`: `--max-age` panics at the end of the calendar), U9A-6, U9A-7, U9A-8 (time grows with rules times waivers: 310 KB take 37.7 s), GX-2 (a waiver covers another size), GX-6 (info).

## Dissent

None.

## Not checked

Whether the shipped policies say what NIST and CNSA say, beyond their changes.
