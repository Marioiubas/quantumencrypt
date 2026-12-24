# C2: experimental signing, and the AQ-11/AQ-12 packet (G-CRYPTO)

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [C2-r1](reviewers/C2-r1.md) (cryptographer), [C2-r2](reviewers/C2-r2.md) (protocol engineer), [C2-adv](reviewers/C2-adv.md) (adversary). None saw another's result.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-report/src/attest.rs` | `639ceff7cdee0ac40d18b1796b33b147fc1b30922f802c72d5eb6825673ef9ea` | **changes requested** (3 of 3) |
| `crates/aegisq-cli/src/cmd/attest.rs` | `f2c598afb2034b2faf3d7b2e5d221d2b782bbd92af440e2fe4458267cbc56528` | **changes requested** (3 of 3) |

What held: with a sound key, no reviewer got an altered message, an unlisted key, another namespace or an unsupported algorithm accepted, in black-box tests against OpenSSH 9.6p1. A race that swapped the report file during 400 runs changed no result.

## Findings (consolidated)

| ID | Severity | Where | Finding | Fix | Source |
|---|---|---|---|---|---|
| C2-F1 | medium | `attest.rs:344-366`, principal parsing in `AllowedSigners::parse` | With no space after a quoted principal, the options are swallowed into the principal name and dropped: `"alice"namespaces="git" ssh-ed25519 …`, also with `cert-authority`, `valid-before=` or an unknown option. The key is then allowed without its restriction; `ssh-keygen -Y verify` refuses. The design says such options are errors, never ignored. The lead confirmed it by reading the code. | Refuse a `"` anywhere inside the principals token, or tokenise as OpenSSH does | adv-1 |
| C2-F2 | medium | `attest.rs:221-267` | One signed statement can be read in two ways (AQ-11). Beyond the packet: a file that is both a statement and a DSSE envelope passes, which also defeats the packet's control C-1; JSON arrays are accepted for the structures; duplicate keys written with escapes pass. The comment at line 247 is wrong. An allowed key must have signed the bytes. | P-1, P-2, P-3, and require objects | r1-1, r2-1, r2-2, adv-4 |
| C2-F3 | medium | `cmd/attest.rs`, `attest.rs:553-566` | The caller cannot say whose signature is required (AQ-12) | P-7 | r1-2, r2-3 |
| C2-F4 | medium | `cmd/diff.rs:60-64`, `cmd/attest.rs:157` | `diff --require-signed` does not relate its two inputs: reversed, mixed-signer and cross-system pairs pass (AQ-12) | P-8 to P-10 | r2-4 |
| C2-F5 | low | `attest.rs:409` | Names in `namespaces="git, aegisq-report"` are trimmed, so a key OpenSSH refuses is accepted | Do not trim | all three |
| C2-F6 | low | `attest.rs` tokeniser | Unicode white space separates fields, a byte-order mark hides a comment sign, `\"` is not an escape | ASCII space and tab only; refuse a BOM and `\` | r2-5, adv-3 |
| C2-F7 | low | `attest.rs:557-562` | Quadratic work on principals: a file of 1 MB, inside the cap, took minutes | A set, or a cap on principals | r2-7, adv-6 |
| C2-F8 | low | `attest.rs:534` | Text before the armour and a non-empty `reserved` field are accepted; OpenSSH refuses both | Refuse both | r2-6, adv-8 |
| C2-F9 | low | `cmd/attest.rs`; `crates/aegisq-report/src/diff.rs:636-640` | Control characters of a file name or of the signed subject are printed raw; a line break in a file name forges a `verified:` line (the exit code stays 1) | Escape them | r2-9, adv-5 |
| C2-F10 | low | `attest.rs` DSSE branch | The signatures inside a DSSE envelope are ignored in silence and no PAE is computed | Remove DSSE input, or refuse it with a clear text | r1-4, r2-2 |
| C2-F11 | low | `attest.rs` principals | Names are cut at 256 characters and patterns are accepted. Harmless for display, unsafe once P-7 matches on them | Refuse both before P-7 is built | r1-5 |
| C2-F12 | low | `signing.md`, exit codes | A private key passed as report or statement does not exit 2 as documented | Fix code or text | r1-6 |
| C2-F13 | info | `attest.rs` | Small-order Ed25519 keys in the signers file are accepted, as in OpenSSH | State it, or refuse them | adv-7 |

## The packet: are F-1 to F-9 true?

Yes, both reviewers confirmed all nine. F-5 is incomplete: it says duplicate `_type` is always refused, and C2-F2 shows a file where it is not.

## The packet: decisions

"Agreed" means both reviewers reached it separately. Where they differ, the lead's recommendation follows, and the owner may choose otherwise. These are design decisions for an experimental feature: code written from them needs its own review at its own hash.

| Check | r1 | r2 | Decision |
|---|---|---|---|
| P-1 refuse duplicate keys anywhere | accept | accept | **Accepted.** Compare names after unescaping. Also refuse arrays where an object is meant |
| P-2 digest | change | accept | **Accepted: exactly one key, `sha256`.** r1 would allow other algorithms and ignore them; r2 showed that `sha256` and `sha512` can then name different files, which P-1 does not stop. AegisQ writes only `sha256` |
| P-3 strict v0 predicate | accept | accept | **Accepted** |
| P-4 unknown fields | change | accept (a) | **Changed:** refuse them in AegisQ's own predicate (agreed). In the Statement layer, r1 keeps in-toto's "MUST ignore", r2 refuses. Recommendation: ignore them there, as in-toto v1 says, and never print or pass them on |
| P-5 one subject | accept | accept | **Accepted: exactly one** |
| P-6 correct the comment | accept | accept | **Accepted** |
| P-7 `--signer` | accept | accept | **Accepted**, exact string equality, after C2-F1, F6 and F11 are fixed |
| P-8 same principal | explicit form only | accept | **Accepted: same principal**, or two explicit options |
| P-9 order of `generated` | accept | accept | **Accepted.** Both fixtures of positive control V-14 have the same `generated`, so V-14 must change with it. For CBOM inputs the time can be empty: refuse then |
| P-10 same subject | accept | accept | **Accepted**, as a consistency check; an empty subject is refused |
| P-11 `--max-age` | optional | reject | **Not accepted now.** The time is the signer's claim, and the name suggests more |
| P-12 print signer, subject and time | accept | accept | **Accepted**, on standard error, escaped (C2-F9) |

| Question | Answer |
|---|---|
| Q-1 | Exactly `{sha256}` (dissent of r1 above) |
| Q-2 | Refuse in the predicate; in the Statement see P-4 (dissent) |
| Q-3 | Yes, for v0 (agreed) |
| Q-4 | Exactly one subject (agreed); the name is shown, not matched |
| Q-5 | Mandatory for `diff --require-signed` (agreed); r2 also for `verify` |
| Q-6 | Same principal (agreed) |
| Q-7 | Refuse ties unless an explicit option allows them (agreed) |
| Q-8 | r1: worth having; r2: omit. Recommendation: omit |

The four questions of `signing.md`, agreed by both: require an identity; no RSA and no `sk-*` keys for now; SSHSIG version 1 only is right; the v0 `predicateType` under the repository URL is acceptable while the feature is experimental.

`diff.rs` was read as the caller only. It has no verdict here from its own unit; see the report readers' unit.

## Not checked

The source of the `ssh-key` crate (held out for the corpus, so only black-box tests), the curve crates, OpenSSH versions other than 9.6p1, hardware keys, cosign, Windows and macOS. None of the accepted checks is implemented or tested.
