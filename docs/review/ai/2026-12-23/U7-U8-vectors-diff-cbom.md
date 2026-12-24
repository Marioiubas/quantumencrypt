# U7 and U8: vector files, external provider, report diff, CBOM reader

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [U78-r1](reviewers/U78-r1.md) (reviewer), [U78-adv](reviewers/U78-adv.md) (adversary). Neither saw the other's result. All paths are G-SEC.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-bench/src/acvp.rs` | `305dde2788b0be2bb72468a9855d0e854197d5b45f974536449189a62b8fdcf3` | **changes requested** (r1 approve, adversary changes; see Dissent) |
| `crates/aegisq-bench/src/providers/external.rs` | `e391b849d6773c988004fc9c284926983cdfead60f18fa60e18cdf8630f42cab` | **approved** (2 of 2) |
| `crates/aegisq-report/src/diff.rs` | `610be2c883c0706c98299069ddc92c400150dd8426cf115a6b442dce6a062853` | **changes requested** (2 of 2) |
| `crates/aegisq-report/src/cbom_in.rs` | `cf3a15ccc83c68121fafc6587238a24e7409e872d1e93b130089966b2b1c6423` | **changes requested** (2 of 2) |

What held: a hostile provider that crashed, hung, flooded either stream, forked, sent long, deep, repeated or unordered lines, or answered every case with an error or a rejection never produced a pass. A key `value` in its proper place in a CBOM never reached any output. Deeply nested input is refused.

## Findings (consolidated)

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| U78-F1 | medium | `diff --fail-on-new` ignores coverage (`diff.rs:35-60,597`). An incomplete newer scan gives exit 0 and no warning, where `scan --fail-on` exits 1. Reproduced by the lead. The same gap as U9-F1 | Read `coverage`; fail on an incomplete newer side unless a flag allows it | r1-1 |
| U78-F2 | medium | Suppressing an old finding hides a new one of the same kind (`risk.rs:86`, `diff.rs:519`). Add an MD5 call above an old one and put `aegisq:ignore` on the old one: `--fail-on-new info` exits 0 and the new line is not listed. Reproduced by the lead with two real scans | When suppressions rise and the active count does not fall by as many, report the surplus as new | adv-3 |
| U78-F3 | medium | A private-key component without `evidence.occurrences`, or spelt `Private-Key`, passes `policy check` (`cbom_in.rs:413,441,494`). In a CBOM with AegisQ identities there is no note at all, also for RSA-1024. T27 and POLICY.md are false | A finding without a location; refuse unknown type labels; note every asset left out | r1-2, adv-5, adv-6, U9-adv-2 |
| U78-F4 | medium | Vulnerable algorithms in a foreign CBOM read as quantum-resistant or hybrid (`cbom_in.rs:300-330,367,427`): `ElGamal-SHA256`, the name `ML-KEM-768` with the RSA OID, an RSA certificate whose key reference does not resolve, RC4 beside ML-KEM | Take the worst of name, OID and references; anything unexplained is at best `unknown` | r1-3, adv-4 |
| U78-F5 | medium (r1: low) | Each occurrence clones the whole asset (`cbom_in.rs:525,574`). A CBOM of 1 to 3 MB aborts under a 6 GB limit | Cap occurrences or share the asset | r1-4, adv-7, U9-adv-4 |
| U78-F6 | medium | A set listed in `MANIFEST.json` may be missing or empty and `bench kat --vectors` exits 0 with no warning (`aegisq-bench/src/lib.rs`, `load_dir`; not a gated path). Reproduced by the lead, as [EXT-F2](provider-helpers.md) | Require every listed set; name every skipped file | adv-1, r1 (note) |
| U78-F7 | low | A `preHash` group without `hashAlg` runs as pure ML-DSA and its negative cases pass. An ML-KEM group with an unknown `function` is skipped case by case with exit 0. T19 and the comments "never left to a default" are false (`acvp.rs:85-104`, `kat/mldsa.rs`, `kat/mlkem.rs`) | Refuse both in `check` | r1-7, r1-8, adv-2 |
| U78-F8 | low | Raw escape bytes from reports, file names and vector files reach text and Markdown (`diff.rs:612-690`) and `bench` output | One filter for all rendering | r1-5, adv-9 |
| U78-F9 | low | A value of the wrong type is repeated in full in the parse error on stderr, key text included (`cbom_in.rs:68,513`) | Print the position and the expected type only | r1-6, adv-8 |
| U78-F10 | low | A provider that answers only `unsupported` gives exit 0, because built-in passes count for it (`cmd/bench.rs`) | "No test ran" per provider | r1-9, adv-10 |
| U78-F11 | low | Crafted fields collide best-effort identities, so a new RSA key reads "unchanged" (`cbom_in.rs:576`). 24.6 MB of long names take 17.5 s | Hash length-prefixed raw fields; cap name length | adv-11, adv-12 |
| U78-F12 | info | The external provider inherits the whole environment, CI tokens included. There is no limit for the whole run. A forked child outlives it (T29 says so) | Document, or offer an allow-list of variables | r1-10, adv-13 |

## Dissent

- `acvp.rs`: r1 saw U78-F7, rated it low and approved. The adversary asked for changes, mainly for F6, which is in another file. The lead asks for changes because of F7 alone: the check in `acvp.rs` promises that no interface is left to a default, and that is false for `hashAlg`.
- F5: the lead takes medium, because a small file ends the process.

## Not checked

Full NIST vector sets, AI fields in `diff`, signed reports, systems other than Linux, fuzz targets, and any fix. FNV-1a fingerprint collisions were reasoned about and not built; the project claims no tamper resistance for them. The provider implementations are a separate unit.
