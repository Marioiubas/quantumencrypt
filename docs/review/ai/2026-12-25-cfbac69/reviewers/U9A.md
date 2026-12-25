# U9 Policy rules: reviewer A

Role: G-SEC, unit U9, reviewer A, phases 1 and 2. Commit cfbac69, compared with 98982a7. This is an AI review.
Binary `old-all` used here: sha256 `9bea46d3...` (the corrected build). An earlier `old-all` was a copy of `new-default`; every result made with it was thrown away and run again.

| File | sha256 | Read | Verdict |
|---|---|---|---|
| crates/aegisq-policy/src/rules.rs | `777a9326d126f03b3f5e9d6743025a6eaa9e2a98515158a94900640f54021c9e` | whole | **changes requested** (U9A-1, U9A-2) |
| crates/aegisq-core/src/recognised.rs | `a21e31bc1a9d9f7b76389530aff54eff39cd53f2fc9ae3da7b1db546c07f88c8` | whole | approved (low: U9A-4) |
| crates/aegisq-policy/src/evidence.rs | `91c220c829e29f027a56f72a4236971fb0d2014e9bd622c6a1907046922bb13c` | whole | approved (lows: U9A-3, U9A-6) |
| crates/aegisq-cli/src/cmd/policy.rs (ungated) | `99fe7b8519c3a2ed39476aea2d1d22c8365993223f8e02393f8810b7534cf428` | whole | no gate; lows U9A-5, U9A-7 |
| policy lib.rs, risk.rs (ungated) | - | diff | nothing found |
| examples/policies/nist-ir-8547.toml (ungated) | - | diff | nothing found |

## Findings

In the inputs below, "native report" is a real report of `scan` whose findings were replaced, with a matching summary.

**U9A-1, medium, rules.rs `Rule::names_all` (`p.spelling ||`), older than 98982a7.** A waiver with a wildcard exempts an algorithm it does not name.
- Input: a finding named `SHA256withRSA` (or `SHA1withRSA`), family rsa; deny `family = ["rsa","sha1"]`; waive `algorithm = ["SHA*"]`.
- Old and new, native report: exit 0, `waived`. New, CBOM of another tool with the two names: exit 0, both waived. (Old read that CBOM and matched nothing at all, exit 0.) `["*256*"]` waives `SHA256withRSA` too, and `["AES*"]` waives `AES-128 with RSA-1024`.
- docs/POLICY.md says that a waiver must name every algorithm **and** everything recognised, and that a full name counts only without a wildcard. `SHA*` names no RSA. The other direction is held: `family = ["rsa"]` does not waive the SHA-1.
- Cause: the glob matches the text of the whole name, and the recognised RSA is then skipped as "another spelling".
- Limit: AegisQ's own scan writes `RSA` and `SHA-1` as two findings and `RSA-with-SHA-1` for a certificate, so `SHA*` did not waive those (tested). It needs a report with names of this form.
- Fix: skip a `spelling` part only when the rule gives the name in full or a pattern matches the part too, or when the name has no other part and no other algorithm word.

**U9A-2, medium, rules.rs `evaluate_counted` (`unmatched` / `Rule::hint`), older; the rule stated about it is new.** A deny rule misses an algorithm silently when one of its patterns is misspelled and another one matches.
- Input: findings `MD5` and `SHA-1`; deny `algorithm = ["SHA1*", "MD5"]`; waive `algorithm = ["MD5"]`. Same with MD5 suppressed inline.
- Old and new: exit 0, one entry (MD5, waived), SHA-1 in no entry, no unmatched rule, no warning.
- docs/POLICY.md says "a pattern has to be in AegisQ's own spelling, and one that is not gets a hint". The hint is only given for a rule that matched nothing at all. With `["SHA1*"]` alone, new does give the hint.
- Fix: check the spelling of every pattern of every deny rule, whether or not the rule matched.

**U9A-3, low, evidence.rs `DeclaredScope::from_statement` / `left_out`, new.** The note on `--exclude` is lost in a CBOM with many patterns.
- Input: `scan t5 --exclude 'sub/**'` and 45 more `--exclude 'services/component-N/generated/**'`, with `--json` and `--cbom`; `sub/a.py` uses RSA-2048, MD5 and SHA-1. Then `policy check` on both.
- New: JSON exit 0 with "the scan left out the files that 46 --exclude pattern(s) match"; CBOM exit 0 with **no** note. With 31 patterns both have it. Old had no such note on either.
- Cause: the statement is cut at 2000 characters, does not parse, and an unknown scope gives no warning. The CBOM also has `aegisq:coverage.scopeExclusion`, which is not read. A native `scope` of another form is silent too.
- `diff --fail-on-new` handles the same CBOM correctly (exit 1, "does not say what its scope was").
- Fix: warn when coverage is there and its scope cannot be read, or read `scopeExclusion`.

**U9A-4, low, recognised.rs `oid_algorithms` / `recognised`, older.** Some forms of an OID are not recognised, so a deny rule misses them.
- CBOM component `Signature-A` with `oid` `1.2.840.113549.1.1.5`: old exit 0, new exit 1 (improved). With `urn:oid:1.2.840.113549.1.1.5`, `oid:...` or `OID....`: old and new exit 0. Also unknown when only the OID tells: the curves `1.2.840.10045.3.1.7` and `1.3.132.0.34`, `1.2.840.10045.4.2`, `1.2.840.113549.1.1.6`, `2.5.8.1.1`.
- The output has the general best-effort notes, but none says that this OID was not understood. The name must also say nothing, so it is contrived.
- Fix: strip the usual prefixes, add the curves, and note an OID that is not known.

**U9A-5, low, cmd/policy.rs `expected`, new.** `--max-age` panics on a time at the edge of the calendar.
- Input: `"generated": "9999-12-31T23:59:59-23:59"`, `--max-age 1`. New: exit 101, "local datetime out of valid range", policy.rs:201. Old has no such flag.
- It fails closed, but a panic is not the documented exit 2. Fix: `checked_to_offset`.

**U9A-6, low, evidence.rs `Claims::read`, older.** Findings taken out together with the summary leave no note.
- Input: native report, `findings: []`, `summary` removed, null or `{}`. Old and new: exit 0, no warning. With the summary kept, new says "findings may have been taken out".
- Every native report has a summary, so its absence can be said. Someone who writes a matching summary is not stopped by this, as the package states.

**U9A-7, low, cmd/policy.rs, new.** JSON and SARIF do not say that age and subject were not checked.
- Input: a report of 2016 without `--max-age`, `-f json`. Exit 0, no warning, nothing on stderr. Text and Markdown say it. JSON does not say either that `--max-age` was used and passed. docs/POLICY.md names only text and Markdown, so this is a gap and not a false statement.

**U9A-8, low, rules.rs `evaluate_counted`, older.** Time grows with deny rules times waivers.
- 300 findings, all matched by N deny rules, and 3N waivers that do not match. On a busy machine:

| rule file | N | old | new |
|---|---|---|---|
| 77 kB | 250 | 1.6 s | 2.5 s |
| 154 kB | 500 | 6.0 s | 8.1 s |
| 310 kB | 1000 | 46.8 s | 37.7 s |

- Ratio for double the rules: 3.2 and 4.7 (new). Rated low, although it passes 10 s below 1 MB: `MAX_STEPS` ends it with an error, that limit is documented as one or two minutes, and the owner of the gate writes the rule file.
- Fix: the waiver that applies does not depend on the deny rule, so find it once for each finding.

## Checked and held (new-all)
- Private keys: waivers by paths, by status and by other assets, a suppression, `--as-of 1999-01-01`, `--fail-on critical` and priority `info` all leave exit 1, for a native report and a CBOM. Other spellings of the key kind are refused (exit 2).
- `--max-age`: missing, null, empty, date only, leap second, two days in the future and year 0 give exit 2; offsets are converted to UTC; one day ahead is accepted, as the comment says.
- `--subject`: another case, a space at the end, a zero-width character and a missing field give exit 2.
- Coverage: missing gives a note; `{}` and a string for `complete` give exit 2; an incomplete scan gives exit 1 in both formats.
- Waiver dates: the last day is included, the next is not; date-times and 2026-02-30 are refused. Paths are matched with case; `src/**` does not match `src2/`.
- Deny spellings that old missed and new matches: `SHA1`, `SHA_1`, `TripleDES`, `RSA1024`, `prime256v1`, `RSA-SHA1`, `DSA-1024` for `DSA1024`.
- Hints: patterns with a bidi character, markup or a key-shaped text are not repeated.
- Untrusted path and name: no raw escape or bidi character in any of the four formats.
- Time for 4000 hints (0.7 s) and for 4000 rules with open globs over 100 to 400 findings (0.6 to 1.2 s) is linear or better. 2000 names with 2000 rules: 3.6 s.
- Example pack: DSA-512, 1024 and 2047 are violations now, 2048 and no size stay pending, as its text says.

## Not checked
AI rules (read, not run); `check_scopes` (read, not run); the CBOM reader itself; the fuzz targets; the unit tests were not run.

## Ungated files that should be gated
crates/aegisq-cli/src/cmd/policy.rs: it makes the exit code and holds `--max-age`, `--subject` and the scope refusals.

## Old findings (phase 2: U9-policy-rules.md, V11)

All inputs were run on both binaries.

| Id | Result | Evidence |
|---|---|---|
| V11-1 | fixed | Certificate with an RSA-1024 key and an ECDSA signature: waiver by `ecdsa`, `rsa`, `ECDSA*` or `*DSA*` alone: old exit 0, new 1; by both: 0. The answer "every recognised part" is not true for a wildcard over a joined name: U9A-1 |
| V11-2 | partly | `RSA-1024` without occurrences: old 0, new 1. A certificate whose two references name no component: old 0, new 0, with a warning. The cause is in the CBOM reader, another unit |
| V11-3 | partly | `SHA1`, `TripleDES`, `rsa_1024`: old 0, new 1. `DES-EDE3*`, `PBEWithMD5AndDES`, `sha1*`: new 0 with a hint. No hint when another pattern of the rule matched (U9A-2), nor for `3-DES`. So "holds in every spelling; hints for patterns too" says more than the code does |
| V11-4 | fixed | 5,000 / 10,000 / 20,000 occurrences with 4,096 rules: old 7.3 / 18.1 / 32.1 s, new 1.5 / 2.4 / 4.9 s |
| V11-5 | fixed | RSA-1024, DH-1024, DH-768, FFDH-1024, ECDH-P192, P-192, secp192r1, DSA-1024 of unknown use with `--fail-on high`: old 0, new 1 |
| V11-6 | fixed | 20,000 files, 600 rules `**/vendorN/*.rs`: old exit 2 "more than 10000000000 steps", new decides in 5.3 s |
| V11-7 | fixed | The header names 3DES, DES, RC4 and MD5 under "Left out" (read) |
| V11-8 | partly | The warning is there for JSON and for a CBOM with few patterns; lost with 46 long ones: U9A-3 |
| V11-9 | fixed | The six OIDs of the report: old 0, new 1. Other forms are open: U9A-4 |
| V11-10 | fixed | `--max-age` and `--subject` work, but for the panic of U9A-5. The answer "what a report says of itself" is accepted: the text says that it stops mistakes, not forgery |

The remark about slow inputs near the step limit is truthful as far as seen: 44 s was the longest run here. RESPONSE.md does not list the rests of V11-2, V11-3 and V11-8 as open.
Known before: U9A-2 and U9A-3 are rests of V11-3 and V11-8. U9A-1, U9A-4 to U9A-8 are not in that report.
