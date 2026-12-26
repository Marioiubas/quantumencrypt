# U9B: policy rules and data policy (`aegisq-policy`)

> AI review, one reviewer of several. No human reviewed anything recorded here. Reviewer and author are AI models, possibly of the same family, and can share blind spots. A clean result is not proof of security. Where reviewers differ, the summary of the lead decides.

This is an AI review. Candidate 328392d (`new`), compared with `old`, both as built programs. Reviewed independently; no other new report was opened.

## Read

Paths are under `crates/aegisq-policy/src/` unless given in full.

| File | SHA-256 | Read |
|---|---|---|
| `beside.rs` (new) | `35ede89960c927089cbe24b3b21dbefc548d728240cdce006667536830e75394` | whole |
| `rules.rs` | `681f15b9226be041a2028ec2a770fdcdc759c92ec0b5a77dbfc521697c81650e` | all changes and the functions they touch; code before the tests nearly whole; tests not read |
| `evidence.rs` | `bb7121de5bb5b306857c2100124e385fb0556d55179a5f42b7c55babc1596757` | all changes, lines 340-651; the rest not read |
| `data/engine.rs` | `b79e916f03c89eca68ed111731cc4911831a8a0e0e798468cea7e03bef3fc3fb` | all changes, lines 1610-2464; the rest not read |
| `data/replay.rs` | `e5dfcd5595a43c22eb93ffd2e66b51e9a11a85f3963ff5b84ccabece57cd67ea` | all changes, lines 1-420 and 612-790; the rest not read |
| `data/format.rs` | `b9dcdb21e1a1b007d9d660554da639f22e2602564ba83309ef8d4ac568ba5665` | all changes (documentation comments) and `Require::met_by`; the rest not read |
| `crates/aegisq-core/src/recognised.rs` (base) | `09a9bac2c8bd41c9f8ed4d7b8194bc4b2d5506f65a220d68470b550ead65a1fa` | whole |

Callers read in part: `aegisq-report/src/cbom_in.rs`, `aegisq-cli/src/cmd/policy.rs`. Rules taken from `docs/POLICY.md`, the formal data-policy spec and the module comments.

## Phase 1 findings

Common setup for U9B-1 to U9B-4: a CycloneDX 1.6 CBOM of another tool with one `cryptographic-asset` of type `algorithm`. "Set" is `algorithmProperties.parameterSetIdentifier`; `curve` and `mode` are the fields of those names; `oid` is `cryptoProperties.oid`. The rule file holds one waiver (as given) and one deny rule on every algorithm (`algorithm = ["*"]`), severity high. Command: `aegisq policy check --policy t.toml t.cdx.json -f json`. Expected is always exit 1.

The rule that is broken: POLICY.md line 144, a waiver must name every algorithm of the finding "and everything else that is recognised in them", and the comment on `Beside::whole`, "the fields, all of which are understood".

### U9B-1, low, NEW (regression), list A: a weak algorithm given by OID is dropped from what a waiver must name
`beside.rs:114` (`whole` holds with `by_name.len() == 0`) and `rules.rs:927-937` (the OID's part is then exempt, and the own name counts as replaced).

| Name | OID | Field | Waiver | new | old |
|---|---|---|---|---|---|
| `digest` | `1.2.840.113549.2.5` (MD5) | set `SHA-256` | `algorithm = ["SHA-256"]` | exit 0, waived | exit 1 |
| `Key wrap` | `1.2.840.113549.1.9.16.3.6` (3DES wrap) | set `AES-256` | `family = ["aes"]` | exit 0, waived | exit 1 |
| `Corp-Alg` | `1.2.840.113549.3.4` (RC4) | curve `P-256` | `algorithm = ["ECDH-P256"]` | exit 0, waived | exit 1 |

- The status of all three is `classically-broken`, and a deny rule on `md5`, `rc4` or `triple-des` does match; it is waived too. The `recognised` list in the JSON names only the strong algorithm, so the report does not show why the deny rule matched. Public-key material that refers to such a component behaves the same.
- Tried to refute: with an OID that names two algorithms (MD5 with RSA) the waiver does not apply; with a name that says something the OID stays required. So the fault is limited to a name that says nothing. Low, because the CBOM must also contradict itself.
- Fix: `whole` only when `by_name.len() == 1`; or never exempt a part that comes from the OID.

### U9B-2, low, NEW (regression), list A: a field cut at 64 characters counts as understood
`beside.rs:34`, `:76`, `:113`.

- `RSA`, set `2048 bits (current keys); legacy keys on the old gateway are still 1024 bits`, waiver `["RSA-2048"]`: new exit 0, waived, although the status is `classically-broken`. Old: exit 1. The same with `2048`, 70 spaces, `1024`.
- The control: `2048 bits (current keys); old keys are 1024 bits` (shorter than 64) gives exit 1 in new.
- A deny rule on `RSA-1024` misses the long form (old misses it too).
- Fix: a field that was cut is never understood.

### U9B-3, low, NEW (regression), list A: a field with several values counts as understood when one of them was read
`beside.rs:113` (reading any new value from the field is enough) and `:56` (only the text after the last `/` of a curve is kept).

| Name | Field | Waiver | new | old | Deny rule on the other value, new and old |
|---|---|---|---|---|---|
| `ECDSA` | curve `P-256 and P-384` | `ECDSA-P256` | exit 0 | exit 1 | `ECDSA-P384`: exit 0 |
| `AES` | set `128,256` | `AES-128` | exit 0 | exit 1 | `AES-256`: exit 0 |
| `RSA` | set `2048,4096` | `RSA-2048` | exit 0 | exit 1 | `RSA-4096`: exit 0 |
| `AES` | set `128`, mode `gcm,cbc` | `AES-128-GCM` | exit 0 | exit 1 | `*CBC`: exit 1 in new |
| `ECDSA` | curve `P-192/P-256` | `ECDSA-P256` | exit 0 | exit 1 | `ECDSA-P192`: exit 0 |

- Tried to refute: lists whose other value is broken are mostly safe. RSA `2048,1024`, curve `P-256,P-192` and mode `gcm,ecb` are not waived. The exception is `P-192/P-256`: the P-192 is dropped, and the status is only `quantum-vulnerable`.
- Low and not medium: CycloneDX means one value for each field, so this is a deviating CBOM, and the old finding of the same kind (GX-2) was low. That a deny rule misses the second value is a known limit; that a waiver covers it is not.
- Fix: a field is understood only when its words are used up by the algorithm that was read. Take off the group before a `/` only when it is a known group (`nist`, `secg`, ...).

### U9B-4, info, older, list B: a waiver on a free name covers the algorithm that the OID gives
`rules.rs:894-937`. Name `Corp-Hash`, OID of MD5, waiver `algorithm = ["Corp-*"]`: exit 0, new and old. The code comment says that this is meant, but POLICY.md line 144 says otherwise. Correct one of them.

## Verdict

| File | Verdict | Reason |
|---|---|---|
| `beside.rs` | **changes requested** | No medium finding. The rule it states ("all of which are understood") is false in three ways, and each makes a gate pass that `old` failed (U9B-1, -2, -3). The fixes are a few lines |
| `rules.rs` | approved | For the parts read. The cause of U9B-1 to -3 is in `beside.rs`; U9B-4 is info |
| `evidence.rs` | approved | For the changes and the functions they touch |
| `data/engine.rs` | approved | The same |
| `data/replay.rs` | approved | The same |
| `data/format.rs` | approved | For the changes, which are comments; they agree with the code |

## Phase 2: old findings

All rows were run on both programs unless marked otherwise.

| Id | Result | Original input | Variation |
|---|---|---|---|
| U9A-1 | fixed | `SHA256withRSA`, `SHA1withRSA` with waiver `SHA*`, `*256*`; `AES-128 with RSA-1024` with `AES*`: old 0, new 1 | `SHA512withECDSA` with `SHA*`: old 0, new 1. The full name still waives |
| U9A-2 | fixed | Deny `["SHA1*","MD5"]`, MD5 waived: still exit 0, now with a warning that names SHA-1 | Ten other patterns (`AES128*`, `AES_*`, `P-256*`, `{SHA1,MD5}*`, ...) warn; correct ones (`EC*`, `DES`) do not. See doubt 1 |
| U9A-3 | fixed | 46 `--exclude` patterns, CBOM: old no note, new says that the scope cannot be read | The JSON report of the same scan still has its own note |
| U9A-4 | fixed | `urn:oid:`, `oid:`, `OID.` and the five OIDs listed: old 0, new 1 | `urn:oid: ` with a space, for MD5: old 0, new 1. `{1 2 840 ...}` and a final dot are not read: known limit |
| U9A-5 | fixed | `9999-12-31T23:59:59-23:59` with `--max-age 1`: old 101 (panic), new 2 | Year 0 with `+23:59`, and `9999` with `Z`: 2 |
| U9A-6 | fixed | Findings emptied, `summary` removed, null or `{}`: old silent, new warns | `total` null: warns |
| U9A-7 | fixed | JSON without `--max-age`: a warning says what was not checked | SARIF: the same |
| U9A-8 | fixed | 300 findings, N deny and 3N waive rules, N = 250 / 500 / 1000: new 0.13 / 0.28 / 0.59 s; old 0.45 / 1.45 s for the first two | n waivers against n distinct names, n = 500 / 1000 / 2000: new 0.10 / 0.52 / 2.11 s, the same as old with the size in the name |
| GX-1 (rules part) | fixed | The first row of its table with `RSA-1024`, and the three rows with the shipped CNSA file: old 0, new 1 | ML-KEM with `ML-KEM-768`, ML-DSA with `44`, AES with `AES-192`, `*ECB`, `*secp112r1`, DH, RSA-PSS: old 0, new 1. `Rijndael` with 128: 0 in both, known limit |
| GX-2 | partly | `RSA-4096` with 1024, P-256 with secp112r1, GCM with `ecb`, `RSA` with 1024: old 0, new 1 | `AES-256-GCM` with 128: new 1. The rest is U9B-1 to -3 |
| GX-6 | fixed | "RSA private key" of type `key`, `other`, `unknown`, `secret-key`, none: old 0, new 1 | `PrivateKey 2`: old 0, new 1. `signing key`: 0, says nothing |
| U10A-1 = U10B-3 | fixed | Allow flow, waiver in force that does not apply, two parts: old without the mark, new "overridden in every case" | none |
| U10A-2 | fixed | `require.jurisdictions = ["eu"]`, destination `["eu","us"]`: lint now warns; the comment states the meaning | none |
| U10A-3 | fixed | `retention` with `unknown`: lint now warns | Together with `days:30`: warns |
| U10A-4 | fixed | Baseline of another `as_of`: new gives a note | none |
| U10A-5 | fixed | Reroute in place of a transformable deny: `ok` no longer marked as overridden | A flow that never matches is still listed as not exercised |
| U10B-1 | fixed | allow to reroute, fail-closed and observe: old "tightening", exit 0; new "changed", exit 1 | Mode warn: "changed". A reroute that was only observed and is now enforced stays a tightening |
| U10B-2 | fixed | Request without a project, and with `env` only: old allow, new deny, as the org alone | Project `payments`: deny; `other`: allow, as the org alone |
| U10B-4 | fixed | Lost category with allow to warn: old "tightening", exit 0; new "changed", exit 1 | Lost category with allow to deny: "changed" |

## Checked and found sound

- **Waivers and denies, random:** 6,000 combinations of name, set, curve, mode and OID for each seed. Broken by status but waived by strong names only: seed 1 old 882, new 0; seeds 2 and 3 new 7 and 0. The 7 are of the kind of U9B-1.
- **An organisation is not weakened by a project:** 438 random resolved pairs of 40 requests each: 0 cases where the effective policy is weaker than the org alone in outcome, `would_be`, mode, class, categories or obligations. The same harness finds 417 in `old`, so it does see the fault.
- **Replay:** 400 random pairs of policies, 1,935 changes called a tightening. None had a weaker outcome, a new destination, a lost category or a new waiver. Four had a lower effective class, because a transform that was only observed is now enforced; that is meant.
- **Certificates, keys and protocols** that refer to an algorithm with fields: a deny rule sees the field through the reference, and a waiver has to cover both the key and the signature. A private key was never waived.
- **Shipped policies** on the bundled example, JSON and CBOM: the same results in new and old.
- By reading: the waiver is looked up once for each finding and does not depend on the deny rule; too much work ends with an error (exit 2) and no decision; the filtered grant changes only the coverage list.

## Not checked

- AI rules (`match.provider`, `host`, `route`, approvals): read in part, not run.
- The step limit was not reached in a run: one input was stopped by my own 60 s limit first. The limit of "one or two minutes" is documented.
- The unit tests were neither read in full nor run; no private function was tested alone.
- `resolve.rs`, `flowset.rs`, `fixture.rs`, `lint.rs`; drift, TEE and separate waiver files in the random data policies.

## Doubts and dissent

1. The new warning "a part of rule d matches nothing: ... AegisQ writes AES-128" is also given when the pattern did match: deny `["AES128*"]` matches a component called `AES128-GCM` in a CBOM of another tool (one entry, exit 1), and the warning is there all the same. It errs on the safe side and misleads only in wording ("may miss" would be true). Not counted as a finding.
2. U9B-3 could be called medium by someone who expects lists in these fields. I kept it low, because the standard has one value there and broken values are mostly caught. The verdict for `beside.rs` is the same either way.
3. An `RSA-4096` that the CBOM gives a `classicalSecurityLevel` of 80 is `classically-broken` and is waived by `RSA-4096`, in new and old. The waiver names everything that is recognised, so I see no fault.
4. Some of my early script runs had only the time limit and not the memory limit. Nothing came near either, except the one input named above.
