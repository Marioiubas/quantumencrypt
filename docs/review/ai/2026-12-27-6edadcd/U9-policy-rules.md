# U9: policy rules on reports

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `6edadcd89b45b1300cdddece6585d4f21763fe262724ff4a622ca6cbc8620b46`, compared with `b6f67ba` ("old"). Reports: [RA](reviewers/RA.md), [RX](reviewers/RX.md) (adversary), [V](reviewers/V.md) (lead).

## Verdict

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-policy/src/beside.rs` | `dfd5678d9ac0cdb368a5864964d1a304eaef97fc38a742ed13023337e091357a` | **changes requested** | none | RA-1 medium, RX-3 low (list A); RA-7 low (list B) |

`rules.rs` and `evidence.rs` are unchanged and were approved earlier.

## Read and checked

RA and RX read the whole file. RA worked out the right answer for 1,785 AES components under 36 rules apart from the program: exact deny rules missed 267 components before and 14 now, all of them XTS. RX ran 1,911 cases: nothing that the old program catches is missed.

## List A

### RA-1, medium, new: AES in five modes gets one invented name, and a waiver for it covers all five
`beside.rs:149-155` (`sized_by`).
Input: `AES-KW`, `AES-XTS` or `AES-GCM-SIV` with `parameterSetIdentifier` `128`, a deny rule on the family `aes`, and a waiver for `AES-128-OTHER`, the name that the report shows. Old: exit 1 for each. New: exit 0 for each (repeated). A waiver for `["AES-KW", "AES-KW-128"]` that covered the key wrap before covers nothing now. A deny rule on `AES-128-XTS` misses `AES-XTS` with 128 in both.
Cause: the mode is taken from the field of CycloneDX, which says `other` for XTS, KW, OCB, SIV and GCM-SIV.
**Fix:** take the mode from the name. RX and the lead looked for deny rules in these modes and did not see this; RA found it with waivers.

### RX-3, low, older, the rest of XP-2; to be done with RA-1
`beside.rs:149`. `128` beside `Rijndael`, `AES cipher`, `AES-CMAC`, `AES-Wrap`, `AES-EAX`, and `128,256` beside `AES-GCM`: a rule on `AES-128*` and the pack `cnsa-2.0.toml` pass them (three repeated).
**Fix:** drop the condition on the mode, and read each number of a list.

## List B

RA-7, low, older: a field is cut at 64 characters without a note, so `2048`, 62 blanks and `1024` beside `RSA` escapes a rule on `RSA-1024`; a rule on the status still sees it.

## Old findings

XP-2: **partly** (eleven modes are right for deny rules; RA-1 and RX-3 are left). XP-3: **fixed** (27.8 s, now 0.1 s). PA-6, PA-7, PA-9: open as limits.

## Not checked

The format of data policies (unchanged).
