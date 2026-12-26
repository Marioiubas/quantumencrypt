# Review PB: report readers, policy, classification, attest

## 1. Role

I am an AI reviewer. Reviewer and author may be the same family of model, so shared blind spots are possible.
Unit: tenth candidate 7691e3b ("pin") against 328392d ("old").

| File (under crates/) | SHA-256 at the pin | Read |
|---|---|---|
| aegisq-report/src/diff.rs | 5d4c23e207d84276ac8f9a5eb3c15de708a513536d867e89c3bc4585c8e46f34 | change in full; lines 230-1180; not the tests and rendering |
| aegisq-report/src/cbom_in.rs | 6f3504f6f7ad5bf1eb9f18af19fe7540324cc224df6bc3c2273b0acaee4e29d9 | change in full; about 440-1870 |
| aegisq-report/src/attest.rs | 23bc865529323aa8e353a50013c425ceff74e89122a3580902d27d5b06e794c5 | change in full; 325-400 |
| aegisq-policy/src/beside.rs | 034b32160465486e68016c34397ea9ff03262022fb73c88075e958b652e5d65a | in full |
| aegisq-core/src/algorithm.rs | 2774952378788f1d3f10a02fd14646c4ef2572c2175b7549985968393b51685a | change only |
| aegisq-core/src/algorithm/names.rs | 768aca4579067e28bb7299e81209f458200baf436bf1643f036f78756bb55c4b | change in full; 300-920 |
| aegisq-report/src/schema.rs | 54b4bac31098537bb02c101c00993097832c7e647c25661f344fe671f8df56d2 | in full (unchanged) |
| aegisq-policy/src/rules.rs | 681f15b9226be041a2028ec2a770fdcdc759c92ec0b5a77dbfc521697c81650e | 755-1050 (unchanged) |

Inputs named below are in this folder. S is the scratchpad folder.

## 2. Findings

### PB-1. A broken cipher suite named like `TLS_RSA_WITH_3DES_...` is read as SSLv3, and a newly allowed SSLv3 is "unchanged". Medium, NEW, list A

- Where: diff.rs 663-673 (`broken`) with cbom_in.rs 1043 (`weak_versions_of`).
- Input: `s1.json` is a TLS protocol, version `1.2`, whose cryptoRefArray refers to an algorithm component named `TLS_RSA_WITH_3DES_EDE_CBC_SHA`. `s2.json` is the same with version `SSLv3, 1.2`.
- Command: `aegisq-pin diff s1.json s2.json --fail-on-new low`
- Observed: pin exit 0, "unchanged". Old: exit 1, "worsened".
- Second input: `s3.json` has `SSL_RSA_WITH_RC4_128_SHA` only; `s4.json` adds `SSL_RSA_EXPORT_WITH_RC4_40_MD5` and `SSL_RSA_WITH_DES_CBC_SHA`. Pin exit 0, old exit 1. The same happens when `TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA` is added to a list that has the RSA one.
- Cause: weak_versions also holds names of broken algorithms. `weak_versions_of` takes every entry that starts with tls, ssl or ssh for a version text. The word `3des` gives the number 3, hence SSLv3; any `SSL_...` name gives "SSL". The names themselves are then dropped, so different suites compare equal.
- Fix: in `broken`, use the versions only when `Versions::understood` is true (a pure version text); otherwise keep the entry's own text in lower case. A test needs both cases: a suite beside a new version, and a suite beside a new suite.
- Why A: `--fail-on-new` passes wrongly, it is new, and the fix is small. Not high, because the CBOM must list whole suite names as algorithm components.

### PB-2. An OID or RFC number written in the name is read as the key size: RSA becomes "RSA-840, classically broken". Medium, NEW, list A

- Where: names.rs 903-914 (`behind` in `modulus`). Not a gated file.
- Observed names (old reads RSA or FFDH without a size in each):
  - `rsaEncryption (1.2.840.113549.1.1.1)`, `RSA 1.2.840.113549.1.1.1`, `RSA (OID 1.2.840.113549.1.1.1)`, `sha256WithRSAEncryption (1.2.840.113549.1.1.11)`: RSA-840, classically-broken
  - `dhKeyAgreement (1.2.840.113549.1.3.1)`: FFDH-840, classically-broken
  - `RSA PKCS#1 (RFC 1423)`: RSA-1423, classically-broken; `RSA (RFC 8017)`: RSA-8017; `DH (RFC 3526)`: FFDH-3526
- False alarm: `p4096.json` has the first name and parameter set 4096. A rule that denies status classically-broken: pin exit 1, old exit 0.
- Gate that passes: `g4096.json` and `g1024.json` have the first name and a public key component of 4096 and 1024 bits. `aegisq-pin diff g4096.json g1024.json --fail-on-new low`: pin exit 0, "unchanged" (both are already "broken"). Old exit 1, "worsened, high to critical".
- Cause: 1 and 2 of the OID count as filler (`Number(0..=99)`), so 840 stands "behind" the word RSA.
- Fix: do not take a number for a size that is part of a dotted number (a `.` directly before or after it), nor one after `rfc`. The same rule also reads `rsa key id 640` as RSA-640; that part is a false alarm only and could be a known limit.
- Why A: AegisQ states something false about an algorithm it knows, and a real fall from 4096 to 1024 bits is hidden.

### PB-3. `diff` works out the strength again for every occurrence: about 25 to 40 times the CPU time of old. Medium, NEW, list A

- Where: diff.rs 731-755 (`strength`, called four times for each pair from `weaker`).
- Input: one component with a long name, a set, a curve and a mode of ordinary words, and many occurrences. The same file is given twice.

| File | Occurrences | Size | old, CPU | pin, CPU | pin, elapsed |
|---|---|---|---|---|---|
| h100000.json | 100,000 | 2.2 MB | 1.0 s | 36.8 s | 71 s |
| h2.json | 195,000 | 4.4 MB | 1.9 s | 46.6 s | 95 s |
| r2.json (`ecdsa-with-SHA256`, 256, secp256r1) | 100,000 | 2.2 MB | 0.9 s | 4.8 s | 13 s |
| r1.json (`RSA-2048`, 2048) | 100,000 | 2.2 MB | 0.9 s | 1.7 s | 3 s |

- The machine was loaded (load average about 10 on 4 cores), so the CPU time is the figure to use. The growth is linear (9, 19 and 37 s for 25, 50 and 100 thousand), not quadratic. An earlier variant of the 100,000 file took 60 s and 51 s elapsed in two runs, against 2.4 s for old.
- `policy check` on h100000.json is not slower than old (0.4 s CPU in both).
- Fix: keep the strength of each distinct algorithm in a map, or return early when both algorithms are equal and keep a map for the rest.
- Why A: a file of 2 MB from outside can hold a CI gate for about a minute. It is just under the line for high in CPU time.

### PB-4. Improvements shown as "worsened" when the size is already a number of the signature name. Low, NEW, list B

- Where: beside.rs (a value that the name already says is left out) with diff.rs `falls`.
- `SHA384withECDSA` with set 256, then 384: pin "worsened", old "unchanged". `SHA256withECDSA` with 224, then 256: the same.
- The falls are found (384 to 256 is "worsened" in both). False alarm only, so B.

### PB-5. Sizes and curves in some spellings do not reach the rules. Low, older (same in old), list B

- RSA with `1,024`, `1 024`, `128 bytes`, `0x400`, `1k`; the 512 in `2048, 512`; DH with a bare group number `2` or `14`; the curve field with `urn:oid:` or `OID.` before an OID; `prime-field 192`; DSA `L=1024,N=160`; `Rijndael` with 128 and a mode against a rule `AES-128*`.
- 512 beside a name that has 512 for its digest: `SHA512withRSA` with parameter set 512 is not matched as RSA-512, and a waiver for `SHA512withRSA` covers it. (A key component of 512 bits: see the end of section 3.)
- In all but the `SHA512withRSA` case the field counts as not understood, so a waiver by name does not cover it.
- B: spellings that are not known, and nothing false is said. The 512 case is worth a sentence in docs/POLICY.md.

### PB-6. Hash and SPHINCS+ parameter sets compare badly. Low, older, list B

- `SPHINCS+` with `SHA2-192s`, then `SHA2-128s`: "unchanged". The first number of the set is the 2 of SHA2. `SHA-3` with 256, then 512: "worsened"; 512, then 256: "improved".

### PB-7. Version texts. Low, older, list B

- `1.2-3` and `1.2/3` are read as SSLv3 (false alarm). `1.0..1.3` gives no weak version, so it is missed. `1.0 through 1.3` gives TLS 1.0 but not 1.1. `SSL` followed by the exact `SSLv3` is "worsened".

## 3. What held, and what was not checked

Held:
- 791 combinations of name and field with deny rules, pin against old: apart from PB-5 the size, curve, mode and OID reach the rules.
- 10,470 pairs of sizes, curves and sets through the comparison: 120 differ from what I expected in pin (2,144 in old). They are PB-4, PB-6, names that change with the size (new and resolved), and curves fixed by the name.
- 27 waiver cases through `policy check`: other sizes, lists of curves, an OID of another family, a weak hash in mode, text behind 70 spaces. Only `SHA512withRSA` with 512 was covered wrongly. (`family = ["rsa"]` covers every RSA size; that is as documented.)
- One tree scanned by old and by pin, native and CBOM, in 8 combinations: 299 unchanged each time.
- Versions in lists and ranges with `-`, en dash and `to`, in both orders, for TLS, SSL and SSH, apart from PB-7.
- 34,427 names, old against pin: 3,786 changed. In none of them did the worst status rise, and none has a quantum-resistant or hybrid result more than before (compared by program). The SLH-DSA changes that I looked at go from quantum-resistant to unknown for a short digest, which is the safe direction.
- attest.rs: the only change is the list of report field names, now made once. It is a constant of the program, takes no input, and cannot change which bytes are verified.
- rules.rs: nothing that it relies on in beside.rs changed in a way that widens a waiver, in the cases above.
- Snapshots: `cargo test --offline --release -p aegisq-core --test classification_snapshot` in a throwaway copy: 13 passed, 0 failed. Both snapshot files match. They do not have the names of PB-2.
- 20,000 different components (14 MB): `diff` and `policy check` were slow in both versions (20 to 30 s elapsed for old, 32 to 60 s for pin, on a loaded machine, CPU time not measured). I do not report a fault from that.

Not checked: the other tests of the crates; rendering in diff.rs; certificates with an RSA key replaced by an elliptic one under the same identity; whether a source or configuration scan can hand a name with an OID to the classifier (PB-2 is shown for CBOMs).

Key component of 512 bits under `SHA512withRSA` (`k.json`): status classically-broken in both versions, but a deny rule for `RSA-512` does not match in either (exit 0). Part of PB-5.

## 4. Verdict

| File | Verdict |
|---|---|
| aegisq-report/src/diff.rs | changes requested (PB-1, PB-3) |
| aegisq-report/src/cbom_in.rs | changes requested (PB-1: `weak_versions_of` takes suite names for versions; the fix can be in either file) |
| aegisq-report/src/attest.rs | approve |
| aegisq-policy/src/beside.rs | approve |

names.rs is not gated, but PB-2 needs a change there.
