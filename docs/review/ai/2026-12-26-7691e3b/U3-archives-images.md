# U3: executables, archives and images

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `7691e3bca1432dcc9927b1383cd8ef44b5518165d9bbf3425926f5df711ed456`, compared with `328392d`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [RA](reviewers/RA.md), [RB](reviewers/RB.md), [XR](reviewers/XR.md), [V](reviewers/V.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-discovery/src/binary/elf_pe.rs` | `3338f7b6720f778ce0890029b82ebd64237da2262e6c1a8f8b42d257dba0af86` | approved | none | RB-1 low; RA-3, XR-4 info |
| `crates/aegisq-discovery/src/binary/archive.rs` | `c12fad3b26d2929a04252e27dc0868a4ee7fe1fe93fb28699dffbafa0224d1fd` | approved | none | RB-4 info |
| `crates/aegisq-discovery/src/binary/names.rs` | `fac6f4a8e3b469b2e68e843b9f9d95672b991f5da26e381d9d861504b7149d2e` | approved | none | none |
| `crates/aegisq-discovery/src/binary/oci.rs` | `f90dcde705cb3c5c0726ea5ad796f11df03086cbab2d974b1e873f0e39e61a6b` | approved | **RA requests a change** (RA-1) | RA-1 = XR-3 low; RB-2, RB-3 = RA-2 info |

`binary/jar.rs` is unchanged and was approved earlier.

## Read and checked

RA and RB read the four files without knowledge of each other; of `archive.rs` only comments changed, which the lead checked too, and the rest was not read again. Both found identical reports of the two versions on `/usr/bin` and the system libraries. XR ran 352,200 altered files on a build with overflow checks: no panic. The old time faults (U3A-1, U3B-1, X2-1, U3B-2) are gone, by V's runs of the old inputs and of other forms.

## Findings of this unit

### XR-1, high, older: a small zip holds a scan for as long as it likes
`crates/aegisq-discovery/src/binary/limits.rs` (not gated: its budget knows no time) and `ast/mod.rs:98` (750 ms for each member).
Repeated by the lead with a generator of its own: 15,342 bytes, 140 members `.rs` of `a=` 1,500 times: **44 s of CPU**, "complete", no syntax fallback counted; with `--no-syntax` 0.08 s. XR: 1,000 members (119 KB) did not end in 100 s, 6,000 (731 KB) not in 180 s. Each member stays below its own limit, so neither "8 in a row" nor the 120 seconds ever apply.
**It is not only the syntax analysis.** The lead put three copies of a Terraform file (HB-1) into a zip of 24,364 bytes: **63 s**, "complete".
T31 says that the clock bounds "each member, not the total time of a scan", and explains it with "many large archives". These are small ones.
**Fix:** a total time for one top-level artefact that all of its members share, whichever reader they need. What is over is counted as not analysed. A limit for the syntax analysis alone would leave the second case. List A.

The archive targets of the fuzz campaign run without syntax analysis, so the campaign would not find this.

### RA-1 = XR-3, low, older: a PEM header in the long name or link of a GNU tar is not counted
`binary/oci.rs:1006-1016`. The same content in a PAX header makes the scan incomplete. Repeated by the lead. Rest of U3A-4. **Fix:** move the check above the branch, one line and a test. No tool puts a key there.

### Low and info, list B

RB-1: an old PGP private key with a `Version:` line inside an ELF file is passed over. XR-2: a PE header past byte 4,096 is not seen, and in an archive the file is called "in no format AegisQ reads", which is wrong. RB-2, RB-3 = RA-2 (`--image` walks an image without clock or guard; one sentence is enough), RB-4, RA-3, XR-4 (known as U3A-2).

## Dissent

RA requests a change of `oci.rs` for RA-1; RB approves, XR puts it on list B. **Decision: approved, with RA-1 on list A2.** It is contrived, no control depends on it, and files with an open low finding were approved in earlier rounds. If the file is opened anyway, it should be fixed.

## Not checked

Images from a registry, real container runtimes, Windows.
