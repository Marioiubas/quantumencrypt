# U3: executables, archives and images

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `328392d746489c6dffd0a3eb27a7bbea5170de5ed2458ce83106de86ffee3622`, compared with `cfbac69`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [U3A](reviewers/U3A.md), [U3B](reviewers/U3B.md), [X2](reviewers/X2.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-discovery/src/binary/elf_pe.rs` | `f879b14801837af301297915941f0fa35d6b468adb7c2d93624dfb3a3a064e5c` | **changes requested** | U3B approves | **U3A-1 high**; U3B-3, U3A-2, U3A-3, U3B-9 low |
| `crates/aegisq-discovery/src/binary/archive.rs` | `a938f3fb68729929fd4b45e607682e4ff8e12ade86ef48a19d5a484ab865ac9b` | approved | none | U3B-4 low |
| `crates/aegisq-discovery/src/binary/jar.rs` | `3f750004ae8c6d393af3126443f7627e90c785838081c4ad9e285d138b0b9194` | approved | none | none |
| `crates/aegisq-discovery/src/binary/oci.rs` | `e1b01c585e689c747e0b5bb7bfd02d23241ac02ad05f4eb6a74510ccb9fa8b63` | **changes requested** | U3A approves | U3B-1, X2-1 medium, new; U3A-4 low; U3A-6 info |
| `crates/aegisq-discovery/src/binary/names.rs` | `aad6fa9e09bcbbeedd377e140a4c472a6dfbddbc34d2fd8fe1054591956977d5` | approved | none | U3B-2 = U3A-5, U3B-5 low |

## Read and checked

All code of the five files by U3A; the whole diff and all code by U3B, except for the PE part of `elf_pe.rs`. X2 attacked the readers.

## Findings of this unit

### U3A-1, **high**, older: a small ELF file holds the whole scan
`crates/aegisq-discovery/src/binary/elf_pe.rs:601`, `:860`, `:1191`, `:1372`. The limit for symbol versions counts entries, not entries times the length of their names; defined versions are not counted at all. Repeated by the lead: 300 KB take 5 s, 1 MB 19 s, 2 MB 61 s, and the scan then says "complete". A `.tgz` of 33 KB runs past 60 s. The author found and fixed the same fault for symbols in this round; this is its other half.
**Fix:** charge the length of every name of both version tables to one budget before `file.imports()` is called.

### U3B-1, medium, NEW: symbolic links in an image are followed without a budget
`oci.rs`, `TarIndex::follow` (about line 1378), called at about 2174. 1,000, 2,000 and 4,000 links take 0.9, 1.7 and 3.5 s; the version before took none. The compressed file has a few KB. Repeated by the lead.
**Fix:** charge the length of each target, and keep results.

### X2-1, medium, NEW: a layer that is JSON is parsed once for each hard link to it
`oci.rs:2044` (`is_document`), reached at `:1963`. The limit on size is gone. 15 KB compressed: 10.0 s, before 2.6 s. Repeated by the lead.
**Fix:** bring back the limit, and decide once for each content.

### U3B-3, low, partly new: integer overflow in the ELF tables
`elf_pe.rs:1194`, `:1222`, `:1228`. A panic in builds with overflow checks. **The hosted fuzz target `elf_pe` stopped at `:1222` in run 51881838469**, so it blocks the campaign.
**Fix:** checked or saturating addition.

### Low and info

U3B-2 = U3A-5 (partly new, bounded): names of hard links parsed at every look. U3A-4: the text says that all of a tar header is searched, which is false. U3A-2, U3A-3, U3B-4 (new), U3B-5, U3B-9 low. U3A-6, U3B-6 to U3B-8 info.

## Dissent

U3B approves `elf_pe.rs` and did not see U3A-1. U3A approves `oci.rs` and did not see U3B-1 or X2-1. **Decision: changes requested for both**; the lead repeated all three.

## Not checked

Windows, Docker and containerd. ELF files of 32 bits, big-endian or MIPS were read about, not run. PE only in part. `digest.rs`.
