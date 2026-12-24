# U2: syntax analysis of source code

AI review. Reviewers and author are AI models, possibly of the same family, so they can share blind spots. Reviewer reports: [U2-r1](reviewers/U2-r1.md) and [U2-adv](reviewers/U2-adv.md) (adversary; the lead removed the details of one finding). Neither saw the other's result. All gated paths are G-SEC.

| Path (`crates/aegisq-discovery/src/ast/`) | SHA-256 | Verdict |
|---|---|---|
| `mod.rs` | `5c88f36bf42cf34efb7d3735dd0e018376d4fc79c955b458bd161542d79a34b4` | **changes requested** (2 of 2) |
| `typescript.rs` | `415f7578617d8b0d0baa0daada2487da42bf5fd39441349dee502f6566642be9` | **changes requested** (2 of 2) |
| `wrappers.rs` | `504438cef73d186a8f0b0eebd786a0ac04d5c40e7deae48d0c952042a80a37d7` | **changes requested** (r1; the adversary approved) |
| `csharp.rs` | `82bfdb67174ba0010b1c85c7e55f24850fd07b40972c43b4bea922c764ed6055` | **changes requested** (adversary; r1 approved) |
| `rust.rs` | `6bf1e3e12b4cfc6a9237406d3a7ab454e78fde5216180568e420ffa2cff544c8` | **changes requested** (adversary; r1 approved) |
| `python.rs` | `9c5a250e4f275c03bab0edecaed2c6c7774327a41c9b54c291c552cd82bfb8f6` | **approved** (2 of 2), low finding open |
| `java.rs` | `8b78a3c42f56bcccb25cc0d336951c9fa60f1bd12751a5bb1e215ff5d802fb6e` | **approved** (2 of 2), low finding open |
| `go.rs` | `04f16f14486e7b35a4f64f3d4cac22b218f6c61d0ac476dcfc39d7a730a0995a` | **approved** (2 of 2) |

The three approved files have no fault of their own above low. Their languages are still hit by the shared findings below.

**What held:** about 13,000 generated files around a plain weak call gave no miss that stayed open, except calls behind a line comment and some mixed cases that the adversary did not sort out. About 60 ways to shadow a name gave no wrong value. When the parse budget runs out, the scan says so.

## Findings (consolidated)

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| U2b-1 | **high** | **A space before the bracket makes a call silent.** `MessageDigest.getInstance ("MD5")`, `crypto.createHash ('md5')`, `Rsa::generate (1024)`, `new RSACng (1024)`: no finding, complete scan. This is the GNU style for Java and Mono's for C#. Rules in `csharp.rs`, `rust.rs`, `typescript.rs` and `source.rs`; `mod.rs:1079` does not rewrite such a call. Reproduced by the lead (Java). Not a regression | Rewrite each call that has space or a comment there, or allow it in the rules | r1-1, adv-F3 |
| U2b-2 | **high** | **New fault: time.** A 200 KB JavaScript string full of quoted names takes 6.0 s, and 0.07 s in the old version (lead); 2 MB ran over 120 s. It is outside the budget and nothing reports it (`source.rs:1005`, `opens_literal`, not gated) | Look up the start of the literal | adv-F1 |
| U2b-3 | **high** (adversary: medium) | The same kind of cost in reading imports: 320 KB of `from a import (` takes 14 s (lead); also `rust_tree` and long lines in PHP, C and Kotlin (`source/imports.rs:143,292`, `source/dynamic.rs`, not gated). Not a regression | Bound the length of a statement; one time limit for each file, reported when it is hit | r1-2, adv-F7 |
| U2b-4 | **high** | One source file can stop the scanner: exit 134, no report for the tree. The cause is in a third-party component; details are withheld and go to the owner. Reproduced by the lead. It does not happen on every run. Not a regression | Withheld | adv-F2 |
| U2b-5 | medium | **A value of another scope names a safer key.** A local `keyBits := 4096` in one function is used for a name that another function takes from another file, where it is 1024. The report says RSA-4096 (`mod.rs`, `Bindings`, lines 587-612). Reproduced by the lead (Go) | Keep the scope, and resolve only inside it | r1-3, adv-F4 |
| U2b-6 | medium | In Rust wrappers the receiver is counted as an argument, or the reverse: `self.make(1024, 4096)` gives RSA-4096 (`wrappers.rs:180-244,540-567`). Reproduced by the lead | Read the receiver from the signature, `Arc<Self>` included | r1-4 |
| U2b-7 | medium | `crypto.subtle?.digest('SHA-1')` and `forge.md.sha1?.create()` are silent (`typescript.rs:142-171`, `source/dynamic.rs:69`). Reproduced by the lead | Accept `?.` | r1-10 |
| U2b-8 | medium | C# `RSACryptoServiceProvider r = new(1024)` is silent. The header of `csharp.rs` leaves it to line rules, and none matches. Reproduced by the lead | Use the declared type | adv-F5 |
| U2b-9 | medium | Text in a comment or string sets the size: `bits  # TODO key_size=4096` gives RSA-4096, high confidence (`source.rs:157`, `typescript.rs:80`), against SECURITY_INVARIANTS D-6. Reproduced by the lead | The captured value must be code | adv-F8 |
| U2b-10 | medium | More common forms are silent: `AES.new(key.encode("utf-8"), AES.MODE_ECB)`, renamed imports in Go and C#, `import os as o, hashlib as h`, `Md5::default()` | See the report | adv-F6 |
| U2b-11 | low | A Java target in brackets, other spellings of a name, `#pragma` text read as code, Python decorators and `arguments[0]` in wrappers, `#if false`; the known cap of 2,000 bytes for a call; ARCHITECTURE.md names a cap that is gone | See the reports | r1-5 to 9, 11, adv-F9 to F11 |

## The findings of 2026-12-23

| Finding | Result | Why |
|---|---|---|
| U2-F1 | **partly** | The constant is no longer copied, as r1 found; the same key as a literal in the call is (U1b-1 in [U1](U1-material.md)) |
| U2-F2, F4, F6 to F13 | fixed, answers accepted | Original inputs on both versions |
| U2-F3 | **partly**; answer not accepted in full | Every original input is found. The answer also claims `?.` (U2b-7) |
| U2-F5 | **partly**; answer not accepted in full | "Every binding form counts" is false for a Java target in brackets; a value of another function has the same effect (U2b-5) |
| U2-F14 | **partly** | `#pragma` text is still reported (U2b-11) |

## Dissent

- `csharp.rs`, `rust.rs`: r1 held U2b-1 against `mod.rs` only. The rule tables of both files need the bracket directly after the name, which the lead checked, so the finding lies there too. `rust.rs` was approved on 2026-12-23 at an earlier hash.
- `wrappers.rs`: the adversary did not find U2b-6; the lead reproduced it.
- U2b-3: the lead takes high, as r1 did.

## Not checked

C# and most Rust samples were not compiled; `experimental-helpers`; Windows and macOS. A gate for `source.rs` and `source/imports.rs` is suggested: three findings lie there.
