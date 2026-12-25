# U2: source analysis and the parser process

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `cfbac697ac59ca816ea62907801be9f7a2492d13c9781c2cf50d05dd46da70d2`, compared with `98982a7`. Reports of the reviewers, with inputs, lines and fixes for every finding: [PB](reviewers/PB.md), [U2A](reviewers/U2A.md), [U2X](reviewers/U2X.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-discovery/src/ast/mod.rs` | `16b6763a2ee2e305ceace0895a97982aa8b48c413bcd49387b6831dd4609c86d` | **changes requested** | U2A approves, PB does not | PB-2 low, a stated rule is false; U2A-3 low; PB-9 info |
| `crates/aegisq-discovery/src/ast/process.rs` | `9020fb7648e90ceedb47ae8e25b15c716451f58169893741d5efa9a1a0c272ed` | approved | none | PB-5 to PB-8 info |
| `crates/aegisq-discovery/src/ast/java.rs` | `95c853987e064e45dad4abd0bc7ece576183a31970889d27f839594dd4a0ed3c` | approved | none | none |
| `crates/aegisq-discovery/src/ast/typescript.rs` | `0926138bb82422db4eaa59c5a9b0b39027e65e7e165a1b0b05213343e2e012c1` | approved | none | none |
| `crates/aegisq-discovery/src/ast/csharp.rs` | `adaff3cf69ca9fcf4535bf2ca34c76d33a181a17e72ff8348072b1a3c0c5461c` | approved | none | none |
| `crates/aegisq-discovery/src/ast/rust.rs` | `96572af8766ae1af5d09b827bd7ac408e9dee1c145ecd55206fbb87b0bb9be86` | approved | none | V2-13, accepted limit |
| `crates/aegisq-discovery/src/ast/wrappers.rs` | `2a569cbb81a623999e47bcda995eeadc663ea2098791b2511b80bab0207bf205` | approved | none | none |

## Read and checked

- `ast/process.rs` in full, by two reviewers who did not see each other's work. `ast/mod.rs`: all code. The language files: the whole change and part of the rest.
- A stand-in for the parser that is killed, hangs, does not start, or gives wrong answers.

### The process for the C parsers (point 4 of the brief)

- **It does what it is for.** A crash, a hang, too much memory or no start of the parser is always counted, and the scan is incomplete. No case was found where it is silent.
- It has a time limit of 5 seconds per answer, 1 GiB of address space, an empty environment, and dies with its parent.
- **It does not protect the main process from what the main process does with the answer.** PB-1 below and U45X-1 (unit U4) end the scan from outside the parser process.
- Limits found: PB-2 (low), PB-4 (low), PB-5 to PB-8 (info: a core pattern that is a pipe, inherited file descriptors, 5 seconds for each file, an upgrade during a scan).

## Findings

### PB-1, HIGH, older: 442 bytes of source end the whole scan
`crates/aegisq-discovery/src/source.rs:1174` (`call_evidence`, **not gated**). Run by the lead.

- **Input:** a Python file with a constant whose value holds its own name twice (`x123457x123457 = 123457`), used 26 times as an argument of one call. Also in JavaScript, in Java and inside a zip.
- **Observed:** the text doubles with each argument; the main process aborts (exit 134) without a report.
- **Fix:** replace all names in one pass over the original text, and limit the length of the result.

### U2A-1 = U2X-1, medium, NEW: a weak hash by keyword is silent
`crates/aegisq-discovery/src/source/dynamic.rs:187` with `source.rs:254` (**not gated**). Run by the lead. `hashlib.new(name="md5")` was listed as a selection at run time; now there is no finding and no such entry, complete, exit 0.
**Fix:** a rule for the keyword form, and keep the entry while no rule reports the call.

### Low and info
- **PB-2**, `ast/mod.rs`, `Analysis::fits`: the texts in `resolved` are not limited, so a small false answer can end the main process. The stated rule is false.
- **PB-4**, `cmd/scan.rs`: without `/proc` every scan ends with exit 2, also `--kms-export`.
- **U2A-2** (`pbkdf2_hmac` with `hash_name` last, `subtle.digest({name})`), **U2A-3** (`ast/mod.rs:1591`, a subtraction that can go below zero, by reading), **U2A-4** (`protocols.rs:661`, `swanctl.conf` on one line), **U2A-5** (info).

### U2X-2 and U2X-3, medium, older: weak calls that are silent
Both in files that are **not gated**; run by the lead. No finding, complete, exit 0.

| ID | Place | Input | Fix |
|---|---|---|---|
| U2X-2 | `source/imports.rs:310-352` | a UTF-8 byte-order mark before `from hashlib import md5` on line 1, then `md5(b"x")`. Also Kotlin, C# and Rust with an alias | take the mark off when the text is decoded |
| U2X-3 | `source/dynamic.rs:140`, `:308` | `Cipher.getInstance(/* don't */ "DES")`; also JavaScript and C# | skip comments between arguments, and record the call when its arguments cannot be read |

### Low, from the adversary and the lead
- **U2X-4**, `source/dynamic.rs:308`: `MessageDigest.getInstance(` with `"MD5"` on the next line is silent in Kotlin; the same in PHP, Ruby and C. `SECURITY_ASSUMPTIONS.md` says that these languages are read line by line, but the package says that a call whose arguments cannot be read is reported. That sentence is false here.
- **U2X-5** (calls on the list of `dynamic.rs` that no rule reads), **U2X-6** (common forms without a rule, such as Ruby `OpenSSL::Digest.new "MD5"`), **U2X-7** (contrived).
- **LEAD-1** (not gated): text in UTF-32 with a byte-order mark, and an import alias of 5000 characters, are silent. Contrived. UTF-16 with a mark, Latin-1, bytes that are no UTF-8, a file just below 2 MiB and a line of 600 KB are read; UTF-16 without a mark, NUL bytes, a file above 2 MiB and 1500 imports are counted.

## Dissent

- U2A approves `ast/mod.rs`, PB does not (PB-2). **Decision: changes requested**, because the rule it states is false.
- U2X calls U2X-4 medium, or high if the limit is not accepted. **Decision: low**, because the limit is documented. The owner may see it differently: these are ordinary calls.

## Not checked

Memory for ordinary input, random input for this unit, and settings files of protocols old against new. The C parsers themselves, other systems than Linux x86-64, and the tests of `ast/mod.rs` after line 1700. `python.rs` and `go.rs` are unchanged and carried over.
