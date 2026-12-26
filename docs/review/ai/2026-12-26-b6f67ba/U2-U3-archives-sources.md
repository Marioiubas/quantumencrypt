# U2 and U3: time tests, archives, images, and the reading of source lines

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `b6f67ba5c9fd334a2ae8ecd2bd54f8048f95ecba0fc63c7e7805d7f59d277698`, compared with `7691e3b`. Reports: [SR](reviewers/SR.md), [SX](reviewers/SX.md) (adversary). V is the lead.

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-discovery/src/ast/csharp.rs` | `0ca585336489d0564acc9f48c23f3927943255c66181e798899d22b04ceb93a7` | approved | none | none |
| `crates/aegisq-discovery/src/ast/rust.rs` | `62ed77c5984a10dff3e5cecdb50736372efc812fff1f374f1f0c0215b2357f4b` | approved | none | none |
| `crates/aegisq-discovery/src/binary/jar.rs` | `f934e5668ae6043433c15f122529aa6e05fd6a0876cc6ca3097572c62c318f64` | approved | none | SR-4 info |
| `crates/aegisq-discovery/src/binary/oci.rs` | `a2394dc48e3fd6fe4a0b7500a14635159e937120f1491c7197060f3ccfa8f137` | approved | none | SR-3 low |

These have no gate and get no verdict: `binary/limits.rs`, `binary/mod.rs`, `lib.rs`, `source/lexical.rs`, `source/imports.rs`, `source/dynamic.rs`, `core/src/clock.rs`. They were reviewed because the gated files rest on them. SX requests changes to `source/lexical.rs` (SX-2, SX-3). In the others no fault was found that needs a change.

The other files of U2 and U3 are unchanged and were approved earlier.

## Read and checked

**`csharp.rs` and `rust.rs`:** the lead and SR compared them with the version approved before. Only one test in each has changed. The 2 seconds are now computing time of the thread, best of three runs. The parser runs in that thread in these tests, so its work is counted. The answer to LEAD-1 is accepted: the tests are a little less strict and still find what they are for.

**The time of an archive:** SR tested a copy with a budget of 1.5 s, and SX and the lead the real one. Members of a zip, a nested zip, a tar.gz and an image share it. What is over is counted, the scan is incomplete, and the next file is read in full. The lead's old input for XR-1 (140 members, 15.6 KB) took 44 s and takes 9.6 s.

**The quick looks** in `lexical.rs` and `dynamic.rs`: SR compared both versions on the sources of Python, Node, Ruby, Go, the C headers and the packages of this project, SX on about 40,000 generated programs in 12 languages. On real files no finding was lost. On generated ones the new version finds far more; what it loses is SX-2 to SX-4 below. No panic in about 145,000 altered files, archives and images.

## Findings

All were repeated by the lead.

### SX-2, low, **new**, list A2: PHP, `<?` in a comment inside a call loses the call
`source/lexical.rs:71-74` (`comment_end`).

    openssl_sign($d, $s, $k, // see <?php
      OPENSSL_ALGO_SHA1);

The last candidate reported SHA-1. This one reports nothing and says "complete". With `hash( // as in <?php` and `"md5"` on the next line MD5 is lost, but the call is listed as decided at run time. `<?` does not end a comment in PHP, only a line end or `?>` does.
**Fix:** end at `<?` only when the comment did not begin in PHP code.

### SX-3, low, **new for one form**, list A2: a bracket in a block comment counts as an open call
`source/lexical.rs:1188-1197`. In Kotlin, PHP and C: a comment over two lines with an address and a `(` in it, and after it a wrapped `MessageDigest.getInstance(/* alg` and `*/ "MD5")`. Nothing, "complete"; the last candidate found MD5. Without the address both miss it.
**Fix:** leave out brackets inside comments.

### SX-1, medium, older and stated by the author, list B: the time is for each archive, not for a scan
`binary/limits.rs:212`, `:228`. Three zips of 112 KB each: 35 s (the last candidate 38 s); SX: 20 zips, 940 KB, 228 s, incomplete. It grows with the number of archives and no faster. The answer to the last review says so under "Open", and docs/THREAT_MODEL.md T31 says it too. An optional limit for a whole scan would close it.

### Low and info, list B
- **SR-1 = SX-4, new, only with `--no-syntax`:** `/*` in a regular expression of JavaScript before a wrapped call loses MD5. By default it is found.
- **SR-2:** in PHP a call after a comment over two lines, with a `#` comment behind its bracket, is no longer listed as decided at run time.
- **SR-3:** a PEM header in UTF-16 behind the NUL of a long name in a tar is not counted; in ASCII it is now.
- SR-4, SR-5, SX-5: info.

## Dissent

SX calls SX-1 medium and says that it could be called high. **Decision: list B.** It is linear, not worse than before, not silent, and stated. SR approves all; SX asks for changes in `lexical.rs`. **Decision:** the file has no gate, so no approval depends on it, and both findings go on list A2.

## Not checked

`binary/archive.rs` (unchanged); Windows and macOS; the whole test suite and the fuzz targets by us; an archive that uses its full 1,900 s.
