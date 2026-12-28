# V: the lead (review of `876d2dd`)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

## Read

The whole difference; `untrusted.rs` 5575-5800 and 6200-6560 with `unescaped`; `code.rs` whole; `source.rs` 1285-1312 and 1625-1985; `dynamic.rs` 373-600 and `merge`; `fuzz.rs` 25-110 and `fuzz_redact`; the changes of `signs_in_time.rs` and `call_forms.rs`. RESPONSE.md and the last summary only after a first pass and the first experiments.

## Ran

- **Pin:** `cargo xtask candidate` passed (216 files, digest as written). All 59 lines of `sha256sum -c` are OK. The hash lists of the packages for `c2c2a5e` and `876d2dd` differ in one line, `untrusted.rs`.
- **Programs:** old and new built in checkouts and target directories of their own; the hashes differ (`6087cd4b…` and `d4d345a6…`).
- **C# with a known answer:** 11,000 files, 30,920 calls (seeds 1 to 4), both modes, against old. Nothing old found is lost, no exact duplicate, all scans complete. In the default mode new misses 850 calls and old 13,058. In the 5,000 files of seeds 3 and 4, where misses were split by name, every miss of new is `new`, a directive, then `HMACMD5(`; those of seeds 1 and 2 were not split by name.
- **About 60 inputs by hand,** old and new, both modes: the original inputs of the last review, other spellings, sizes, runtime selections, directives in strings and comments, secrets near directives.
- **Time and memory:** 15 shapes at 100, 200 and 400 KB (nesting, unclosed, `#elif`, stray `#endif`, joined calls, open strings, blank lines). None faster than linear; memory as old.
- **Masking:** a harness on `fuzz_redact` and `redact` for old and new; 320,000 random values next to escapes; 8 repeated units at 50, 100 and 200 KB, all linear.

## Every finding of R and X

Repeated by the lead, but for those marked in [R](R.md) and [X](X.md).

## GitHub

Run 52394658083, second attempt: all 11 jobs passed, so the time test that failed at first passed when it ran again. The lead did not time `ten_thousand_wrappers_finish_in_time` itself. Run 52394707056 (900 s a target): 39 targets ended without a crash and one still ran when this was written. A run that short does not refute finding A-1.

## Not done

`scripts/verify.sh` and the test suite, the targets under libFuzzer, Windows and macOS, building any suggested fix.
