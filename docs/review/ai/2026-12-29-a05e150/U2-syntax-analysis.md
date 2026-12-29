# U2: `ast/wrappers.rs`, review of `a05e150`

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

| Path | SHA-256 | Verdict |
|---|---|---|
| `crates/aegisq-discovery/src/ast/wrappers.rs` | `803fecfb2a03c73ce7ce692b6f22b1e3a88d9ca05376cc1219da0607f6249345` | **approved** |

**Is the test all that changed? Yes.** The difference to `876d2dd` (`c8088f99…`, the hash approved in the review of [`328392d`](../2026-12-26-328392d/U2-syntax-analysis.md)) lies in the function `ten_thousand_wrappers_finish_in_time` alone. No line outside `mod tests` differs. The rest of the file was not read again and rests on the earlier review.

**Does it weaken the test? Only against noise.** The limit is still 2 seconds. The test now passes if the best of up to five attempts is within it, and the checks of the findings of that attempt are unchanged. Work that grows with the square of the number of wrappers is slow in all five attempts, so it still fails. Work that is over the limit only now and then would pass; that is what the change is for.

Read: the difference. Checked: the 9 tests of the module pass. Not checked: other machines than this one. Findings: none. Dissent: see [SUMMARY](SUMMARY.md).
