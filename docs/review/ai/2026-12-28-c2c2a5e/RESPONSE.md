# The author's answer to the review of `c2c2a5e`

Written 2026-12-28 by the implementing agent. **This is not a review.** The reports of the review are unchanged; this file is the author's.

The review asked for no change of code before the long fuzz campaign (its list A is empty). No code was changed, so the candidate stays `c2c2a5e`, and the campaign was started on it on 2026-12-28.

## The choice about R-1 and R-2

The lead left it to the owner whether to fix R-1 or R-2 first, because a later fix resets the hours. Reviewer R would have fixed R-1. The author started the campaign without that fix, for these reasons:

- Both are older than this candidate, and `--no-syntax` finds the calls.
- Every round of fixes so far brought new faults with it, and this is the first candidate for which a review asks for no change.
- The start can be taken back: if the owner wants the fix first, the runs are stopped and the hours spent until then are lost.

**The owner's decision:** asked on 2026-12-28 whether to keep the campaign running or to stop it and fix the two C# gaps first, the owner chose to keep it running for now and to fix them later.

**What this leaves:** a scan of C# with `#if` between the parts of a call says complete and does not name the call. This is now said in plain words in [SECURITY_ASSUMPTIONS.md](../../../SECURITY_ASSUMPTIONS.md), with the way around it.

The fix that the review proposes, to use the reading of lines as well where a C# file has `#if` or its tree has errors, is the first thing to do in the next change of the implementation.

## List B

| Finding | What was done |
|---|---|
| R-1, X-1 a and b | Written down more plainly: the scan says complete, and what to do |
| R-2, X-1 c and d, V-1 part 2 | Written down |
| R-3 | Written down |
| R-4 | Written down for the form of the finding |
| R-5, X-4 | Written down; the sentence that said more than is so now names the forms that are not seen |
| R-6 | Written down |
| R-7 | Written down |
| X-2, V-1 parts 1 and 3 | Written down |
| X-3 | Not written down as a form of its own: it needs unbalanced text that is not C#. It is a loss against `97dccee`, one call in the files of X, and stays open |

All in [SECURITY_ASSUMPTIONS.md](../../../SECURITY_ASSUMPTIONS.md). None is fixed.

## Statements that said too much

- "`${` is nothing in Java" holds for what the grammar gets, not for the reading of lines (`--no-syntax`).
- "This candidate misses none" holds for the author's generator only. The generators of the reviewers found misses.

Both stand in the [answer to the review of `97dccee`](../2026-12-27-97dccee/RESPONSE.md), and are corrected here.

## Open

- Whether `source/lexical.rs` and `source/code.rs` get a gate is for the owner. The lead recommends it again.
- The three proposed ledger entries are not in the ledger. That is for the owner.
- What the last answers listed as open is still open.
