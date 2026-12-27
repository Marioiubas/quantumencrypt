# V: lead of the review, own checks

> AI review. No human reviewed anything recorded here.

## Pin

- `cargo xtask candidate`: 214 files, digest `eb8fab60c50c174ebb4001ee765ae991a9e44ce00f89cb27f900d8d030815d7d`, as stated. All 59 lines of `dev2x-22909f2.sha256` match. Between the pin and `e839adc` only documents differ.
- Two hashes differ from `dev2x-51814f5.sha256`: `mcp.rs` and `cbom_in.rs`. For each of the other 57 there is an approval of exactly that hash in the ledger or in an earlier `ledger-entries.toml` (compared by a script). Nothing that they rely on was found to be broken.

## Programs

Each built in its own checkout and target directory, with `experimental-ai`. SHA-256, first 12 digits: new `071aa31e4c69`, old `e0fe53c42c09`, older `38163db8881b`.

## Read

The whole difference in `crates/`; `lexical.rs` 1-420, 1036-1200 in part and 1230-1510; `cbom_in.rs` 820-1530; `mcp.rs` 1380-1810 and `exact_pep440`; npm's `npm-package-arg`. I read them, and found `good@.evil` in A-1, before RESPONSE.md and before either report came in. A and X got the code and questions, not my view or each other's.

## Old findings, the original inputs unchanged

| Finding | new / old / older | Another spelling |
|---|---|---|
| SX-1, eight texts of a page | found / missed / found | page over several lines: found; a wrapped comment `//see <?php foo();`: X-2 |
| SA-3, both forms | found / missed / found, and found / missed / missed | a quotation mark beside the apostrophe in C: found; a second `/*`: X-1 |
| SX-3 | found / missed / found (`--no-syntax`) | `a/b; [` found; `[a/b, [` missed (older finds it) |
| SX-4, three languages | found / missed / missed | `#` in PHP: found |
| RX-1, RX-2, RX-3 | violation / none / none (table in U8) | ten kinds of target, with and without `bom-ref`; `ML-KEM-512`: A-2 |
| SX-2, six forms | exit 1 / 0 / 0 | `good @ latest`: exit 1; `good@1.2.3+a.`: X-4 |
| SX-7, seven launchers | exit 1 / 0 / 0 | `%V%`: exit 1; `good@.evil`: A-1 |
| RX-4 | the new message is right / the wrong one / not run | |

## Findings of this review, repeated by me

- **Repeated:** X-1, X-2, X-3 = A-1, X-4, X-5, X-6, X-7 = A-2, A-3, A-4 (both forms), A-5, A-6, the policy result of X-10. In real npx: `good@.evil`, `good@..`, `good@.` and `good@1.0.0-x.tar-gz` ran my local code. In real uvx: the three versions of X-4 did.
- **Partly:** X-8: smaller files, about the same time a key. X-9: only the form in C.
- **Not repeated:** the rest of A-7, the large generated runs of A and X.
- A first run of mine gave exit 1 or 2 for everything, because of a wrong option, an incomplete scan and a weak component of my own. These results were thrown away; the tables come from the repaired runs, with controls that give 0.

## Not checked

The held-out and independent corpus, sign-off files, Windows, `scripts/verify.sh`, the test suite. No suggested fix was built.
