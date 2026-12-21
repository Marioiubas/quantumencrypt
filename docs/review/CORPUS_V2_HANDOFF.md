# Corpus version 2: handoff to the independent labeller

Status: **handoff package, written by the implementing agent on 2026-12-21** (directive of 2026-12-20, deliverable 1). It prepares the work; it does none of it.

- No version 2 label exists.
- No labeller has been named.
- Nothing here records independence or approves anything.

Those are the owner's records, in `docs/reviews/LEDGER.toml`, which agents do not write.

Related documents:

- The labelling rules: [tests/corpus/README.md](../../tests/corpus/README.md), the sections "Labelling method", "Direct and transitive uses" and "Corpus versions".
- The evidence classes: [docs/SEMANTIC_DISCOVERY_SPEC.md](../SEMANTIC_DISCOVERY_SPEC.md), section 2.
- The rules for the separate independent corpus: [tests/corpus/independent/LABELLING.md](../../tests/corpus/independent/LABELLING.md).

## 1. What is asked, and what is not

**Asked of the labeller.** Apply the definition of direct and transitive uses (owner decision of 2026-12-20) to every scoped file of the twelve packages of the cryptography corpus, in both splits:

- add the transitive uses version 1 lacks;
- adjudicate the labels version 1 already wrote for calls (the items in section 5);
- give each label you add or change its evidence class (section 4).

**Not asked:**

- New packages: that is the independent corpus, a separate piece of work.
- Changes to the files in scope.
- Changes to AegisQ's rules.
- Labels for the AI corpus.

**Who may not label.** No AI agent may label. No session that writes or reviews detection rules may label, and that includes the orchestrating session that produced this document. The owner may not either, because the owner decided the definition and reviews the rule changes it measures. The labeller is a person who meets the conditions of [LABELLING.md](../../tests/corpus/independent/LABELLING.md), "Who labels", with one difference, which [tests/corpus/README.md](../../tests/corpus/README.md) allows for version 2: the labeller may look at AegisQ's helper-following findings as **candidates**, because version 2 adjudicates calls that already exist in labelled files. Section 6 says when.

## 2. Pins

The labeller starts from the `dev/2.x` commit that contains this document and records its hash.

| Item | Value |
|---|---|
| Corpus version 1 labels | `tests/corpus/labels/*.toml` and `tests/corpus/holdout/*.toml` as of commit `021c7856dcd8004ec9a5e76f4a4be34e679ac0be1acf71a20fd93595895efaf2`; `labels_sha256` `cf9504117dd90563c67485d5e3d3679463379f96a8010ded187ded64b7de225e`, the same today |
| Version 1 results, kept unchanged | `tests/corpus/versions/v1/BASELINE.json` SHA-256 `a5335968663c156fb086763cfcaec6f1bffbb6c1f234e3649412e4581a0e529c`; `versions/v1/AI_BASELINE.json` SHA-256 `f45ac9260d922c4908989e3246ed1951966f4fc607df3a6472b1dda7a367d27b` |
| Package pins | `tests/corpus/MANIFEST.toml`, SHA-256 `22dc19cac9966e80c8f137f6d9c1fe15bb550a972836f64aac92cdafc316cba3`; every archive is checked against its own SHA-256 when it is fetched |
| Algorithm names | the `## Algorithms` table of `crates/aegisq-core/tests/snapshots/classification.txt`, SHA-256 `493e874371c7a44faed565ebd21b195eaf26a65011c75877cf9d44c0185e46f6`. This snapshot awaits G-CRYPTO review (DA-4/DA-5). If the review changes a name, the label files follow it in a separate change. |

## 3. Packages and scope

Version 1 figures. The files in scope are each label file's `files` list and do not change.

| Package | Language | Split | Files | Required labels | Optional labels |
|---|---|---|---|---|---|
| authjs-core | TypeScript | train | 6 | 11 | 4 |
| golang-jwt | Go | train | 5 | 22 | 93 |
| jose | JavaScript | train | 4 | 85 | 29 |
| ml-kem | Rust | train | 2 | 20 | 36 |
| nimbus-jose-jwt | Java | train | 5 | 34 | 92 |
| node-forge | JavaScript | train | 4 | 22 | 14 |
| pyjwt | Python | train | 1 | 68 | 100 |
| rcgen | Rust | train | 6 | 62 | 115 |
| rustls | Rust | train | 3 | 67 | 71 |
| rustls-webpki | Rust | train | 2 | 68 | 61 |
| ssh-key, crypto-js | Rust, JavaScript | holdout | — | 44 in total | — |

The training split has 459 required labels. Version 1 measured 414 of 459 found (precision 0.995) on the training split and 5 of 44 on the holdout split. The holdout row gives totals only: the author of this document has not opened the held-out label files or sources and does not report their contents.

## 4. The label format for version 2

The format is version 1's (`schema_version = 1`) with one optional key per label, **`class`**: one of `direct`, `transitive`, `configuration` or `advertised`. The definitions are those of [SEMANTIC_DISCOVERY_SPEC.md](../SEMANTIC_DISCOVERY_SPEC.md) section 2 and of "Direct and transitive uses" in [tests/corpus/README.md](../../tests/corpus/README.md).

```toml
[[label]]
file = "lib/ssh.js"
line = 69
algorithm = "SHA-1"
usage = "integrity"
class = "transitive"
note = "_sha1() at lib/ssh.js:NN hashes with forge.md.sha1"
```

How the key is used:

- **Checking.** `cargo xtask corpus-eval` refuses any other value.
- **Reporting.** When at least one label names a class, the eval prints recall per class and split, as totals only. A held-out package or file is never named. The figures are descriptive and gate nothing.
- **Which labels need it.** The labeller sets `class` on every label they add or change. Whether every remaining required label must also get one is open question 2 (section 8).
- **What it does not change.** `class` has no effect on matching, precision, recall or the baseline gate.

Runtime selections, such as `hashlib.new(name)`, are **not** labelled in version 2. They are reported as uncertainty records, not findings, and the label format has no kind for them yet. That is open question 1.

## 5. Items to adjudicate first

These come from [tests/corpus/README.md](../../tests/corpus/README.md), "Making version 2". They are where version 1 is known to disagree with itself. In each case the decision is the labeller's.

1. **authjs-core.** At `lib/actions/callback/oauth/csrf-token.ts:35` and `:51`, `createHash(...)` is called. It is defined at `lib/utils/web.ts:100`, and its body is `crypto.subtle.digest("SHA-256", data)`. Version 1 leaves both calls unlabelled.
2. **node-forge.** At `lib/ssh.js:69`, `:75`, `:76` and `:99`, `_sha1(...)` is called. Version 1 labels these calls as uses.
3. **rcgen.** At `src/key_pair.rs:96`, `:232`, `:238` and `:258`, `ecdsa_from_pkcs8(...)` is called. Version 1 labels these calls as uses.
4. **jose.** At `dist/webapi/lib/jws_algorithms.js:63`, `Ed25519: eddsa()` appears, and `jwe_algorithms.js:66` to `:69` has `ecdh(...)`. Both functions return WebCrypto descriptors, and `ecdh` chooses X25519 on one branch. Whether these are name tables (`advertised`) or uses is for the labeller to decide.

## 6. Procedure

1. **Record the start.** Write down the start commit, the labeller's name and the date. The owner later copies these into the ledger.
2. **Fetch the packages:** `cargo xtask corpus fetch`. Each archive is checked against its pinned SHA-256 before anything is extracted. `cargo xtask corpus path ID` prints the directory a label's `file` is relative to.
3. **Read and label, before looking at any candidate.** For each package, read every scoped file in full and apply the definition. A transitive use counts at any depth and is labelled at the call, once per algorithm, with the name and usage the function's body determines. Calls deeper than one level are found only by reading. Write the reason for a non-obvious decision in `note`.
4. **Then compare with the candidates.** Look at AegisQ's helper-following findings only after step 3 has been done for that package, so that they can show you something you missed but not suggest what to decide:

   ```sh
   CARGO_TARGET_DIR=target/v2 cargo build --release -p aegisq-cli --features experimental-helpers
   cargo xtask corpus-eval --aegisq target/v2/release/aegisq --details --show-holdout
   ```

   Findings noted "followed helper" are candidates, not answers. Any label you add at this step gets a `note` that ends `(after candidates)`, so the owner can see how many came from the tool.
5. **Regenerate the baselines with the default build** (without `experimental-helpers`):
   - `cargo xtask corpus-eval --update-baseline`
   - `cargo xtask corpus-eval-ai --update-baseline` with a build that has `--features experimental-ai`

   The AI labels do not change. The AI baseline is regenerated only so that both baselines come from the same build.
6. **Commit.** The commit changes:
   - the label files;
   - `BASELINE.json` and `AI_BASELINE.json`;
   - the version 2 row of the table in `tests/corpus/README.md` ("Corpus versions"), with its figures and the labels' SHA-256.

   It does not change `versions/v1/`. Its message lists any label that was changed after step 4 to fix an objective error (a wrong line, or a name not in the table).
7. **Check the shape:** `cargo xtask corpus-v2-check --base START`, where START is the commit recorded in step 1. It must exit 0.

## 7. Owner acceptance checklist

The owner records each step. An agent may run the commands, but it records nothing as done.

| # | Check | How |
|---|---|---|
| 1 | The commit changes only what version 2 may change, and the scope is unchanged | `cargo xtask corpus-v2-check --base START --head V2` exits 0. It refuses changes to anything outside the label files, the two baselines and the corpus README; any label file added or removed; any change to `files`, `repo` or `schema_version`; and label changes without a regenerated `BASELINE.json`. It prints the training packages' counts and the held-out totals. It checks the shape of the change, not whether a label is right. |
| 2 | Version 1 is preserved | `sha256sum tests/corpus/versions/v1/*.json` gives the hashes in section 2 |
| 3 | The gate passes on version 2 | `scripts/verify.sh` prints "all gates passed" and exits 0. The corpus gate compares against the new baseline, so a fall from version 1 is expected and is not a regression of the code. |
| 4 | Independence is recorded | A ledger entry by the owner gives the labeller, the dates, the start commit, the SHA-256 of each label file and the labeller's statement that the conditions in section 1 held. The share of labels marked `(after candidates)` is noted with it. |
| 5 | Spot check | The 50-label sample of [tests/corpus/README.md](../../tests/corpus/README.md), "Human spot-check", is drawn again from version 2 and checked by a person other than the labeller |
| 6 | Reporting | Version 1 figures stay labelled as version 1. Version 2 figures are reported as version 2, with the independence record cited. Training recall is never presented as independent accuracy. |

## 8. Open questions for the owner

1. **Runtime selections.** Should version 2, or a version 2.1, label runtime selections so that the precision of the uncertainty records can be measured independently (SEMANTIC_DISCOVERY_SPEC S4)? This needs a new label kind, such as `kind = "runtime-selection"` with an `api`, and its own matching against `coverage.runtime_selections`. That tooling can be written before labelling starts, but not after.
2. **Class on every required label.** Should the labeller give every required label a `class`, so that per-class recall covers the whole corpus, or only the labels they add or change? Classifying every label is roughly twice the work. Classifying only the changed labels leaves most of the corpus `unclassified`.
3. **Who.** The labeller has to be arranged, and possibly paid. Until then version 2 does not exist. Three things wait on it:
   - turning helper following (`experimental-helpers`) on by default;
   - the strict gate (SEMANTIC_DISCOVERY_SPEC S5);
   - the decision on name tables (S6).

## 9. Limitations

- `corpus-v2-check` checks the shape of a change, not its content. A wrong label in the right file passes it.
- Version 2 changes what is measured, not what AegisQ finds. It replaces version 1's inconsistent treatment of calls with one rule. It does not make the twelve-package corpus representative, and it does not fix the low held-out recall (5 of 44, 0.114), which remains an open research problem.
- The holdout split keeps two packages. Any interval on figures that small is wide.
- The labeller sees candidates after reading the code (step 4). The `(after candidates)` note makes that influence visible; it does not remove it.
