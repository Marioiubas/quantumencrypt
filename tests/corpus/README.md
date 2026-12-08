# Labelled corpus

This directory measures how well `aegisq scan` finds cryptography in real code. It holds:

- a manifest of pinned, permissively licensed source packages;
- hand-written labels saying where each package names an algorithm;
- the committed precision and recall of the scanner on those packages.

CI fails when a change makes any of these numbers worse. It never fails because a number is below some absolute threshold (docs/PLAN_1.0.md, workstream 06-05).

| File | What it is |
|---|---|
| `MANIFEST.toml` | Lists the packages: the URL and SHA-256 of each source archive, the upstream commit where the registry records it, the licence, the language and the split (`train` or `holdout`). |
| `labels/<id>.toml` | Labels for the training packages. |
| `holdout/<id>.toml` | Labels for the held-out packages; see "Holdout" below. |
| `BASELINE.json` | Precision, recall, exact-name matches and usage agreement for each split and language, together with the SHA-256 of the manifest and labels they were computed from. It holds aggregate numbers only; held-out packages appear only inside the holdout split totals. |

No file from these packages is copied into this repository. The labels hold only paths, line numbers, algorithm names and usages.

## Running it

```sh
python3 scripts/corpus.py fetch           # download, verify the SHA-256, extract (once; cached)
cargo build --release -p aegisq-cli
python3 scripts/corpus_eval.py            # print the table and compare it with BASELINE.json
python3 scripts/corpus_eval.py --details  # also list misses and false positives (training split only)
```

`corpus.py fetch` stores the packages in `~/.cache/aegisq/corpus`, or in `$AEGISQ_CORPUS_CACHE` if that is set. With `--mirror DIR` it copies archives from a local directory instead of downloading them, so it works offline; it checks them against the same SHA-256s. A download that a registry rate-limits (HTTP 429, as Maven Central does to bursts) or fails with a 5xx status is retried four times with growing pauses; any other error fails at once.

It refuses an archive whose SHA-256 does not match the manifest, and it does so before extracting anything. It also refuses archives with:

- absolute paths, `..` or backslashes in member names;
- links or device files;
- more than the member or size caps.

A stamp records the digest of each extracted tree. Fetching into two empty caches gives identical stamps, so extraction is reproducible. `corpus_eval.py` refuses to scan an edited tree.

The eval exits with:

- **0** when there is no regression;
- **1** on a regression, or when the labels or manifest no longer match the baseline's `labels_sha256`;
- **2** when a package has not been fetched or the scanner fails. A missing package is never skipped.

After a reviewed improvement or label change, run `python3 scripts/corpus_eval.py --update-baseline` and commit the new `BASELINE.json` in the same commit. `scripts/verify.sh --full` and the `corpus` job in `.github/workflows/ci.yml` run the gate. `scripts/tests/test_corpus.py` tests the tooling offline in the lint job.

Only `corpus.py` touches the network. `aegisq scan` never does.

## The packages

| id | Language | Split | Package | Files in scope | Required labels | Optional labels |
|---|---|---|---|---|---|---|
| rcgen | rust | train | crates.io rcgen 0.13.2 | 6 | 62 | 115 |
| rustls | rust | train | crates.io rustls 0.23.48 | 3 | 67 | 71 |
| rustls-webpki | rust | train | crates.io rustls-webpki 0.103.17 | 2 | 68 | 61 |
| ml-kem | rust | train | crates.io ml-kem 0.3.4 | 2 | 20 | 36 |
| jose | javascript | train | npm jose 6.3.0 | 4 | 85 | 29 |
| node-forge | javascript | train | npm node-forge 1.4.4 | 4 | 22 | 14 |
| pyjwt | python | train | PyPI PyJWT 2.15.1 (sdist) | 1 | 68 | 100 |
| golang-jwt | go | train | Go module github.com/golang-jwt/jwt/v5 v5.4.0 | 5 | 22 | 93 |
| nimbus-jose-jwt | java | train | Maven Central nimbus-jose-jwt 10.11 (sources jar) | 5 | 34 | 92 |
| authjs-core | typescript | train | npm @auth/core 0.41.3 (ships its `src/*.ts`) | 6 | 11 | 4 |
| ssh-key | rust | holdout | crates.io ssh-key 0.7.0 | 2 | 41 | 284 |
| crypto-js | javascript | holdout | npm crypto-js 4.2.0 | 3 | 3 | 15 |

Two of the twelve packages (17%) are held out. `corpus.py check` enforces that roughly 20% of the entries are held out: at least one, and within one entry of a fifth.

Every archive's SHA-256 was checked against the checksum its registry publishes before it was pinned: the crates.io checksum, the npm `integrity` (SHA-512), the SHA-256 PyPI lists for the sdist, Maven Central's `.sha256` file, and for the Go module the `h1:` dirhash recorded in the Go checksum database (sum.golang.org). `commit` is recorded where the registry names one: crates.io's `.cargo_vcs_info.json` and the Go proxy's `.info`. npm, PyPI and Maven Central do not record a commit, so those entries are pinned by archive hash and version (the nimbus-jose-jwt POM names the scm tag `10.11`).

**Coverage gap.** The plan asks for Java/Spring, .NET, TS/Node, Go, Python and Rust. The corpus now covers Rust, JavaScript, TypeScript, Python, Go and Java, but has no C# package. NuGet packages ship compiled assemblies rather than source, and the sessions that built the corpus could not reach GitHub source archives. To add C#, a session that can reach a pinned source archive follows the steps in the header of `MANIFEST.toml` and labels it in a session that writes no rules; until then, `corpus_eval.py` has no C# row. The Java package is a JOSE library that Spring Security uses, not a Spring application.

## Labelling method

**The labeller sessions.** All labels were written by agent sessions that wrote none of AegisQ's detection rules. Both ran as build agents inside the same orchestrating session, `session_017bdPs5UiA5hJcEd9jRQ6R4`, which also ran the separate build agents of workstreams 06-01 to 06-03 that wrote the TS/JS, C# and Rust rules. A labeller agent had its own context: it did not write, edit or review rules.

1. The first 06-05 build agent labelled the eight Rust and JavaScript packages. It labelled every package before it ran the scanner on any of them. It used the classification snapshot (`crates/aegisq-core/tests/snapshots/classification.txt`) only for the list of canonical algorithm names, and did not look at the rule tables while labelling. After the first eval run, the labels were reviewed for objective errors, such as a wrong line or a name not in the table, and none were found. No label was changed after the scan.
2. A second 06-05 build agent, which finished the workstream after a container restart, labelled pyjwt, golang-jwt, nimbus-jose-jwt and authjs-core on 2026-12-08. It applied the same rules, read only the classification snapshot and the existing label files before labelling, and wrote every label for the four packages before it ran the scanner on them or opened any rule file. It changed no label after the scan. The first eval showed two TypeScript findings one or two lines above their labels (see "Known measurement effects"); the labels were left as written.

**Scope.** For each package, the labeller chose the files to label before scanning. It picked files by how densely they use cryptographic vocabulary, preferring files that select algorithms, such as signature-algorithm tables, key-exchange groups, JOSE algorithm lists, KDF defaults and key generation. Only the files listed in a label file's `files` are evaluated. A finding anywhere else is neither credited nor counted as a false positive.

A scoped file with no labels is a negative control: every finding in it is a false positive. `crypto-js/cipher-core.js` is one. It implements block-cipher modes and padding but never names a cipher.

**What is labelled.** Each scoped file was read in full, with line numbers. A label marks a place where code text names an algorithm. That can be:

- an identifier, type, constant or enum variant;
- a string used to select or identify the algorithm;
- a numeric key size bound to a named algorithm.

The rules for writing a label are:

- **One label per algorithm per site.** A site that spans several lines gets a line range (`line` to `end_line`).
- **The most specific name the file itself determines.** For example, use `ECDSA-P256` when the curve is named and `RSA` when the size is not.
- **Only names from the classification table.** A scheme with no name in the table, such as bcrypt or EVP_BytesToKey, is not labelled.
- **The algorithm's role as `usage`:**
  - `authentication` for signatures;
  - `key-establishment` for key agreement, KEMs and key wrapping;
  - `data-encryption` for content encryption;
  - `integrity` for digests;
  - `unknown` when the file does not say, as for the hash behind a KDF.

**Not labelled:**

- comments and doc comments;
- message and error strings;
- test names;
- the names of helper functions.

**Required and optional labels.** Required labels are what recall is measured on. Some references are reasonable to report but not required. These get labels marked `optional = true`. They absorb a matching finding without crediting or penalising it:

- imports, re-exports and module requires;
- type names, enum definitions, match arms and other references to an already labelled constant that do not select new parameters;
- `Debug` and equality references;
- definitions inside an algorithm's own implementation;
- the hash inside a composite signature or suite name, such as the SHA-256 in `ecdsa-sha2-nistp256` or `ECDSA_P256_SHA256`;
- cargo feature names.

Lists of supported algorithms and test lists are required.

The labeller wrote most optional labels by hand. For `ssh-key`, which repeats algorithm identifiers across many match arms, a small script added an optional label to every non-comment line that mentions an algorithm identifier the hand-written labels did not already cover. This only applies the reference rule above mechanically. It ran before any scan, and its output is the committed label file.

The second labeller applied the same reference rule mechanically to pyjwt and golang-jwt (74 and 13 optional labels, noted `reference (mechanical)`): after the hand-written labels, every line whose code, with strings, docstrings and comments removed, holds an identifier naming RSA, EC/ECDSA, Ed25519, Ed448, HMAC or GCM got an optional label of that family unless a label on that line already covered it. This also ran before any scan. Message strings stay unlabelled, so a finding in an error message is a false positive.

## How findings are matched

`corpus_eval.py --help` describes matching in full. In short:

- A finding matches a label when its line is within the label's lines and its algorithm is in the same family in the classification table.
- A match is *exact* when the names are equal. Exact pairs are matched first.
- A further finding of an already matched occurrence is a duplicate.
- **Precision** is TP / (TP + FP). **Recall** is TP / labels, counting required labels only.
- **Usage agreement** counts the true positives whose `usage` equals the label's.

The gate compares precision, recall, exact matches and usage agreement for each split and language with `BASELINE.json`. Any fall is a regression.

## Holdout

The labels for held-out packages are in `holdout/`. Sessions that write detection rules must not open that directory or run the eval with `--show-holdout`, so that rules are not tuned to those labels.

The eval prints only the aggregate numbers for the holdout split, and `--details` lists only training-split misses unless `--show-holdout` is given. `BASELINE.json` names no held-out file, and its per-package breakdown lists training packages only.

## The gate fails when a rule is removed or over-matches

Local checks confirmed the negative control the plan asks for. Each change was temporary, the release binary was rebuilt, and `corpus_eval.py` was run against the committed baseline:

1. First labeller: the rule `rs.ring.ecdsa` in `crates/aegisq-discovery/src/ast/rust.rs` was commented out. The eval exited 1: train/rust recall fell from 0.7926 to 0.6590, exact matches from 172 to 143 and usage agreement from 166 to 137.
2. Second labeller, against the twelve-package baseline: the rule `jvm.cipher` in `crates/aegisq-discovery/src/source.rs` was commented out. The eval exited 1: train/java precision fell from 1.0000 to none (no findings), recall from 0.1176 to 0.0000, exact matches from 4 to 0 and usage agreement from 4 to 0.
3. Second labeller: an over-broad rule was added that reports RSA at every `cipher.init(`, `cipher.doFinal(` and `cipher.updateAAD(` call. The eval exited 1: train/java precision fell from 1.0000 to 0.2857 (10 false positives); recall was unchanged.

After each check the source was restored, the binary rebuilt and the gate passed again.

A rule whose findings another rule also produces may not move the numbers. Removing `rs.ring.agreement`, whose lines `rs.rustls.named_group` also reports, left the gate passing.

`scripts/tests/test_corpus.py` repeats these checks on every run with a stub scanner that drops one detector or reports an extra finding.

## Measured baseline

`BASELINE.json` as committed (aegisq 0.6.0-dev, the tree of workstreams 06-00 to 06-03):

| split | language | labels | TP | FP | FN | precision | recall |
|---|---|---|---|---|---|---|---|
| train | go | 22 | 3 | 0 | 19 | 1.000 | 0.136 |
| train | java | 34 | 4 | 0 | 30 | 1.000 | 0.118 |
| train | javascript | 107 | 11 | 0 | 96 | 1.000 | 0.103 |
| train | python | 68 | 4 | 0 | 64 | 1.000 | 0.059 |
| train | rust | 217 | 172 | 0 | 45 | 1.000 | 0.793 |
| train | typescript | 11 | 1 | 2 | 10 | 0.333 | 0.091 |
| train | all | 459 | 195 | 2 | 264 | 0.990 | 0.425 |
| holdout | all | 44 | 5 | 0 | 39 | 1.000 | 0.114 |

Recall is low outside Rust because most of these labels are algorithm identifiers in tables and strings (`"RS256"`, `crypto.SHA256`, `JWSAlgorithm.ES256`), and the syntax-aware rules match calls rather than names inside strings. These are the numbers the gate protects from falling; they are not a target.

**Known measurement effects.**

- The TypeScript rules report a jose-style option object at the line where the object literal starts. A label on the property line one or two lines below (`providers/bankid-no.ts:145`, `providers/line.ts:93`) is then counted as a miss and the finding as a false positive. Matching does not widen a label to the enclosing object.
- Findings outside the scoped files are not counted. pyjwt's own tests, for example, are not in scope.

## Human spot-check (pending)

A person still has to check a random sample of 50 labels against the pinned sources: whether each line names that algorithm, and whether the name and usage are right. The labels are agent-written and unverified until then. `docs/REVIEW_STATUS.md` lists the spot-check as pending; only the owner records it as done, and no agent marks a label as verified.

One way to draw the sample, after `corpus.py fetch`:

```sh
python3 -c 'import glob,random,tomllib; L=[(f,l) for f in sorted(glob.glob("tests/corpus/*/*.toml")) for l in tomllib.load(open(f,"rb"))["label"] if not l.get("optional")]; random.seed(6005); [print(f, l["file"], l["line"], l["algorithm"], l["usage"]) for f,l in random.sample(L,50)]'
```

`python3 scripts/corpus.py path ID` prints the directory each label's `file` is relative to.
