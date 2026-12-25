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
cargo xtask corpus fetch               # download, verify the SHA-256, extract (once; cached)
cargo build --release -p aegisq-cli
cargo xtask corpus-eval                # print the table and compare it with BASELINE.json
cargo xtask corpus-eval --details      # also list misses and false positives (training split only)
```

`cargo xtask corpus fetch` stores the packages in `~/.cache/aegisq/corpus`, or in `$AEGISQ_CORPUS_CACHE` if that is set. With `--mirror DIR` it copies archives from a local directory instead of downloading them, so it works offline; it checks them against the same SHA-256s. Downloads go through curl, over HTTPS only (no redirect off HTTPS) and capped at the archive size limit. A download that a registry rate-limits (HTTP 429, as Maven Central does to bursts), that times out or that fails with a 5xx status is retried three times with growing pauses; any other error fails at once.

It refuses an archive whose SHA-256 does not match the manifest, and it does so before extracting anything. It also refuses archives with:

- absolute paths, `..` or backslashes in member names;
- links or device files;
- more than the member or size caps.

A stamp records the digest of each extracted tree. Fetching into two empty caches gives identical stamps, so extraction is reproducible. `cargo xtask corpus-eval` refuses to scan an edited tree.

The eval exits with:

- **0** when there is no regression;
- **1** on a regression, or when the labels or manifest no longer match the baseline's `labels_sha256`;
- **2** when a package has not been fetched or the scanner fails. A missing package is never skipped.

After a reviewed improvement or label change, run `cargo xtask corpus-eval --update-baseline` and commit the new `BASELINE.json` in the same commit. `scripts/verify.sh --full` and the `corpus` job in `.github/workflows/ci.yml` run the gate. The xtask tests (`cargo test -p xtask`, in the lint job) test the tooling offline.

Only `cargo xtask corpus fetch` touches the network. `aegisq scan` never does.

These commands replaced `scripts/corpus.py`, `scripts/corpus_eval.py` and `scripts/corpus_eval_ai.py`. On the fetched corpus they printed the same tables, details and regressions, wrote the same stamps and accepted the same caches, and wrote the same baselines apart from the `description` that names the command.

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

Two of the twelve packages (17%) are held out. `cargo xtask corpus check` enforces that roughly 20% of the entries are held out: at least one, and within one entry of a fifth.

Every archive's SHA-256 was checked against the checksum its registry publishes before it was pinned: the crates.io checksum, the npm `integrity` (SHA-512), the SHA-256 PyPI lists for the sdist, Maven Central's `.sha256` file, and for the Go module the `h1:` dirhash recorded in the Go checksum database (sum.golang.org). `commit` is recorded where the registry names one: crates.io's `.cargo_vcs_info.json` and the Go proxy's `.info`. npm, PyPI and Maven Central do not record a commit, so those entries are pinned by archive hash and version (the nimbus-jose-jwt POM names the scm tag `10.11`).

**Coverage gap.** The plan asks for Java/Spring, .NET, TS/Node, Go, Python and Rust. The corpus now covers Rust, JavaScript, TypeScript, Python, Go and Java, but has no C# package. NuGet packages ship compiled assemblies rather than source, and the sessions that built the corpus could not reach GitHub source archives. To add C#, a session that can reach a pinned source archive follows the steps in the header of `MANIFEST.toml` and labels it in a session that writes no rules; until then, `corpus_eval.py` has no C# row. The Java package is a JOSE library that Spring Security uses, not a Spring application.

## Independent corpus (pinned, not yet labelled)

`independent/` holds the start of the independently labelled corpus that the P1 targets require (roadmap P1 step 3). Its manifest pins two C packages taken from Debian source packages: minisign 0.12 (held out) and libssh2 1.11.1 (calibration). Each split was fixed before any label existed, by a rule stated in the manifest. The corpus has **no labels yet**. They must be written by a person who has not written or reviewed the detection rules, following [independent/LABELLING.md](independent/LABELLING.md), and the owner records that labeller's independence. Until then `corpus-eval` on this manifest exits 2, and it is not part of the gate.

For this corpus the tooling gained the `c` language (`.c`, `.h`) and a third split, `calibration`, whose labels live in `calibration/<id>.toml`. As with the holdout split, only its aggregate figures are printed unless `--show-holdout` is given.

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

**Direct and transitive uses** (definition of 2026-12-20, owner decision; applies from corpus version 2, see "Corpus versions"). The labelling rules above describe **direct uses**: a site where the code itself names or invokes an algorithm. A **transitive use** is a call, in the package's own code, of a function the package defines whose body performs one algorithm whatever the caller passes, so that every call performs that algorithm:

```text
function _sha1() { var sha = forge.md.sha1.create(); ... }   // direct use: SHA-1
var padding = _sha1(privbuffer.bytes());                      // transitive use: SHA-1
```

- A transitive use is a **required** label at the call, one per algorithm, with the most specific name and the usage the function's body determines.
- It counts at any depth: a call of a function that only calls such a function is a transitive use too. (AegisQ follows one level; deeper calls are measured as misses, which is the point of labelling them.)
- A call that also names an algorithm directly gets both labels.
- **Not** a transitive use: an algorithm the function chooses from its arguments or among several branches (a dispatcher: label the direct uses in its body only, and a size the caller passes to a wrapper by the direct-use rules); a function that only returns or lists algorithm names or descriptors without performing anything (a name table); a call of a library function (that is a direct use); a call inside the function itself (recursion) or between its overloads.
- The function's definition and name are not labelled, as before.

Under corpus version 1 this was not written down, and the labels disagree: node-forge labels its `_sha1(...)` calls and rcgen its `ecdsa_from_pkcs8(...)` calls as uses, authjs-core does not label its `createHash(...)` calls. Version 2 applies the definition to every package by a labeller independent of the rule writers (below). The agent sessions that write detection rules do not edit labels.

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

`cargo xtask corpus-eval --help` and the module documentation of `xtask/src/corpus_eval.rs` describe matching in full. In short:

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

Local checks confirmed the negative control the plan asks for. Each change was temporary, the release binary was rebuilt, and the gate (then `scripts/corpus_eval.py`) was run against the committed baseline:

1. First labeller: the rule `rs.ring.ecdsa` in `crates/aegisq-discovery/src/ast/rust.rs` was commented out. The eval exited 1: train/rust recall fell from 0.7926 to 0.6590, exact matches from 172 to 143 and usage agreement from 166 to 137.
2. Second labeller, against the twelve-package baseline: the rule `jvm.cipher` in `crates/aegisq-discovery/src/source.rs` was commented out. The eval exited 1: train/java precision fell from 1.0000 to none (no findings), recall from 0.1176 to 0.0000, exact matches from 4 to 0 and usage agreement from 4 to 0.
3. Second labeller: an over-broad rule was added that reports RSA at every `cipher.init(`, `cipher.doFinal(` and `cipher.updateAAD(` call. The eval exited 1: train/java precision fell from 1.0000 to 0.2857 (10 false positives); recall was unchanged.

After each check the source was restored, the binary rebuilt and the gate passed again.

A rule whose findings another rule also produces may not move the numbers. Removing `rs.ring.agreement`, whose lines `rs.rustls.named_group` also reports, left the gate passing.

The xtask tests (`xtask/src/corpus_eval.rs`) repeat these checks on every run with a stub scanner that drops one detector or reports an extra finding.

## Measured baseline

The first `BASELINE.json` (aegisq 0.6.0-dev, the tree of workstreams 06-00 to 06-03):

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

Recall is low outside Rust because most of these labels are algorithm identifiers in tables and strings (`"RS256"`, `crypto.SHA256`, `JWSAlgorithm.ES256`), and the syntax-aware rules match calls rather than names inside strings. The gate protects the numbers of the committed baseline from falling; they are not a target.

**Since 2026-12-25** (`BASELINE.json` as now committed, aegisq 1.1.0-dev at `98982a7`):

| split | language | labels | TP | FP | FN | precision | recall | exact name |
|---|---|---|---|---|---|---|---|---|
| train | go | 22 | 22 | 0 | 0 | 1.000 | 1.000 | 21 |
| train | java | 34 | 31 | 0 | 3 | 1.000 | 0.912 | 31 |
| train | javascript | 107 | 85 | 0 | 22 | 1.000 | 0.794 | 83 |
| train | python | 68 | 58 | 0 | 10 | 1.000 | 0.853 | 56 |
| train | rust | 217 | 213 | 0 | 4 | 1.000 | 0.982 | 213 |
| train | typescript | 11 | 7 | 2 | 4 | 0.778 | 0.636 | 7 |
| train | all | 459 | 416 | 2 | 43 | 0.995 | 0.906 | 411 |
| holdout | all | 44 | 5 | 0 | 39 | 1.000 | 0.114 | 5 |

The owner approved this baseline although two counts of exact names fell: Go 22 to 21 and JavaScript 84 to 83. Both labels say Ed25519 where the source says `EdDSA`, a name that also stands for Ed448, and AegisQ no longer reads it as Ed25519 alone. The labels are unchanged. The training figures are not independent accuracy: the rules were written with this split in view. Recall on the holdout split is still 0.114, an open problem.

**After W1-08d** (`AI_BASELINE.json` as now committed, aegisq 1.1.0-dev with `experimental-ai`, the tree of W1-08c plus the W1-08d crash fix):

| split | labels | TP | FP | FN | precision | recall |
|---|---|---|---|---|---|---|
| train (before and after W1-08d) | 67 | 42 | 2 | 25 | 0.955 | 0.627 |
| holdout before W1-08d (2 packages) | 24 | 18 | 0 | 6 | 1.000 | 0.750 |
| holdout after W1-08d (9 packages) | 118 | 85 | 6 | 33 | 0.934 | 0.720 |

The two older holdout packages still have no false positive. All six holdout false positives are in the new packages: a package keyword `"openai"` reported as an SDK, three `OpenAIConfig::new()` look-alikes in git-ai (a configuration value, not a client) reported as SDK constructions, and two string constants in langchain4j that hold environment variable names (`"OPENAI_API_KEY"`, `"AZURE_OPENAI_KEY"`) reported as credentials. The holdout misses include Gemini, Ollama, Cohere and Vertex client constructions, SDK constructions in Rust (`async_openai::Client::with_config`) and C# (`OllamaApiClient`), and model ids passed through variables or defaults. Rule changes that would address these are listed in the W1-08d handback; none was made on the holdout.

**After W1-08e** (the rule fixes for those cases, `AI_BASELINE.json` as now committed):

| split | labels | TP | FP | FN | precision | recall |
|---|---|---|---|---|---|---|
| train, earlier packages, before W1-08e | 67 | 42 | 2 | 25 | 0.955 | 0.627 |
| train, earlier packages, after W1-08e | 67 | 43 | 2 | 24 | 0.956 | 0.642 |
| train with the W1-08e fixtures, after | 95 | 71 | 2 | 24 | 0.973 | 0.747 |
| holdout before W1-08e | 118 | 85 | 6 | 33 | 0.934 | 0.720 |
| holdout after W1-08e | 118 | 102 | 0 | 16 | 1.000 | 0.864 |

The W1-08e build agent wrote the rules from the W1-08d description above and its own training fixtures (`ai-synthetic/callsites/`, below) only; it did not open the held-out sources, and it ran the gate's command for the holdout numbers without `--show-holdout`. One `grep` over the repository for `OpenAIConfig`, run after the rules were written and the holdout measured, printed two comment lines from holdout label files; nothing was changed after it. The six holdout false positives are gone; most of the remaining holdout misses are model identifiers and endpoints, not call sites. The training row gains one manifest true positive: a `package.json` whose keywords named a framework before its dependency entry.

**Known measurement effects.**

- The TypeScript rules report a jose-style option object at the line where the object literal starts. A label on the property line one or two lines below (`providers/bankid-no.ts:145`, `providers/line.ts:93`) is then counted as a miss and the finding as a false positive. Matching does not widen a label to the enclosing object.
- Findings outside the scoped files are not counted. pyjwt's own tests, for example, are not in scope.

## Corpus versions

| version | labels | results | status |
|---|---|---|---|
| 1 | `tests/corpus/labels/` and `holdout/` as of commit `021c7856dcd8` (`labels_sha256` `cf9504117dd9…` in the baseline) | [versions/v1/BASELINE.json](versions/v1/BASELINE.json) and [versions/v1/AI_BASELINE.json](versions/v1/AI_BASELINE.json), copies of the baselines at that commit; training split 414 of 459, precision 0.995; holdout 5 of 44 | current; its results are kept unchanged when version 2 replaces it |
| 2 | version 1 with the definition of direct and transitive uses applied to every package of this corpus, in every split | — | owner decision 2026-12-20; waiting for the independent labeller |

**Making version 2.** The owner arranges a labeller who has not written or reviewed detection rules (as for the independent corpus, [independent/LABELLING.md](independent/LABELLING.md)) and records their independence. The labeller reads the definition above and, in every scoped file of every package (training and holdout), adds the transitive uses and adjudicates the labels that already treat calls as uses. To find candidate calls, the labeller may run a build with the `experimental-helpers` feature and `cargo xtask corpus-eval --details --show-holdout`: findings noted "followed helper" are candidates, not answers, and calls deeper than one level have to be found by reading. Items to adjudicate first:

- authjs-core `lib/actions/callback/oauth/csrf-token.ts:35` and `:51`: `createHash(...)`, defined in `lib/utils/web.ts:100`, whose body is `crypto.subtle.digest("SHA-256", data)`; unlabelled in version 1.
- node-forge `lib/ssh.js:69`, `:75`, `:76`, `:99` (`_sha1(...)`) and rcgen `src/key_pair.rs:96`, `:232`, `:238`, `:258` (`ecdsa_from_pkcs8(...)`): labelled as uses in version 1.
- jose `dist/webapi/lib/jws_algorithms.js:63` (`Ed25519: eddsa()`) and `jwe_algorithms.js:66` to `:69` (`ecdh(...)`): the functions return WebCrypto descriptors; whether they are name tables or uses is the labeller's call, and `ecdh` chooses X25519 on a branch.

The labeller's commit is version 2: it changes only label files, regenerates `BASELINE.json` and `AI_BASELINE.json` with the default build, adds a row here, and leaves `versions/v1/` as it is. Labels the labeller adds or changes carry `class` (`direct`, `transitive`, `configuration` or `advertised`; `corpus-eval` then prints recall per class, as split totals only, ungated), and `cargo xtask corpus-v2-check --base START` checks the commit's shape. The full procedure, pins and the owner's acceptance checklist are in [docs/review/CORPUS_V2_HANDOFF.md](../../docs/review/CORPUS_V2_HANDOFF.md). Helper following (`experimental-helpers`) is enabled by default only after the version 2 corpus passes every gate with it, in a separate change.

## Human spot-check (pending)

A person still has to check a random sample of 50 labels against the pinned sources: whether each line names that algorithm, and whether the name and usage are right. The labels are agent-written and unverified until then. `docs/REVIEW_STATUS.md` lists the spot-check as pending; only the owner records it as done, and no agent marks a label as verified.

One way to draw the sample, after `cargo xtask corpus fetch`:

```sh
python3 -c 'import glob,random,tomllib; L=[(f,l) for f in sorted(glob.glob("tests/corpus/*/*.toml")) for l in tomllib.load(open(f,"rb"))["label"] if not l.get("optional")]; random.seed(6005); [print(f, l["file"], l["line"], l["algorithm"], l["usage"]) for f,l in random.sample(L,50)]'
```

`cargo xtask corpus path ID` prints the directory each label's `file` is relative to.

## AI corpus (experimental, UNREVIEWED)

A second, separate corpus measures `aegisq scan --ai` (experimental AI discovery, docs/design/aibom.md section 8). It does not change the cryptography corpus above, its labels or its baseline.

| File | What it is |
|---|---|
| `AI_MANIFEST.toml` | The pinned AI packages, in the same format as `MANIFEST.toml`. Ids start with `ai-`. |
| `labels/ai/<id>.toml`, `holdout/ai/<id>.toml` | Labels for the training and held-out packages. |
| `ai-synthetic/` and `labels/ai/synthetic-negatives.toml` | Synthetic negatives and, under `ai-synthetic/callsites/`, the call-site training fixtures of W1-08e, kept in this repository (nothing to fetch). |
| `AI_BASELINE.json` | Precision, recall and provider agreement for each split, by kind and by language, with the SHA-256 of the manifest, labels and synthetic files. Aggregates only; held-out packages appear only in the holdout totals. |

```sh
cargo xtask corpus --manifest tests/corpus/AI_MANIFEST.toml fetch
cargo build --release -p aegisq-cli --features experimental-ai
cargo xtask corpus-eval-ai             # compare with AI_BASELINE.json
cargo xtask corpus-eval-ai --details   # misses, false positives, provider disagreements (training split)
```

The gate works like the one above. It exits 1 on any fall in precision, recall or provider agreement for a split and kind or language, or when the manifest, labels or synthetic files changed since the baseline. It exits 2 when a package is not fetched or the scanner fails, including a build without `experimental-ai`. It never gates on an absolute threshold. The xtask tests test it offline in the lint job; the `corpus` CI job and `scripts/verify.sh --full` run it. It never prints a credential value: an asset is shown by kind, provider, path and line.

### The AI packages

| id | Language | Split | Package | Files in scope | Required labels | Optional labels |
|---|---|---|---|---|---|---|
| ai-async-openai | rust | train | crates.io async-openai 0.43.0 (OpenAI SDK) | 3 | 2 | 1 |
| ai-rig-core | rust | train | crates.io rig-core 0.47.2 (agent framework with OpenAI, Anthropic and other providers) | 4 | 28 | 1 |
| ai-go-openai | go | train | Go module github.com/sashabaranov/go-openai v1.44.0 | 3 | 7 | 0 |
| ai-github-mcp-server | go | train | Go module github.com/github/github-mcp-server v1.14.0 (MCP client configuration files) | 4 | 2 | 0 |
| ai-langchain-anthropic | python | train | PyPI langchain-anthropic 1.9.0 (sdist) | 3 | 10 | 20 |
| ai-langchain-openai | python | train | PyPI langchain-openai 1.8.8 (sdist) | 2 | 6 | 8 |
| ai-langchain-chroma | python | train | PyPI langchain-chroma 1.2.0 (sdist; RAG vector store over Chroma) | 2 | 6 | 25 |
| ai-langchain-openai-js | javascript | train | npm @langchain/openai 1.8.7 | 3 | 6 | 7 |
| ai-anthropic-sdk-go | go | holdout | Go module github.com/anthropics/anthropic-sdk-go v1.84.0 | 4 | 7 | 0 |
| ai-langchain-anthropic-js | javascript | holdout | npm @langchain/anthropic 1.6.8 | 2 | 17 | 2 |
| ai-mem0 | python | holdout | PyPI mem0ai 2.2.1 (sdist; memory layer constructing many provider clients) | 9 | 24 | 18 |
| ai-mods | go | holdout | Go module github.com/charmbracelet/mods v1.8.1 (CLI application) | 5 | 6 | 13 |
| ai-ask-ai-js | javascript | holdout | npm @entergreat/ask-ai 1.1.0 (application wrapper over four providers) | 6 | 21 | 4 |
| ai-djangocfg-llm | typescript | holdout | npm @djangocfg/llm 2.1.216 | 4 | 7 | 7 |
| ai-git-ai | rust | holdout | crates.io git-ai 1.2.1 (CLI application) | 2 | 17 | 15 |
| ai-langchain4j-openai-official | java | holdout | Maven dev.langchain4j:langchain4j-open-ai-official 1.24.1-beta34 (sources jar) | 3 | 4 | 28 |
| ai-dotnet-ai-chat-template | csharp | holdout | NuGet Microsoft.Extensions.AI.Templates 11.1.0-preview.3.26607.12 (AI chat web app template) | 2 | 15 | 23 |
| synthetic-negatives | (several) | train | `tests/corpus/ai-synthetic/` (negatives; `callsites/` fixtures) | 14 | 28 | 4 |

Nine of the seventeen packages (53%) are held out. `AI_MANIFEST.toml` declares `holdout_fraction = 0.5`, which `cargo xtask corpus check` then enforces instead of the default fifth (a manifest may declare from 0.2 to 0.6). The AI holdout was enlarged on purpose by W1-08d so that call-site detection is measured on code no rule author has read; the cryptography corpus keeps the default.

The corpus covers:

- OpenAI and Anthropic usage in Rust, Go, Python and JavaScript;
- two agent frameworks (rig, LangChain);
- a vector database client (Chroma);
- two MCP client configuration files.

Every archive was checked against its registry's published checksum before it was pinned: the crates.io checksum, the PyPI SHA-256, the npm `integrity`, the `h1:` dirhash in the Go checksum database, the Maven Central `.sha1` or the NuGet catalog `packageHash` (SHA-512). `commit` is recorded where the registry names one. No pinned file holds a credential value; if one ever did, its label would record only the location and kind.

**Coverage gap.** The training packages are libraries and SDKs. W1-08d added application-style packages to the holdout split (CLI tools, an application wrapper, a memory layer and a web app template), including the first C# and Java packages. They were still taken from registries: GitHub and GitLab source archives were not reachable. The Maven sources jar was downloaded from Google's Maven Central mirror, because repo1 rate-limited the session; the manifest keeps the canonical repo1 URL and the archive matched Maven Central's published SHA-1.

### AI labelling method

**The labeller session.** The labels were written on 2026-12-08 by the build agent of workstream W1-03 (the AI policy gate and inventory feed), inside the orchestrating session `session_017bdPs5UiA5hJcEd9jRQ6R4`. That agent:

- wrote no AI detection rules;
- did not open the AI rule tables (`crates/aegisq-discovery/src/ai/`) while choosing files or labelling, and knew the seven kinds only from docs/design/aibom.md section 2;
- chose the files and wrote every label in all eleven label files before it ran the scanner on any of them;
- changed no label after the scan.

**Scope.** For each package, the labeller chose the manifest, where it names AI packages, and a few source files dense in AI references: provider base URLs, client construction, model identifiers and MCP configuration. Some files are negative controls:

- `async-openai/src/lib.rs` names hosts, models and an `sk-...` example only in doc comments;
- `github-mcp-server/server.json` is an MCP registry description, not a client configuration.

**What is labelled.** One label per asset per site, with `kind` and, where the code names it, `provider`:

- `ai-sdk`, `agent-framework`, `vector-db`: each manifest dependency entry that names an AI SDK, an agent framework or a vector database client (test and peer dependencies included), and each construction of an SDK or vector database client in code (`anthropic.Anthropic(`, `new OpenAI(`, `chromadb.HttpClient(`);
- `ai-endpoint`: each string literal whose host is the API host of an AI model service. This includes a host built in a template or format string (`<instance>.openai.azure.com`, `bedrock-runtime.<region>.amazonaws.com`) and the Ollama default `localhost:11434`;
- `ai-model`: each string literal that is a model identifier, or a model-name prefix used to select models;
- `mcp-server`: each server entry in an MCP client configuration, as a line range over the entry;
- `ai-credential`: none of the pinned packages holds one.

**Not labelled**, so an asset reported there is a false positive:

- comments, doc comments and docstrings;
- message strings;
- package keywords and header names;
- documentation and gateway URLs;
- names of environment variables read from the environment.

**Optional labels** absorb a matching asset without credit or penalty:

- imports and other references to an already labelled SDK or framework;
- uv source overrides and test-harness packages (`langchain-tests`, `@langchain/tsconfig`);
- a local server address that names no provider (llama.cpp on `localhost:8080`);
- placeholder keys, which the scanner reports at low confidence by design.

For the three Python packages, a script added an optional label to every line whose code references the SDK, framework or vector database module by name and is not already labelled. It used Python's tokenizer, so strings and comments do not count. These labels are noted `reference (mechanical)`. The script ran before any scan.

**Synthetic negatives.** `ai-synthetic/` holds:

- hashes, a UUID and a base64 blob;
- documentation and gateway URLs;
- provider hosts in comments and docstrings;
- model names in prose and messages;
- an empty key variable and look-alike `sk-` prefixes;
- a JSON file with a `servers` key that is not MCP configuration;
- placeholder keys (optional labels).

**Call-site training fixtures (W1-08e).** `ai-synthetic/callsites/` holds one small file per case of the W1-08d holdout report, written by the W1-08e build agent from that report's description, not from the held-out sources: a `package.json` whose `keywords` name two SDKs before their dependency entries; Rust async-openai configuration values next to `Client::new()` and `Client::with_config(..)`, with `reqwest::Client::new()` and an `ollama-rs` client; Java and Python constants that hold environment variable names; and Gemini, Vertex AI, Ollama and Cohere client constructions in Python, Go, TypeScript, Java and C#, each file with a comment or string that names a constructor. Every construction and dependency is a required label (28); the configuration values, constants, comments, strings and look-alikes are unlabelled, so a finding there is a false positive. Each fixture failed before the rule change (the build before W1-08e gave 6 false positives and 27 misses on them) and passes after it.

### Held-out call-site labels (W1-08d, agent-written, not yet spot-checked)

The seven holdout label files added by workstream W1-08d (`holdout/ai/ai-mem0.toml`, `ai-mods`, `ai-ask-ai-js`, `ai-djangocfg-llm`, `ai-git-ai`, `ai-langchain4j-openai-official`, `ai-dotnet-ai-chat-template`) were written by a build agent, on 2026-12-09, inside the orchestrating session `session_017bdPs5UiA5hJcEd9jRQ6R4`. Each file says so in its header. The labelling agent:

- did not read `crates/aegisq-discovery/src/ai/callsite.rs`, the AI rule tables or the training labels (`labels/ai/`);
- followed the labelling method above, and wrote every label before it ran the scanner on any of the seven packages;
- changed no label after the scan.

After labelling, the first scan panicked on `mem0/memory/utils.py` (see below). To fix that, the agent read only the helper functions near `assigned_key` in `ai/endpoint.rs`, not its host or model tables.

The seven files hold 94 required labels, including 37 call sites (constructions of an SDK or vector database client in code): 12 in Python, 4 in Go, 4 in JavaScript, 3 in TypeScript, 7 in Rust, 2 in Java and 5 in C#. Each file lists its negative controls as comments; a hit on one is a false positive:

- wrapper constructions that build the package's own class, not an SDK client (mem0 config classes, `new PROVIDERS[...]` in ask-ai, the factories in djangocfg `client.ts`, `create_openai_config` in git-ai, `setupSyncClient` in langchain4j);
- look-alikes (`reqwest::ClientBuilder`, `OpenAIConfig::new()`);
- comments and docstrings that name hosts or constructors, package keywords, and Azure token scope URLs.

Router and gateway hosts (OpenRouter, sdkrouter), Azure host suffixes, placeholder keys, imports, .NET Aspire registrations and builder `.build()` calls are optional.

**Owner spot-check.** These labels are agent-written. A person should check them against the pinned sources before the holdout numbers are relied on; `docs/REVIEW_STATUS.md` remains the record of that.

**A crash found by the new holdout.** `scan --ai` panicked on a Python dictionary key `"…"` (a multi-byte character just before `": "`), because the key scan sliced a string inside a UTF-8 character. W1-08d fixed the slice and added a regression test; no rule changed.

### How AI assets are matched

- An asset matches a label when its kind is the label's kind and its line is within the label's lines. A further asset of a matched label is a duplicate.
- **Precision** is TP / (TP + FP). **Recall** is TP / required labels.
- **Provider agreement** counts the true positives whose provider equals the label's (letters and digits compared, case ignored), out of those whose label names a provider.
- Rows are by kind and by language. Manifests and configuration files count as the language `config`.

### Measured AI baseline

`AI_BASELINE.json` as committed (aegisq 1.1.0-dev with `experimental-ai`, the tree of W1-01 and W1-03):

| split | kind | labels | TP | FP | FN | precision | recall | provider agreement |
|---|---|---|---|---|---|---|---|---|
| train | ai-endpoint | 26 | 18 | 2 | 8 | 0.900 | 0.692 | 18 of 18 |
| train | ai-model | 18 | 6 | 1 | 12 | 0.857 | 0.333 | - |
| train | ai-sdk | 8 | 3 | 0 | 5 | 1.000 | 0.375 | 3 of 3 |
| train | agent-framework | 8 | 4 | 0 | 4 | 1.000 | 0.500 | 0 of 4 |
| train | vector-db | 5 | 1 | 0 | 4 | 1.000 | 0.200 | 1 of 1 |
| train | mcp-server | 2 | 1 | 0 | 1 | 1.000 | 0.500 | - |
| train | ai-credential | 0 | 0 | 1 | 0 | 0.000 | - | - |
| train | all | 67 | 33 | 4 | 34 | 0.892 | 0.493 | 22 of 26 |
| holdout | all | 24 | 18 | 0 | 6 | 1.000 | 0.750 | 3 of 5 |

What the first run shows (no label was changed after it):

- Client constructions in code are not reported. Wave 1 reads manifests, not call sites; call-site rules are workstream AI-06.
- Hosts outside the exact-host table, and hosts built in templates, are missed.
- The Gemini extension's server entry, which uses `httpUrl`, is missed.
- Framework dependencies carry no provider.
- False positives: a docstring that names `api.anthropic.com` (reported as an endpoint), a docstring `export OPENAI_API_KEY="your-api-key"` (reported as a credential), a header name starting `mistral-` (reported as a model) and the synthetic negatives' module docstring that names `api.openai.com` (reported as an endpoint).

These are the numbers the gate protects from falling; they are not a target.

### The AI gate fails when a rule is removed

The local check the plan asks for was run once:

1. The exact-host rule for `api.anthropic.com` in `crates/aegisq-discovery/src/ai/endpoint.rs` was commented out.
2. The release binary was rebuilt with `experimental-ai`, and the gate (then `scripts/corpus_eval_ai.py`) was run against the committed baseline.
3. The eval exited 1. train/ai-endpoint recall fell from 0.6923 to 0.5000 and its provider agreement from 18 to 13; holdout/ai-endpoint recall fell from 0.4286 to 0.1429; train/python recall fell from 0.3846 to 0.1538; the train/rust and train/go rows fell too.
4. After the source was restored and the binary rebuilt, the gate passed again.

The xtask tests repeat this check on every run, with a stub scanner that drops one detector or over-matches.

### AI spot-check (pending)

A person still has to check a random sample of 50 required AI labels against the pinned sources: that each line holds that kind of asset, with the right provider. `docs/REVIEW_STATUS.md` lists the spot-check as pending; only the owner records it as done.

One way to draw the sample, after fetching:

```sh
python3 -c 'import glob,random,tomllib; L=[(f,l) for f in sorted(glob.glob("tests/corpus/*/ai/*.toml")) for l in tomllib.load(open(f,"rb")).get("label",[]) if not l.get("optional")]; random.seed(1003); [print(f, l["file"], l["line"], l["kind"], l.get("provider","-")) for f,l in random.sample(L,50)]'
```

`cargo xtask corpus --manifest tests/corpus/AI_MANIFEST.toml path ID` prints the directory each label's `file` is relative to.
