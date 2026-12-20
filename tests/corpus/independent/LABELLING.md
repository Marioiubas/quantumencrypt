# Labelling the independent corpus

Status: **proposed, agent-written, unreviewed. No label exists yet.**

The accuracy targets in [docs/AEGISQ_TRUST_MASTER_ROADMAP.md](../../../docs/AEGISQ_TRUST_MASTER_ROADMAP.md) (P1) count only on a held-out set **labelled independently**. Every label in `tests/corpus/` so far was written by agent sessions of the same orchestrating session that wrote the detection rules, so none of them meets that condition (docs/DISCOVERY_ACCURACY_REPORT.md, section 6). This directory is where independent labels go. This file says who may write them and how.

An AI agent cannot write these labels, and neither can a session that writes or reviews rules. An agent may maintain the tooling and pin packages, as was done here, but it never writes a label file in this directory, and it never records that a labeller was independent.

## Who labels

The labeller is a person who:

- has not written, edited or reviewed AegisQ's detection rules (`crates/aegisq-discovery/src/source.rs`, `source/vocab.rs`, `ast/`, and the rule tables of the other discovery modules);
- has not seen AegisQ's findings on these packages, and does not run `aegisq` on them or ask anyone for its output until every label in this directory is committed;
- may read the canonical algorithm names in the `## Algorithms` table of `crates/aegisq-core/tests/snapshots/classification.txt`, the existing label files in `tests/corpus/labels/` as examples of the format, and the labelling rules in [../README.md](../README.md) ("Labelling method").

The owner records who labelled, when, the SHA-256 of each label file and the labeller's statement that the conditions above held. That record goes in `docs/reviews/LEDGER.toml`, which only the owner writes. Until it exists, the independent corpus's figures are reported as "independence not recorded" and no P1 target is claimed from them.

## The packages and splits

`MANIFEST.toml` pins the packages. Each split was fixed before any label existed, by a rule stated in the manifest header:

| id | Language | Split | Label file |
|---|---|---|---|
| minisign | c | holdout | `holdout/minisign.toml` |
| libssh2 | c | calibration | `calibration/libssh2.toml` |

- **Development** (`split = "train"`, `labels/`): rule writers may see every miss and false positive. There is no development package yet.
- **Calibration** (`calibration/`): for choosing thresholds and confidence levels. Only its aggregate figures are shown to rule writers.
- **Holdout** (`holdout/`): never used for tuning. Only its aggregate figures are shown, and only after a change is final.

Two packages are not enough for any interval worth reporting. The roadmap asks for more packages in each split, C# first (see "Adding a package").

## Steps

1. Fetch the packages: `cargo xtask corpus --manifest tests/corpus/independent/MANIFEST.toml fetch`. Each archive is checked against its pinned SHA-256 before anything is extracted.
2. For each package, choose the files to label by reading the package, not by running AegisQ, and write them in `files`. Prefer files that select, configure or call cryptography; say in a comment at the top of the label file how you chose them.
3. Read each chosen file in full and label it by the rules in [../README.md](../README.md) ("What is labelled", "Not labelled", "Direct and transitive uses", "Required and optional labels"): calls of the package's own functions whose body fixes an algorithm are labelled as transitive uses. Use only names from the classification snapshot's `## Algorithms` table; when the code does not fix a parameter (an RSA key size, a curve), use the name without it (`RSA`, `ECDSA`).
4. Commit every label file before anyone runs AegisQ on these packages.
5. Then run `cargo xtask corpus-eval --manifest tests/corpus/independent/MANIFEST.toml --baseline tests/corpus/independent/BASELINE.json --update-baseline` and commit `BASELINE.json`. After the scan, change a label only to fix an objective error (a wrong line, a name not in the table, a file that does not exist), and list each such change in the commit message.
6. The owner adds the ledger record above, and decides whether this corpus joins the CI gate.

## Adding a package

Follow the header of [../MANIFEST.toml](../MANIFEST.toml): a source archive pinned by the SHA-256 that its registry or distribution publishes, a permissive licence, and no links or special files (the fetcher refuses them). Decide the package's split before anyone labels it.

C# is still missing. NuGet packages ship compiled assemblies, not source, and GitHub source archives cannot be reached from the agent sessions. Someone with access can pin a GitHub release archive by its SHA-256 and check it with `corpus fetch --mirror DIR`.
