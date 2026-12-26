# Semantic discovery and bounded analysis: specification

Status: **proposal**, written by the implementing agent on 2026-12-20 (directive of 2026-12-20, deliverable 2). Not reviewed by anyone independent. Each section says what is **implemented** (in code on `dev/2.x`, with tests), what is **proposed** (not built) and what is **open** (needs a decision). Nothing here is a security guarantee, and nothing here changes a review gate.

Related: [COMPLETENESS_MATRIX.md](COMPLETENESS_MATRIX.md) (what a scan does when it cannot analyse something), [DISCOVERY_ACCURACY_REPORT.md](DISCOVERY_ACCURACY_REPORT.md) (measured accuracy), [tests/corpus/README.md](../tests/corpus/README.md) (labelling rules, including direct and transitive uses).

## 1. What discovery claims, and what it does not

AegisQ reports **evidence**: a place in the scanned material where an algorithm is named, invoked, configured or selected. Three statements bound every report:

1. **A finding is a claim about its location only.** "RSA-1024 at `a.py:3`" says that the line, read by the rule named in the finding, names or invokes RSA with a 1024-bit key. It does not say the code runs, is reachable, or is the only use.
2. **No report claims absence.** Zero findings, a complete scan and a passing gate mean that the rules matched nothing in what was analysed, within the bounds of section 4. They never mean that the scanned material uses no vulnerable cryptography ("Never equate zero findings with security").
3. **`complete-for-declared-scope` is about coverage, not detection.** It means every file inside the declared scope was read and analysed, not that every use of cryptography in them was recognised.

Non-goals: whole-program or inter-procedural data flow, reachability, execution, and any judgement about a construction's security beyond the classification table (G-CRYPTO).

## 2. Evidence classes

The directive asks discovery to distinguish five kinds of evidence. The table gives each a definition, what produces it today and how it is reported.

| Class | Definition | Produced today by | Reported as | State |
|---|---|---|---|---|
| **Direct use** | The code at this location names or invokes an algorithm itself: a library call with its algorithm (`hashlib.md5(`), a constructor or constant (`signature::ED25519`), an algorithm identifier in a typed context (`"RS256"` as a whole literal, `JWSAlgorithm.PS256`), a key size passed directly or through a constant resolved in the same file. | Line rules (`source.rs`, `source/vocab.rs`, grammar rule tables), syntax analysis (multi-line calls, constants, option bags), imported-name qualification (`source/imports.rs`), one-level wrappers whose parameter decides the size (`ast/wrappers.rs`). | Finding, `asset_type: algorithm`. | implemented |
| **Transitive use** | A call of a function, defined in the scanned code, whose body performs one algorithm whatever the caller passes, so every call performs it. Definition: tests/corpus/README.md, "Direct and transitive uses" (owner decision 2026-12-20). | Helper following, one level, same file and imported names across files (`source/helpers.rs`). | Finding at the call, Medium confidence at most, with a note naming the helper. | implemented behind the non-default `experimental-helpers` feature; default only after corpus v2 passes every gate |
| **Configuration** | A setting that enables or orders algorithms for a protocol or service: an `sshd_config` `KexAlgorithms` line, nginx `ssl_ecdh_curve`, an `openssl.cnf` group list, a KMS key spec, a Terraform key resource. Configuration says what may be negotiated or created, not what is. | `protocols.rs`, `kms/`, Terraform rules. | Finding, `asset_type: protocol` or `algorithm`, with the setting as evidence. | implemented, not labelled as a class |
| **Advertised capability** | A statement that an algorithm is available, without using it at this location: a dependency on a cryptographic library, a list of supported algorithms, a registry or name table (`resolveAlgorithm`), an enum of algorithm names. | `deps.rs` (library findings, informational); vocabulary rules match some name tables. | Library findings (`asset_type: library`). Name tables are findings like direct uses, which they are not. | partly implemented; not distinguished from direct use |
| **Unresolved dynamic selection** | A call that uses some algorithm chosen at run time from a value the scan did not resolve (`hashlib.new(name)`, `Cipher.getInstance(alg)`). The algorithm is unknown, never safe. | `source/dynamic.rs`, a fixed list of selection APIs (COMPLETENESS_MATRIX C16). | Uncertainty record in `coverage.uncertainties` and `coverage.runtime_selections`. Not a finding, not a coverage failure. | implemented 2026-12-20 for the listed APIs |

Key material, certificates and binary artefacts are evidence of another kind (the material exists) and stay outside these five classes.

### 2.1 Proposed: an `evidence_class` on every finding

**Proposed** (not built). Each finding gets an additive field `evidence_class`: `direct`, `transitive`, `configuration` or `advertised`. Dynamic selections stay uncertainty records, not findings. The class comes from the detector: every rule, rule table and module declares its class, and a test checks that no detector is without one.

- **Phase 1, descriptive only.** The class is reported in JSON, CBOM (`aegisq:evidenceClass`), SARIF properties, text and Markdown. Priority, score, status and every gate are unchanged. The classification snapshot (G-CRYPTO) is unchanged, because the class describes where evidence came from, not how an algorithm is classified.
- **Phase 2, if wanted.** Any use of the class in assessment, such as ranking advertised capability below direct use, changes policy evaluation and is G-CRYPTO and G-SEC review work. Not proposed for now.
- **Separating name tables.** Moving name tables and supported-algorithm lists from direct use to advertised capability changes which findings count as direct, so it changes measured accuracy. It must be decided against corpus v2 labels, which an independent labeller writes; this session does not edit labels.

### 2.2 How the classes count in the corpus

Today the corpus measures recall and precision of findings against labels, and the labels mix direct uses, transitive uses (inconsistently, under v1) and lists of supported algorithms. **Proposed** for corpus v2, subject to the independent labeller's acceptance:

- each required label carries its class, so recall is reported per class as well as overall;
- runtime selections get labels of their own and a separate precision and recall, so that their FP rate is measured independently of the implementer's reading (today it is only the implementer's reading: 26 training records in nimbus-jose-jwt and jose, all judged real);
- a held-out set keeps every class, so no class's figure is training-only.

The 11.4% held-out recall (5 of 44) is an open research problem. Per-class figures are a diagnostic, not a way around it.

## 3. Gate semantics

**Implemented.** The exit-status gate (`--fail-on`, `--fail-on-incomplete`, `--allow-incomplete`) counts findings at or above a threshold and coverage failures. Uncertainty records are listed beside the gate's outcome ("passed for the declared scope; N runtime-selected algorithms were not evaluated") and never trip it.

**Open: a strict mode for uncertainty.** On 2026-12-20 the owner deferred to this specification whether a gate should fail on unresolved runtime selections. The options:

| Option | Effect | Cost |
|---|---|---|
| A. No strict mode (today) | Records are visible in every format; the exit status ignores them. | A pipeline that reads only the exit status does not see them (THREAT_MODEL T46 residual). |
| B. Opt-in flag (`--fail-on-uncertain`) | Exit 1 when any record exists. | Needs a way to accept a reviewed selection (an `aegisq:ignore`-style marker with a reason, recorded as suppressed), or teams with algorithm-agile libraries cannot use it. |
| C. Records count toward `--fail-on` at a fixed priority | Unknown algorithms block like High findings. | Changes the meaning of `--fail-on` for existing users (a behaviour change under docs/STABILITY.md) and the priority of something unclassified, which is G-CRYPTO territory. |

Recommendation: B, after corpus v2 measures the records' precision independently, with suppression that requires a reason and is reported. C is not recommended. Until then, A stands.

## 4. Bounded analysis

Every analysis AegisQ runs is bounded, so that a hostile or huge input cannot exhaust time or memory. A bound that is hit means something was not analysed. **Rule:** hitting a bound must leave a trace in the report, as a coverage failure (inside the declared scope, not analysed) or an uncertainty record (analysed, not resolved), never nothing. The table lists every bound found in the discovery crate and what hitting it does today.

| Bound | Value | When hit | State |
|---|---|---|---|
| File size | 2 MiB (`ScanOptions::max_file_bytes`) | File not read; coverage failure `too-large`. A file that begins like an artefact is read further, but not scanned as text over this size if it turns out to be none. | traced |
| Text given to a parser | 2 MiB (`ast::MAX_SOURCE`), checked on the text itself, after decoding | Line rules only; coverage failure `syntax-fallback`. | traced |
| Parse budget | 750 ms per file (`ast::PARSE_BUDGET`) | Line rules only; coverage failure `syntax-fallback`. | traced |
| Rendered text per file | 256 KiB and four times the size of the file (`ast::MAX_RENDERED`) | Line rules only; coverage failure `syntax-fallback`. | traced |
| Physical line length | 2000 bytes (`source::MAX_LINE`) | Before DA-8 the line was skipped by every rule and nothing was counted: a 3257-byte minified line holding `crypto.createHash("md5")` gave 0 findings and `complete: true` (probe, 2026-12-20). Since DA-8 the line is matched in overlapping windows (400 bytes), by the line rules and the runtime-selection patterns; one finding per algorithm per line. Residual: imported names are not qualified on long lines; a match longer than the overlap across a window edge is missed; helper following still skips long lines (experimental). | traced (DA-8, fixed 2026-12-20; matrix C27) |
| Rendered call length | 2000 bytes (`ast::MAX_CALL_TEXT`) | The call is matched by its first 2000 bytes (before 2026-12-24 it was dropped); what stands after them in the same call is not seen, though its physical lines are still matched one at a time. | silent (partial) |
| Call wrapped at the dot, read by the line rules | 16 lines, 2000 bytes for a name; a call that is open there is read for as much again (`source/lexical.rs`) | Reading starts again at the last line, so where a call starts in a long bracket does not matter. A call whose own arguments are longer is missed where syntax analysis does not apply either. | silent (partial) |
| Constant resolution | Same file, flow-insensitive; a name bound twice in any way the language has (assignment, parameter, loop, pattern, import, exception, `del`) is never resolved. | The call is matched with the identifier, not the value. For the selection APIs of section 2 this is now a runtime-selection record; an RSA key generation call whose size is not a plain number gives RSA of unknown size; for other calls (a curve through a variable) nothing is reported. | partly traced (C16, C17) |
| Wrapper depth | One level, no limit on their number but the parse budget (`ast/wrappers.rs`) | Deeper wrappers are not followed; nothing reported. | silent, documented (C18) |
| Helper depth and caps | One level; at most 4 algorithms per helper, 1024 helpers, 16 definitions per name, 4096 cross-file calls per file (`source/helpers.rs`) | Not followed; nothing reported. Experimental feature only. | silent, documented (C18) |
| Archive and image limits | `binary::Limits`: entries, decompressed bytes, compression ratio, nesting depth, text-member size, artefact size | Coverage failure `artefact-content`, counted past the warning cap (DA-6). | traced |
| Text of imported names | 256 KiB and twice the file, and a cap on the number of names (`source/imports.rs`) | The file is a coverage failure, with a warning. | traced |
| Imports table | Per file; relative, wildcard and `self`/`super` imports not resolved | A bare call of such a name is not qualified, so module-qualified rules miss it; nothing reported. | silent, documented |

The silent bounds that can still hide a direct use in the default build are what stands after the first 2000 bytes of a call and unresolved constants outside the selection APIs. DA-8, which hid every use on a line over 2000 bytes, was found while writing this section and fixed the same day in `source.rs` (not a gated path): on the training corpus it added 14 findings, all real uses in node-forge's minified `dist/` bundles, outside the scored paths, so corpus figures are unchanged. Worst case measured: a 2 MB single-line file took 0.92 s against 0.89 s before.

## 5. Determinism and limits on the analysis itself

- Output is deterministic for a given input and build (reproducible goldens, `crates/aegisq-cli/tests/reproducible.rs`).
- Tree-sitter's runtime and grammars are C. Parsing is bounded by size and time, and turned off by `--no-syntax` or a build without the `ast` feature. When it is off, comments and strings are guessed line by line, and runtime selections use a quote-state guess.
- Rules are regular expressions over text, with linear-time matching (the `regex` crate), so no input can cause catastrophic backtracking.

## 6. Plan

| Step | Work | Gate |
|---|---|---|
| S1 | DA-8: long lines matched in windows (**done 2026-12-20**) | none (`source.rs`); corpus gate: no regression |
| S2 | `evidence_class` on findings, descriptive only (2.1, phase 1); additive schema change | G-SEC review debt if `ast/*` rule tables change; no G-CRYPTO |
| S3 | Runtime-selection patterns for Go and Rust; selection APIs found by the independent labeller added with their own tests | none (`source/dynamic.rs`) |
| S4 | Corpus v2 labels per class, including runtime selections, by an independent labeller | owner and labeller; this session writes no labels |
| S5 | Decide the strict gate (section 3) on corpus v2's measured record precision | owner decision |
| S6 | Name tables and supported-algorithm lists as advertised capability | decided against corpus v2; changes measured accuracy |

## 7. Open questions for the owner

1. Section 3: which strict-gate option, and when (recommended: B after S4).
2. Section 2.1: whether name tables and supported-algorithm lists should leave direct use (S6), which lowers what counts as a direct finding.
3. Section 4: whether a bound that silently drops evidence in the default build is a release blocker for 1.x. Recommended: yes (DA-8 was one, now fixed; the text after the first 2000 bytes of a call is the remaining one), no for the experimental helper caps.
