# Policy as code: `aegisq policy check`

`aegisq policy check` evaluates an organisation's own rules, written as data in a TOML file, against an AegisQ JSON report or a CycloneDX 1.6 CBOM. It answers questions such as "do we still use RSA key transport in the archive after our 2027-06-30 deadline?" with a list of violations, upcoming deadlines, waivers and suppressions, and an exit code a CI pipeline can gate on.

```sh
aegisq scan . --json scan.json
aegisq policy check --policy rules.toml scan.json --as-of 2027-07-01
```

The rules are the organisation's. AegisQ evaluates them as written and ships no rules of its own except one built-in invariant (private keys, below). A passing check covers what the scan found; it says nothing about cryptography the scan could not see, and it is not a legal or regulatory assessment. Example timeline packs ([below](#example-timeline-packs)) are mappings to verify against their sources, never defaults.

## Command

```
aegisq policy check --policy RULES.toml REPORT.json
    [--as-of YYYY-MM-DD] [--fail-on SEVERITY] [--allow-incomplete]
    [--policy-sha256 HEX] [--trust-scanned-scopes]
    [--format text|json|sarif|markdown] [--output FILE]
```

| Option | Meaning |
|---|---|
| `REPORT.json` | A native JSON report from `aegisq scan --json` or `aegisq probe --json`, of any release (reports without `schema_version` are read as schema 1; another major version is refused). At most 256 MiB. Or a CycloneDX 1.6 CBOM (at most 32 MiB), told apart by content: AegisQ's own CBOMs give the same findings, and so the same result, as the JSON of the same scan; other tools' CBOMs are read best effort (classified by AegisQ, default assumptions, usage unknown), with a note on stderr. A private-key component in any CBOM is a private-key finding. |
| `--policy` | The rule file (required). At most 1 MiB. |
| `--as-of` | The date deadlines are evaluated on. Defaults to today (UTC). Every output states it. |
| `--fail-on` | Exit 1 only for violations at or above this severity (`critical`, `high`, `medium`, `low`, `info`). Without it, any violation exits 1. An incomplete scan exits 1 either way (next row). |
| `--allow-incomplete` | Do not exit 1 only because the report is from an incomplete scan. For advisory runs: the result stays *inconclusive*, and `passed` stays `false`. |
| `--policy-sha256` | The expected SHA-256 of the rule file (64 hex digits, either case). On a mismatch, AegisQ exits 2 before it reads the report or evaluates anything. |
| `--trust-scanned-scopes` | With `--policy-sha256`, also evaluate rules that use `scope` when the scopes come from an `aegisq.toml` in the scanned tree, or when the report does not say where they come from ([below](#scopes-and-the-scanned-tree)). |
| `--format`, `--output` | Text (default), JSON, SARIF 2.1.0 or Markdown; to stdout or a file (created 0600, never through a symbolic link). |

Every output names the rule file's SHA-256, so a reader can tell exactly which rules were evaluated. Pin it in CI with `--policy-sha256` so a pull request cannot loosen the rules it is checked against. The pin covers the rule file only, not the scopes a rule selects by; see [Scopes and the scanned tree](#scopes-and-the-scanned-tree).

Exit codes: **0** no violation at or above `--fail-on` in the report of a complete scan; **1** at least one, or an incomplete scan; **2** a usage error, an unreadable or invalid rule file or report, a `--policy-sha256` mismatch, a pinned rule file with scopes from the scanned tree or of unknown origin, a pinned rule file with a `scope` that the scan did not have, or rules that take too long to match or match too often to hold the result.

### Incomplete scans

A report says under `coverage` whether its scan analysed everything in its declared scope. What an incomplete scan did not look at is not in the report, so a check of it cannot pass: the result is `INCONCLUSIVE` (or `FAILED`, if there are violations too), `passed` is `false`, and the exit status is 1 unless `--allow-incomplete` is given. Every format gives the reasons. This is the rule `scan --fail-on` follows; [MIGRATING.md](MIGRATING.md#110-diff---fail-on-new-and-policy-check-also-fail-on-an-incomplete-scan) says what to do about it.

The report's words have to agree. A report that calls its scan complete and at the same time gives an evidence status other than `complete-for-declared-scope`, or lists failures, is read as incomplete, and one whose summary counts other numbers of findings than it lists gets a warning.

A scan can be complete and still have been told to leave something out. The check then warns with the number of `--exclude` patterns, and when the scan used line rules only (`--no-syntax`).

### Age and subject

A check does not know which report it should have been given. `--max-age DAYS` refuses (exit 2) a report older than that on the `--as-of` date, or today, and `--subject NAME` refuses one of another subject. Without them the text and Markdown output say that this was not checked. Both are what the report says of itself: they stop mistakes, not forgery.

A report that does not say (written before AegisQ 1.1 or by another tool) is evaluated as before. Nobody can tell from it whether the scan was complete, so every format carries a warning that says so, and the check may pass all the same.

### Scopes and the scanned tree

A rule's `scope` selects findings by the scope name that an `aegisq.toml` gave their path during the scan. Without `--config`, `scan` reads that file from the scanned tree. Whoever can change the tree then decides what such a rule matches: a pull request can declare a waived scope for its own files, or leave a denied one, and the pinned rule file is still the same. So with `--policy-sha256`, a rule file that uses `scope` is refused (exit 2) when the report says its scopes came from the scanned tree, and also when it does not say where they came from (a report of a release before 1.1, or of another tool). Do one of these:

- keep the scopes outside the repository under review and scan with `aegisq scan . --config /path/outside/aegisq.toml`. AegisQ can only compare the file with the scanned directory: `aegisq scan src --config aegisq.toml` counts as outside, because the file is not under `src`, although the same pull request can change both. Take the file from another repository or from the protected branch;
- select by `paths` instead of `scope`: the rule file is pinned, and paths are facts of the scan (a pull request can still move a file);
- if changes to the tree's `aegisq.toml` are reviewed another way (a required owner, a separate check), accept them with `--trust-scanned-scopes`.

Without a pin, the check runs and prints a warning.

**A scope that the scan did not have.** A rule whose `scope` matches no scope name of the scan can match nothing: a deny rule for `Archive*` passes for good once somebody renames the scope or drops it. The report lists the scopes that were defined, so the check can tell this from a scope without findings. With `--policy-sha256` it is an error (exit 2), and `--trust-scanned-scopes` does not change that: define the scope, or take the rule out of the file you pin. Without a pin it is a warning. A CBOM does not carry the scopes that were defined, so there the check cannot tell, and says so.

The same `aegisq.toml` also sets data lifetimes and thresholds; these change priorities, which rules do not match on. Private-key findings do not depend on scopes.

## Rule file

```toml
schema_version = 1
name = "Example migration rules"           # optional, shown in every output
description = "Owned by the security team" # optional

[[rule]]
id = "archive-rsa-key-transport"
description = "No RSA key transport in scope Archive after 2027-06-30"
scope = "Archive*"
match = { family = ["rsa"], usage = ["key-establishment"] }
after = 2027-06-30
severity = "high"
source = "https://example.org/our-standard#archive"

[[rule]]
id = "no-sha1"
description = "No SHA-1, anywhere"
match = { family = ["sha1"] }
severity = "critical"

[[rule]]
id = "legacy-ssh-exception"
description = "Approved exception: the legacy SSH estate is replaced in Q3 (ticket SEC-123)"
action = "waive"
paths = ["infra/ssh/**"]
until = 2027-09-30
```

The format is data only. There are no includes, no URLs that are fetched, no file reads, no expressions and no code. Unknown keys are rejected at every level, so a misspelt key is an error, not a silently ignored rule. The published schema `schemas/aegisq-policy-rules.v1.schema.json` describes the same format as JSON (TOML dates as `YYYY-MM-DD` strings).

### Top level

| Key | Required | Meaning |
|---|---|---|
| `schema_version` | yes | Always `1`. |
| `name`, `description` | no | Shown in the output. |
| `[[rule]]` | no | Up to 4096 rules. An empty file still applies the built-in rule. |

### `[[rule]]`

| Key | Required | Meaning |
|---|---|---|
| `id` | yes | Unique; 1-64 of `A-Z a-z 0-9 . _ -`, starting with a letter or digit. `aegisq.*` is reserved. |
| `description` | yes | What the rule requires, for people. |
| `action` | no | `deny` (default): matching findings are violations. `waive`: matching findings are exempt from deny rules. |
| `scope` | no | A glob over the name of the policy scope (`aegisq.toml` `[[scope]]`) the finding fell into during the scan, case-insensitive: `"Archive*"` matches *Archive protection*. A finding outside every scope never matches a rule with `scope`. See [Scopes and the scanned tree](#scopes-and-the-scanned-tree). |
| `paths` | no | Globs over the finding's path relative to the scan root, as in `aegisq.toml` scopes; any may match. **`*` and `?` also match `/`**: `infra/*.py` matches `infra/deep/prod/x.py`, and a waiver for it covers the whole subtree. Case matters. |
| `match` | no | What the finding must be; see below. |
| `after` | deny rules | The deadline. Matches are violations only on dates strictly **after** it; until then they are listed as *pending*. Without `after`, a deny rule always applies. |
| `until` | waive rules | The last date the waiver applies. Without it, the waiver does not expire. |
| `severity` | deny rules (required) | `critical`, `high`, `medium`, `low` or `info`. Waive rules have none. |
| `source` | no | An `http` or `https` link to where the rule comes from. It is shown to people and never fetched. |
| `retrieved`, `quote`, `verified_by` | no | Provenance for rules taken from external documents: when the source was read, the sentence the rule rests on, and who checked it (filled in by a person, never by a tool). |

A rule must have at least one of `scope`, `paths` and `match`: a rule that would match every finding is rejected. Dates are TOML local dates (`2027-06-30`) or strings of the same form; a date with a time or offset, or one that is not on the calendar, is rejected.

A pattern in `paths` that no path can match is rejected too: an empty one, and one that ends with `/` (write `src/**`, not `src/`). So is an empty `scope` or `algorithm` pattern. Patterns that start with `./`, `/` or `!`, contain `//` or a part `.` or `..`, have an alternative that ends with `/` (`{src/,lib/**}`), or have a space at an end, match only unusual paths or none, and are nearly always a mistake: they load, and when the rule matches nothing the check says why. The same holds for the scopes of `aegisq.toml`. To match files in one directory only, name them; there is no wildcard that stops at `/`.

### `match`

Every key given must match; within a key, any listed value may. Keys left out match anything, and an empty list is rejected.

| Key | Values |
|---|---|
| `asset` | `algorithm`, `certificate`, `protocol`, `key-material` (private and public keys), `private-key`, `public-key`, `library` |
| `family` | As in the JSON report: `rsa`, `dsa`, `dh`, `ecdsa`, `ecdh`, `ed-dsa`, `xdh`, `ml-kem`, `ml-dsa`, `slh-dsa`, `fn-dsa`, `hybrid-kem`, `aes`, `cha-cha20`, `des`, `triple-des`, `rc4`, `blowfish`, `md5`, `sha1`, `sha2`, `sha3`, `blake`, `hmac`, `kdf`, `other` |
| `algorithm` | Globs over the algorithm name, case-insensitive: `RSA-2048`, `ECDSA-P256`, `RSA*`. In a deny rule a name without a wildcard matches in any spelling AegisQ knows (`SHA1`, `TripleDES`), and `DSA` matches DSA of every size; a pattern has to be in AegisQ's own spelling, and one that is not gets a hint. A rule on `SHA-1` does not match `HmacSHA1`: HMAC does not depend on the collisions that break SHA-1. Name `HMAC-SHA-1` to forbid it |
| `status` | The effective status, as in the JSON report: `classically-broken`, `quantum-vulnerable`, `reduced-margin`, `hybrid`, `quantum-resistant`, `unknown` |
| `usage` | `key-establishment`, `data-encryption`, `authentication`, `transaction-signing`, `code-or-document-signing`, `integrity`, `unknown` |

A rule on `quantum-vulnerable` alone does not match a key that is weak today: RSA-1024, DSA or an RSA certificate signed with SHA-1 have the status `classically-broken`, which means broken or withdrawn: DSA has it at every size because FIPS 186-5 withdrew it. Match these with a second rule on `classically-broken` and the public-key families (`rsa`, `dsa`, `dh`, `ecdsa`, `ecdh`, `ed-dsa`, `xdh`), as the example packs do. No scanner of AegisQ reports the usage `code-or-document-signing` today; use a `scope`.

`family` and `algorithm` look at a finding's primary algorithm and, for a certificate, at its signature and public-key algorithms too; both must hold for the same algorithm.

In a CBOM of another tool a rule sees the name together with the parameter set, the curve and the mode that stand beside it: `AES` with `128` and `gcm` is matched as `AES-128-GCM`. The size of a key counts in the same way, whatever the algorithm is called: `rsaEncryption` with a key of 1024 bits is matched as `RSA-1024`. The size of an elliptic key does not say which curve it is: 192 bits are matched as `ECDSA-192`, not as `ECDSA-P192`. `SHA-3` alone is read as SHA3-256, and with `512` beside it as SHA3-512; a waiver for it has to name both. A number of an OID, an RFC or a date in a name is no size, but one of another algorithm in the same field counts: `AES` with `SHA-256` is matched as `AES-256`. A waiver covers a field only if AegisQ reads all of it as one value and the OID is of the same family as the name. An OID may be written with `urn:oid:`, `oid:` or `OID.` before it. The OID of a curve counts as ECDSA with that curve, unless the name already gives the curve.

One name can say more than one thing. A deny rule also matches **everything AegisQ recognises in the name and the OID** of those algorithms: a rule on `sha1` matches `SHA1withRSA`, `RSA-OAEP-SHA1` and a certificate signed with `RSA-with-SHA-1`, and a rule on `AES-128*` matches the `AES128-GCM` of another tool's CBOM, as `aegisq classify` would name it. For a protocol in another tool's CBOM, that is what it says it offers. The JSON output lists these names as `recognised` where there are any.

A waive rule with `family` or `algorithm` exempts a finding only if it names **every** algorithm of the finding (for a certificate, its key and its signature) **and** everything else that is recognised in them. `family = ["rsa"]` does not exempt `SHA1withRSA`; `family = ["rsa", "sha1"]` does, and so does a rule that gives the name in full (`algorithm = ["SHA1withRSA"]`, without a wildcard) or one by `paths` alone. A waiver is taken as written: write the names as the report has them.

## Evaluation

For each finding and each deny rule that matches it:

| State | When | Counts towards the exit code |
|---|---|---|
| `violation` | The deadline has passed (or there is none) and nothing exempts the finding | yes |
| `pending` | The deadline has not passed yet | no |
| `suppressed` | The finding carries an `aegisq:ignore` suppression | no |
| `waived` | A waive rule in force on the evaluation date matches the finding | no |

Every state is listed in the text, JSON and Markdown output, so exemptions stay visible. SARIF lists violations, and waived and suppressed matches as suppressed results (`external` and `inSource`); pending matches are not results until their deadline passes.

**Pending does not mean allowed.** It says that this rule's date has not come yet. Another rule, document or law may forbid the same finding today; the check knows only the rules it was given.

Rules that matched nothing, waivers included, are listed as well. For a deny rule that is usually the aim, but it is also what a mistyped scope, path or algorithm looks like. Where a pattern names an algorithm in a spelling that AegisQ does not write, the list says which one it writes.

### Private keys

Private-key findings are always a violation of the built-in rule `aegisq.private-key` (severity critical), on any date and whatever the rules say:

- a waive rule whose `match.asset` names `private-key` or `key-material` is rejected when the file is loaded (exit 2);
- no waiver, and no `aegisq:ignore` suppression (even one edited into a report by hand), is applied to a private-key finding;
- `--fail-on` cannot exclude it, because it is critical.

Rules cannot use `aegisq.*` ids, so none can pose as the built-in rule.

## Output

Findings are named by path, line, asset name, algorithm and fingerprint. The report's evidence excerpts and notes are never copied into policy output. Control and bidirectional characters are replaced in text and Markdown and escaped in JSON and SARIF, and text from the report is escaped for the format, so a file name stays a file name.

The JSON output (`--format json`) carries `tool`, `schema_version` "1" and `format` "aegisq-policy-check", the rule file's path, SHA-256 and rules, the report's subject and date, `as_of`, `fail_on`, `passed`, counts, every entry, and, where there are any, `unmatched_rules` and `warnings`. `report` carries the report's `coverage` verdict and the `policy_origin` of its scopes when the report has them. Its schema is `schemas/aegisq-policy-check.v1.schema.json`; `cargo xtask validate-report` validates it offline.

## Example timeline packs

`examples/policies/` holds three example rule files that map published post-quantum transition timelines to rules:

| Pack | Source | Dates mapped |
|---|---|---|
| `nist-ir-8547.toml` | NIST IR 8547, *Transition to Post-Quantum Cryptography Standards* (final, October 2026) | Quantum-vulnerable signatures, key establishment and other public-key uses deprecated after 2030 (`medium`) and disallowed after 2035 (`high`); keys that are already classically broken, and SSL and TLS before 1.2, on the same dates (an interpretation). Keys below 112 bits of security and signatures with SHA-1 are violations today (`high`), from NIST SP 800-131A Revision 2; DSA below 112 bits, and keys whose use is unknown, count as well. 3DES, DES, RC4 and MD5 match no rule of this pack. NIST announced an earlier timeline on December 3, 2026 |
| `cnsa-2.0.toml` | NSA, *CNSA 2.0 and Quantum Computing FAQ*, October 2026, Ver. 2.2 (for US National Security Systems) | Quantum-vulnerable key establishment after December 31, 2030 (an interpretation); all quantum-vulnerable cryptography, AES, ML-KEM, ML-DSA and SHA-2 parameters outside CNSA 2.0, and ciphers, hashes and post-quantum schemes outside the suite, after December 31, 2031. Weaker keys and old protocol versions as above. A `pending` entry is not an allowed one: CNSA 1.0 applies until then, and the pack does not check it |
| `eu-pqc-roadmap.toml` | NIS Cooperation Group, *A Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography*, Part 1, v1.1 | Stand-alone quantum-vulnerable public-key mechanisms after the end of 2030 in scopes named `High-risk*` (edit the glob) and after the end of 2035 everywhere; quantum-vulnerable signatures after the end of 2030 in scopes named `Firmware*` (an interpretation; edit the glob: without such a scope the rule matches nothing, because a scan cannot tell code signing from other signatures). Weaker keys and old protocol versions as above |

```sh
aegisq policy check --policy examples/policies/nist-ir-8547.toml scan.json --as-of 2031-01-01 --fail-on high
```

They are a starting point, not a ruling:

- **A server that offers only TLS 1.2 passes all three packs, at any date.** It cannot negotiate ML-KEM, which TLS has from version 1.3 on, and NIST IR 8547 names a date for TLS 1.3 support (January 2, 2030, for US federal agencies). But AegisQ reports a protocol version only below TLS 1.2, so there is no finding a rule could match. Look for such configurations yourself.
- Each is a **mapping, not legal advice; verify against source**. Every entry carries the `source` link, the date the source was `retrieved`, the `quote` it rests on, and an empty `verified_by`. Severities, and the choice of AegisQ statuses and usages each date applies to, are the pack author's, explained in each file's header with the dates left out and why.
- They are **UNREVIEWED**: an agent wrote them, and their `name` says so in every output. A person who has checked an entry against its source writes their name and the date into its `verified_by`; tools and agents never do.
- AegisQ **never loads them by default**. Copy a pack, check it, edit its scopes, deadlines and severities to your estate, and pin your copy with `--policy-sha256`.

`cargo xtask policy-packs` validates every pack against `schemas/aegisq-policy-rules.v1.schema.json` and checks that each entry is dated and has an https source, a retrieved date, a quote and a `verified_by` key, and that the header carries the disclaimer. CI runs it in normal mode; with `--release` it fails while any `verified_by` is empty. Nothing is fetched.

## Limits and threats

- The rule file is capped at 1 MiB, 4096 rules and 256 values per list, with caps on every string; control characters are rejected in rule text. The report is capped at 256 MiB. One check holds at most 500,000 entries (a rule matching a finding) and 256 MiB of text in them; more is an error (exit 2), never a partial result. The work of matching patterns against paths and names is counted, and a check that would take more than 10,000,000,000 steps is refused in the same way (one minute or two at the slowest patterns found, on a busy machine). 4,096 rules for a directory each (`services/app1/**`) over 20,000 findings are within the limit, and so are 600 rules like `**/vendor1/*.rs`. 4,096 rules like `*x*y*z` or `**/vendor1/*.rs`, which have to be tried on every path, are not: start a pattern with the directory it is about.
- `aegisq.toml` is capped at 1 MiB, 256 scopes with names of at most 256 characters, and 4096 path patterns of at most 131,072 characters together.
- Whoever controls the rule file controls the gate. A waiver can hide any finding but a private key, so keep the rule file under review, and pin it with `--policy-sha256` where the rules must not change with the code under test. The pin does not cover the scopes of the scanned tree ([above](#scopes-and-the-scanned-tree)). See T26 in [THREAT_MODEL.md](THREAT_MODEL.md).
- `policy check` makes no network access and reads only the two files it is given.

## AI assets (experimental)

Behind the non-default `experimental-ai` feature, outside the stability contract and **UNREVIEWED**, a v1 rule file can also gate the AI assets that `aegisq scan --ai` writes into a JSON report (`ai_assets`). The design is [design/aibom.md](design/aibom.md) section 6. The keys are additive: every rule file that loads today loads with the same meaning, and a crypto rule never matches an AI asset.

A rule file that uses any of these keys fails with exit 2 (unknown field) in a build without the feature, as in every 1.0 binary, so it fails closed. Its schema is published apart from the v1 schema, as `schemas/experimental/aegisq-policy-rules-ai.v1.schema.json`; `schemas/aegisq-policy-rules.v1.schema.json` is unchanged.

| Key | Values |
|---|---|
| `match.asset` | Also `ai-sdk`, `agent-framework`, `vector-db`, `mcp-server`, `ai-endpoint`, `ai-model`, `ai-credential` |
| `match.provider` | Globs over the asset's attributed provider, case-insensitive |
| `match.host` | Globs over the normalised endpoint host, case-insensitive |
| `match.route` | `default-provider`, `gateway`, `provider`, `other-host`, `unresolved` |
| `match.approved` | `true` or `false`: whether the asset is in the file's `[ai]` approved lists. An `ai-endpoint` is approved when its host is listed; an `mcp-server` that runs a command when its package is in `approved_mcp_servers` and is known to come from the default registry (not when the launcher is given by its path, `env` or the arguments were not read to their end, another package index is set, or another interpreter, container engine or command runs it: `--python` with a path, `UV_PYTHON`, `--context`, `DOCKER_HOST`, `--entrypoint`), with every address beside the command listed too (also an `http`, `https`, `ws` or `wss` address among its arguments, as `mcp-remote` takes it; an address that could not be read, such as `https://${HOST}/sse`, is never approved), and a remote one when its host is listed; an `ai-sdk` with a resolved base URL when that host is listed. Other kinds never match `approved` |
| `[ai] approved_hosts` | Exact hosts only |
| `[ai] approved_mcp_servers` | Exact server package names only |

Rules for AI rules:

- A rule matches AI assets when `match.asset` names an AI kind or the rule uses `provider`, `host`, `route` or `approved`. It cannot also name a cryptographic asset type, algorithm, family, status or usage: a rule is about one or the other.
- `scope` cannot be used on an AI rule: AI assets have no scopes.
- **Routes come from the scan.** `aegisq scan --ai` sets `route` on SDK client call sites (W1-08, W1-08c): `default-provider`, `provider` (a base URL to a built-in AI provider API host, such as `api.openai.com` or `<resource>.openai.azure.com`), `other-host` (any other host), `gateway` or `unresolved`; `provider`, `other-host` and `gateway` carry the base URL's normalised host, which `approved` and `host` match. The scanner sets `gateway` only for the exact hosts it is given, with `scan --ai --ai-gateway-host HOST` or the `[discovery.ai] approved_hosts` of the org or effective data policy named with `scan --ai --data-policy FILE`; a provider host is never `gateway`, even when listed. Match an SDK client that goes elsewhere than the gateway with `route = ["default-provider", "provider", "other-host", "unresolved"]`. A rule written before `provider` existed with `route = ["default-provider", "other-host"]` no longer matches a client with an explicit provider base URL: add `provider`. An unresolved base URL is never `gateway`.
- **Approval is of the package, not of the command in it.** `uvx --from good@1.2.3 ls` and `npx -p good@1.0.0 evil` install `good` and run a command of another name, which can come from the `PATH` or from the project. They are approved when `good` is, with a note on the asset that names the command. A server that is a version of a package in one of the known forms (a version, a range or a tag for npm, `==` or `@` with a version for uv) is that package; anything else after the name is not, because npm and uv can take it for a file or directory. `pipx run good@1.2.3` is not either, because pip takes `1.2.3` for a directory there; write `good==1.2.3`. A flag that the launcher itself does not have (`npx --bun`) leaves the package unknown, because npm can take the package for the value of that flag.
- **What the project holds can run in place of an approved package.** `npx good` and `npx good@1.2.3` run the `good` of the project's own `node_modules` if its version fits, whatever is in it, and `pipx run good` runs a file or directory called `good` in the working directory. AegisQ cannot see that from the configuration. Do not let a server start in a directory whose files you do not trust.
- **Approval is exact.** A wildcard or pattern in `approved_hosts` or `approved_mcp_servers` (`*.openai.azure.com`, `ai-*`, `[a-z].example`) is refused when the file is loaded (exit 2), never read as a pattern. On multi-tenant provider domains a wildcard would approve any customer's resource, including one an attacker owns. Globs are only for `match.provider` and `match.host`, which narrow a rule and never approve anything.

Example, abridged from `crates/aegisq-cli/tests/policy/ai-gate.toml`:

```toml
schema_version = 1

[ai]
approved_hosts = ["ai-gateway.internal.example"]
approved_mcp_servers = ["@modelcontextprotocol/server-github"]

[[rule]]
id = "ai.no-direct-provider"
description = "Code and configuration reach AI providers only through the gateway"
match = { asset = ["ai-endpoint"], approved = false }
severity = "high"

[[rule]]
id = "ai.mcp-approved-only"
description = "Only approved MCP servers in shared configuration"
match = { asset = ["mcp-server"], approved = false }
severity = "medium"

[[rule]]
id = "ai.local-models-allowed"
description = "Local model servers on loopback are allowed"
action = "waive"
match = { host = ["localhost"] }
```

`policy check` built with `experimental-ai` reads `ai_assets` from a JSON report, recomputes their fingerprints and prints, on standard error, that AI assets are evaluated (experimental, UNREVIEWED). A malformed `ai_assets` array is an error (exit 2), not an empty inventory. When the rules use AI keys but the input is a CBOM or a report without AI assets, the output says so: no AI assets is not evidence that no AI is used. Entries for AI assets name the kind, provider, host, route, path, line and fingerprint, never the evidence.

### AI credentials

Every `ai-credential` asset is a violation of the built-in rule `aegisq.ai-credential` (severity high) whenever a report carries AI assets, on any date and whatever the rules say:

- no `aegisq:ignore` suppression, even one edited into a report by hand, is applied to it;
- a waive rule clears it only when its `match.asset` names `ai-credential` explicitly and it has both `paths` and `until`, for example for a test fixture directory; a waiver without them is rejected when the file is loaded (exit 2). A broad waiver for other AI kinds never clears a credential;
- `--fail-on` can exclude it only by excluding all high findings.

The waiver keeps the entry visible as `waived`. As for private keys, the credential's value never reaches any output: the report holds only its provider, pattern, path and line.

## Unified data-policy document (experimental)

Behind the non-default `experimental-data-policy` feature, outside the stability contract and **UNREVIEWED**, AegisQ reads a second policy format: the unified data-policy document of [design/data-policy.md](design/data-policy.md) (`kind = "aegisq-policy"`, `schema_version = 2`). It carries data-in-use policy (classes, categories, source bindings, built-in detector names, destinations, flows, modes, velocity limits, a kill-switch declaration, waivers) beside crypto posture (`[crypto]`, with the keys and meaning of `aegisq.toml` and of `[[rule]]` above) and `[discovery.ai]`. Waivers live only in the org policy or in a separate waiver file (`kind = "aegisq-policy-waivers"`) whose SHA-256 the org pins in `[waivers] file_sha256`; a waiver in a project file is refused. The format is published as `schemas/aegisq-policy.v2.schema.json`; [crates/aegisq-policy/tests/data_policy/](../crates/aegisq-policy/tests/data_policy/) holds a synthetic org policy, project policy and waiver file.

```sh
aegisq policy lint org.policy.toml --as-of 2027-01-01
aegisq policy lint support.policy.toml --parent org.policy.toml
aegisq policy lint waivers.toml --parent org.policy.toml --format json
```

`policy lint` exits 0 when it finds no error, 1 when it finds one, and 2 when the document does not parse (unknown keys, caps, wildcards, a waiver in a project file) or when `--parent` is not the org policy the document pins. Errors: references to destinations, categories, sources or limits that are not declared; an org policy without `default_class`; a flow that declassifies a class whose `declassifiable_by` does not list its transform; a waiver in a separate file longer than `max_days` (in the org file itself it does not parse), or a waiver naming a class whose `waivable` is false. Warnings: lapsed declarations, allow rules that rest on a detector alone, rules a deny rule always overrides, flows whose `require` no matched destination meets, flows marked `transformable = true` (below), a transform listed for `restricted` data or a flow that would lower it (neither has an effect: no transform lowers `restricted` data), a flow whose transform can never lower the class its `declassifies_to` promises (`lowering-never-honoured`, below), a `declared_on` after the date of the check, an internationalised (`xn--`) host, expired and soon-expiring waivers, destinations that require a TEE (unreachable until attestation is designed and approved). After a destination's `review_by`, its declared `retention`, `training_use` and `jurisdictions` read as unknown, in the output and for every rule that requires them, and so they do before its `declared_on`. A project policy linted without `--parent` gets a warning that its references were not checked.

Declared attributes (retention, training use, region, jurisdictions) are the operator's word; AegisQ never verifies them. In a `require`, `jurisdictions` asks for all that it lists and not for these alone, and `unknown` in `retention` or `training_use` is met by every declaration that is not yet, or no longer, in force. `policy lint` warns of both. Hosts and endpoints are exact and have one spelling: a path with empty, `.` or `..` segments or a `/` at the end, a port with a leading zero and a numeric host that is not a plain IPv4 address are refused. A policy may have at most 4,096 different source patterns with a wildcard. Error messages name the key and the line, never the value. Transform kinds `pseudonymize` and `tokenize`, SPKI pins and per-destination TLS groups are refused until their reviews. v1 rule files and `aegisq.toml` keep loading unchanged; `policy check` does not read the unified document yet. `policy test` (below) replays decision fixtures through the decision engine.

`policy resolve` merges a project policy with the org policy it pins into the **effective policy**, a single file with `level = "effective"` and `resolved_from` naming both SHA-256 and holding the org file word for word (`parent`):

```sh
aegisq policy resolve --parent org.policy.toml support.policy.toml -o support.effective.toml
aegisq policy resolve --parent org.policy.toml --parent-sha256 <HEX> support.policy.toml
```

A project may only tighten. What guarantees it is the decision engine: it decides every request by the org policy that the effective file carries **and** by the merged policy, and the most restrictive decision stands, with the transforms of both ([FORMAL_POLICY_SPEC.md](FORMAL_POLICY_SPEC.md) S-11.6). A program that reads an effective file must do the same; reading only its merged rules is not enough. An effective file without `parent`, or whose `parent` does not have the digest `parent_sha256`, is refused: resolve it again.

The checks of `policy resolve` tell the author early. Each change is checked against the closed list of [design/data-policy.md](design/data-policy.md) 6.2, and the merged result by outcome (deny, then reroute, allow-with-transform, warn, allow): a change that makes a decision less restrictive is refused, a class a project assigns (`default_class`, a source binding, a detector or a label) included. The search covers one part of a request at a time and is not complete, so a change may resolve and still have less effect than its author meant, because the org's decision stands. A project hides org destinations with `hide_destinations = ["id", ...]`, except those an org reroute or kill-switch fallback uses. Every refusal is listed with a code and location, and the command exits 2 without writing anything; it also exits 2 when the org is not the one the project pins or `--parent-sha256` names. On success the effective policy goes to stdout or `--output` (mode 0600), byte-identical for the same inputs, and its SHA-256 is printed on stderr. The effective policy lints like an org policy and cannot be used as a parent. The command also exits 2 for a pair that is too large to check. Because flows need not be monotone in the class, raising a class can loosen a decision (an org flow may allow `confidential` to a destination and deny `internal`); the resolver refuses such a change. See T40 in [THREAT_MODEL.md](THREAT_MODEL.md).

`policy test` replays fixtures offline through the decision engine of [design/data-policy.md](design/data-policy.md) section 3, the function a gateway is meant to run. A fixture file (`schema_version = 1`) holds `[[case]]` entries: request facts (operation, destination, data parts with their source, label or detector `detections`, session taint, principal, project scope, and `kill_switch`, `drift`, `counters`, `unreachable` and `transform_fails` to test fallbacks and failures) and the expected decision (`outcome`, the decision after the mode; optionally `would_be`, `rule`, `transform`, `reroute_to`, `mode`, `class`, `effective_class`). [examples/data-policy/](../examples/data-policy/) has an org, a project and fixtures for both.

```sh
aegisq policy test --policy support.policy.toml --parent org.policy.toml support.fixtures.toml --require-coverage
aegisq policy test --policy support.effective.toml cases.toml --format json -o decisions.json
aegisq policy test --policy support.effective.toml cases.toml --baseline base/decisions.json --fail-on-change loosening
```

A reroute to a destination that the baseline does not name for the case is `changed`, also when it replaces `allow`, and gates as a loosening does.

**When a transform lowers the class.** A flow with `declassifies_to` permits the data *as* the lower class, so its transforms have to bring all of the data there. `drop-field` does, for the categories it drops. `redact` changes what a detector finds and leaves the rest, so it does only for a category of which the org file says that detectors find all of it: `[categories] detected_by = { contact-email = ["email"] }`. AegisQ does not check that statement. A detector's `adds = ["pii"]` is no such statement: a name is personal data that no e-mail detector finds. When a category of the data is neither dropped nor declared, the class stays, and the request is denied with `aegisq.class-not-lowered`; the report names the part and the categories under `not_lowered`. Until this change, a redaction of `pii` made a customer record `internal`, names and all. To let such data leave redacted at its own class, leave `declassifies_to` out; to leave the fields out, use `drop-field`. `policy lint` warns about a flow that can never lower the class, and `restricted` data is never lowered.

**Labels.** A part with a label that `[labels] map` does not name is `restricted`: somebody classified the data, and the policy does not know how. The comparison is exact. The decision's rules then include `aegisq.unmapped-label`, and the report lists the parts under `unmapped_labels`, by index and never by the label's text.

**Limits.** A gateway keeps one counter for each limit, principal and capped quantity, over a sliding window ([design/data-policy.md](design/data-policy.md) section 9). `counters` in a fixture gives the values for all limits, or for one limit by its id: `counters = { limits = { "pii-entities-per-hour" = { distinct_entities = 40 } } }`.

A reroute goes only to a destination that would accept the same request directly, at every class of its parts, and carries the transforms that destination requires; otherwise the request is denied (`aegisq.reroute-failed`).

The JSON report gives each decision's `obligations`: for an `allow-with-transform` (or a reroute that transforms: the target's transforms and those its original destination requires, I-24), one entry per data part and transform kind, with the categories it applies to (all of the part when absent) and the flows that require it. A gateway applies each to its part only; a transform that would apply to no part denies the request (`aegisq.transform-failed`). Against a baseline, an obligation that is gone or narrowed, with nothing else changed, is a loosening; one that is wider, a tightening. So is a request whose data has a lower class than before, even when it is decided as before: the next rule that asks for the class will decide it otherwise. A decision that became more restrictive in one respect and lost a protection in another (a transform, the reroute target, the mode, or a new waiver) is *changed*, which the loosening gate fails as well. In `warn` and `observe` the report records the target and transforms that would have applied (`would_be_effects`), and compares them. Exit 0 when every case got its expected decision; 1 when one did not, or with `--require-coverage` when a flow, limit, waiver or required built-in invariant was not exercised, or with `--fail-on-change` when a decision changed in that direction against `--baseline`; and 2 for usage, parse and pin errors, with nothing written. A project policy needs `--parent`; a fixture file can pin the policy it tests with `policy_sha256`. Fixtures must carry no real data: a fixture whose text looks like a credential is refused, naming only the pattern and the case (the patterns know common forms only: a bare password, an AWS secret key without its name, or a key cut into pieces is not recognised), so give detector results as `detections` instead. The baseline is the JSON output of an earlier run. In CI, read it and the fixtures it was computed from out of the protected base branch, never from the pull request: a removed or renamed case counts as a loosening only if the old run is the one compared. A baseline that holds no cases, has another `schema_version`, or has an id of the shape of a credential is refused (exit 2): it would compare nothing, or repeat the credential. Text is never run through detectors, and org waivers kept in a separate waiver file are not applied yet.

What a passing run did not show is in the report, under `notes`: how many cases the baseline and the run have in common, that a case in `observe` or `warn` passes whatever the rules say unless it gives a `would_be`, that the baseline was made with other fixture files, and that a waiver file was not read. Coverage counts a rule as exercised when a case matches it; one that another rule overrides in every case is listed as matched but overridden (`always_overridden`), because no case shows what it decides.

A run is limited, because the policy and the fixtures may come from a pull request: at most 65,536 cases, 10,000,000,000 steps of work (about a minute and a half for the slowest input found, on a busy machine) and 1,000,000 ids of rules, waivers and categories in the decisions together. More is an error (exit 2), and nothing is reported. See T42 in [THREAT_MODEL.md](THREAT_MODEL.md).

In `transform` mode, a transform or reroute rule replaces only a deny that no explicit flow rule produced ([design/data-policy.md](design/data-policy.md) 7.1). A flow's `deny` outcome, or its own unmet `require`, is final: a redaction of PII does not lift a source-code deny. A flow that sets `transformable = true` (default `false`; lint warns about it) lets a matching transform or reroute replace its deny. When the class's own `require` is not met by the destination, only a transform whose `declassifies_to` (allowed by the class's `declassifiable_by`) brings the class to one whose `require` the destination meets replaces the deny. In `fail-closed` every deny stands.
