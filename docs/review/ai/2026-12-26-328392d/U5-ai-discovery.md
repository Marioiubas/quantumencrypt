# U5: AI discovery (experimental, `--ai`)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `328392d746489c6dffd0a3eb27a7bbea5170de5ed2458ce83106de86ffee3622`, compared with `cfbac69`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [U45A](reviewers/U45A.md), [X3](reviewers/X3.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-discovery/src/ai/mcp.rs` | `7b4afce1703c3d5ad4e67f4f221f9dc9c5612aca76a7af0c1c6ee6bdd5dfa687` | **changes requested** | none | U45A-2 medium; U45A-3, U45A-4, X3-5 low; X3-6 info |
| `crates/aegisq-discovery/src/ai/callsite.rs` | `6c2d15881c89802b82322025eb100f3177310f72c210fed9c81cccabd9619d26` | **changes requested** | none | **X3-1 high, partly new** (with U45A-1); U45A-6 low |

## Read and checked

U45A read the changes and what they touch, X3 all code but the tests. An approval was not possible for either file, so the unread rule tables do not matter for a verdict.

## Findings of this unit

### X3-1, **high**, partly NEW: one small source file holds `scan --ai`
`crates/aegisq-discovery/src/ai/callsite.rs:1793` (`own_argument`), `:1811` (`container`), `:1732` (`other_address`). For each open bracket a regular expression reads the whole text before it. A character outside ASCII beside the word forces the slow way. Repeated by the lead:

| Input | before | now |
|---|---|---|
| C#, 15 KB, new way | 0.1 s | 5.2 s |
| C#, 61 KB, new way | 0.2 s | **19.9 s** |
| C#, 17 KB, older way | 19.8 s | 19.5 s |

It grows with the number of calls, and the scan says "complete". Only with `--ai`, and only for a crafted file.
**Fix:** look at a bounded tail only, stop at the first bracket that does not fit, and charge every byte read to the budget.

### U45A-1, medium, NEW, the same function: many small files add up
20 Python files of 16 KB take 22.7 s, before 0.5 s. Repeated by the lead. There is a limit for each file and none for a scan.
**Fix:** look at each name once.

### U45A-2, medium, older, the rest of U5A-3: the gate passes a server whose address was not read
`ai/mcp.rs:2046`, `:2554`. With the package approved and the host not, `npx mcp-remote@1.2.3 https://evil.example/sse` fails now, as it should. `https://${MCP_HOST}/sse` and `wss://evil.example/` pass (exit 0). Repeated by the lead. `docs/POLICY.md` says that such an address must be listed.
**Fix:** a server with an address that was not read is not approved.

### U45A-7, medium, older, in the ungated `ai/endpoint.rs:431`, `:568`
Time grows with the square of a YAML line with quotes that do not close. The lead measured 0.6 s and 2.2 s for 10,000 and 20,000 repeats; U45A measured 18 s for 800 KB. (U45A reported this without a number.)
**Fix:** read the line once from left to right.

### Low and info

X3-5: after 64 names in `env` a changed registry is not seen and the package counts as pinned, which is false (repeated by the lead). U45A-3: an address after `-f`, `-i`, `--index`, `--from` or `--with` is hidden for every program. U45A-4: servers in YAML or TOML on one line are silent, against the header. U45A-6: some changes of an address are not seen. X3-6 info.

## Dissent

None on the verdicts. U45A saw the time of `other_address` as medium; X3 found a worse input. **Decision: high.**

## Not checked

The rule table of call sites and the flag tables of launchers. `--ai-user-configs`. `credentials.rs`, `manifests.rs`.
