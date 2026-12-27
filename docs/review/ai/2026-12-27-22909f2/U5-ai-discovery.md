# U5: MCP configurations

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `22909f2eacc2af5237e9392199fb362bd864a867c3d18e63b1f296ffcb9c21b9` ("new"), compared with `51814f5` ("old") and `6edadcd` ("older"). Reports: [A](reviewers/A.md), [X](reviewers/X.md) (adversary), [V](reviewers/V.md) (lead). Exit codes and results are given as new / old / older.

## Verdict

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-discovery/src/ai/mcp.rs` | `d041a5804cd0c6c2783d799241971b8d56036fe82abd0b6c3c4579400fb0921c` | **changes requested** | none on the verdict | list A: A-1 = X-3, X-4 medium. List B: X-10 and part of A-7 low |

`user_configs.rs` and `callsite.rs` are unchanged and were approved earlier.

## Read and checked

A read lines 1000-2960, X 126-232, 560-1830 and about 1960-2900, both the difference. Lines 233-559 and 2961-4281 (the tests, for the most part) were read by nobody in this review but for the changed tests. X ran about 65,000 launch lines: none that old refuses passes in new. npm 10.9.9, bun 1.4.5, pnpm 10.28.0 and uv 0.11.32 were run with harmless packages of our own.

`docs/POLICY.md:221` promises that an approved package "is known to come from the default registry". In all runs below, `good` is approved and everything else denied. Both findings are how npm and uv read their arguments, not faults of these tools.

## List A

### A-1 = X-3, medium, older: a local directory or archive passes as the approved npm package
`mcp.rs:1621-1645` (`npm_spec`).

| Command | `policy check` | Recorded as | What npx runs |
|---|---|---|---|
| `npx -y good@1.0.0-x.tar-gz` | 0 / 0 / 0 | `good`, **pinned** | the local archive of that name (seen by A and the lead) |
| `npx -y good@.evil`, `npx -y good@..`, `npx -y good@.` | 0 / 0 / 0 | `good`, not pinned | that directory (seen by the lead, `.` and `.evil` also by A and X) |
| `npx -y good@1.0.0-x.tar.gz` | 1 / 1 / 1 | no package | right |

`npm exec`, `npx -p` and scoped names do the same. bunx reads `good@.evil` as `file:.evil` too, but ended in an error; pnpm asked the registry.

**Cause:** npm takes a version for a file when it starts with `.`, or when the text ends in `.tar`, **any** character, `gz` (the dot in its pattern is not escaped). `npm_spec` knows a list of bad signs only.
**Fix:** turn it round: accept a version only if it is a semver version, a range of these, or a tag of letters, digits, `-`, `_` and `.` that starts with a letter or a digit and has no archive's ending in npm's sense; all else is `Spec::Other`. Not built.
**Severity:** A says high, X medium to high. The lead says medium, as for SX-2 of the last review: the effect is the same, and who can write such a line can often write others. The surface is experimental.

### X-4, medium, older: a version that uv does not read as one passes as approved and pinned
`mcp.rs:1986` (`exact_pep440`).

| Command | `policy check` | Recorded as | What uvx runs |
|---|---|---|---|
| `uvx good@1.2.3+a.` | 0 / 0 / 0 | `good`, **pinned** | the directory `1.2.3+a.` (seen by X and the lead) |
| `uvx good@1.2.3+a..b` | 0 / 0 / 0 | the same | that directory (the same) |
| `uvx good@99999999999999999999999` | 0 / 0 / 0 | the same | that directory (the same) |
| `uvx good@1.2.3` | 0 / 0 / 0 | the same, right | the registry, even with a directory `1.2.3` |

**Cause:** the pattern allows empty parts in the local label (`+[A-Za-z0-9.]+`), and numbers of any length.
**Fix:** `\+[A-Za-z0-9]+(?:\.[A-Za-z0-9]+)*`, and refuse numbers over a small number of digits. Not built.

## List B

- **X-10, with part of A-7, low, older:** `uvx --from good@1.2.3 ls` and `npx -p good@1.0.0 evil` are approved and pinned with a note only, while `ls` or `evil` may come from the `PATH` or from the project. Worth a sentence in `docs/POLICY.md`, whose text on "another command" can be read as covering it.
- **Part of A-7, low, older:** `uvx evil.tgz` is reported as a package of PyPI with that name. It passes only if that name is approved. What the project's own `node_modules` holds decides what `npx good` runs.
- `uvx good==${V}` stays approved and not pinned; no value of `V` was found that makes another thing of it.

## Not checked

pipx (not installed; whether it takes `good@1.2.3` at all is not known), yarn 2 and later, docker and podman, Windows.
