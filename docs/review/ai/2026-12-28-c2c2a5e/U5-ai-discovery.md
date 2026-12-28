# U5: MCP configurations

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `c2c2a5e2e8f4c20e617528899ebcd86f115cbb5447d6b2654553a9ea82fc3855` ("pin"), compared with `97dccee` ("old") and `b6f67ba` ("base"). Reports: [R](reviewers/R.md) (reviewer), [X](reviewers/X.md) (adversary), [V](reviewers/V.md) (lead). No suggested fix was built.

| Path | SHA-256 | Verdict | Open findings |
|---|---|---|---|
| `crates/aegisq-discovery/src/ai/mcp.rs` | `feac4aa4eb6bdb027f56bdd52a93bd75e2d05ccd7ec1bfab2c8e22171450ce55` | **approved** (R, V; X found nothing against it that is not low) | list B: R-5, X-4 low |

## Read and checked

R read the product code but for a part of 150-215, the lead all of it but the tests. The flags were tried with the real npm 10.9.9 and bun 1.5.0, and the versions of `--python` with uv 0.14.0. X compared 120,000 random command lines of `npx` and `npm exec` with npm's own reading: no other package ran while AegisQ showed only a pinned one. Secrets that R put into 122 commands reached no report.

## Old findings

| Finding | Result |
|---|---|
| M-1, flags of another launcher before the package | **fixed**: `--bun`, `--no` and `-w` before it; each launcher has its own list |
| M-2, `uvx --python` with a directory | **fixed**: all five original values |
| M-3, `pipx run good@1.2.3` | **fixed**, with `--spec` too |
| A8 (list B), the project's `node_modules`; X M3, a file `good` with pipx | **answer accepted**: `docs/POLICY.md` says both now |

## Open, list B

- **R-5, low, older** (`starts_another`): `npx -y good@1.0.0` stays pinned with `bash -lc …`, `cmd /c evil.exe`, `--stdio npx evil` or `"NPX evil"` after it. Whether `good` runs these is not known; AegisQ calls the package in doubt for the more usual forms. `docs/SECURITY_ASSUMPTIONS.md` calls its list of packages incomplete, but says that a launcher among the arguments of any other **is seen**. That is too wide: name these forms, or add them.
- **X-4, low, older** (`walk` for `npm exec`): `npm exec -y true evil` runs `evil`, and AegisQ names the package `true`, not pinned. A policy approves that only where `true` is approved.

## Not checked

pnpm, yarn, pipx and docker were not run. The tests of the file and Windows were not looked at.
