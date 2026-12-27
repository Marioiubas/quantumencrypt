# U5: MCP configurations

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `97dccee2a2c90303b4ee8993548f062bebf993a1e3f2fd49a5ef43bdd372f68e` ("new"), compared with `22909f2` ("old") and `b6f67ba` ("base"). Reports: [A](reviewers/A.md), [X](reviewers/X.md) (adversary), [V](reviewers/V.md) (lead). Results are given as new / old / base. No suggested fix was built.

## Verdict

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-discovery/src/ai/mcp.rs` | `8f90ee6fd7c202b1550b6bceac77704760cd016a59b02007f972a098f8e42cb9` | **changes requested** | A did not see M-1 and M-2, X not M-3 | list A: M-1, M-2, M-3 medium. List B: A8, M3 low |

**The change itself is right.** All three findings are older and concern lines that it did not touch.

## Read and checked

A read lines 1-2924, all but the tests. The lead read the difference and `npm_spec`, `pypi_spec`, `exact_pep440`, `pipx` and `NPX` with npm's `npm-package-arg`. X tried 30,000 random npm specs: none that old refuses passes in new. It really ran about 2,300 approved lines with npm 10.9.9, bun 1.4.5 and pnpm 10.28.0, and 123 with uv 0.11.32. Each form of version that new accepts went to the registry. Secrets in names, addresses, arguments and headers reached no output (A).

In all lines below `good` is approved and all else denied; `policy check` gives 0 / 0 / 0, and the server is recorded as `good`, **pinned**, without a note.

## List A

### M-1 (X M1), medium, older: `--bun` and `--no` before the package of `npx`
`mcp.rs:1425` (`NPX`).

`npx -y --bun good@1.0.0 --package=./evilb x` and `npx --no good@1.0.0 --yes --package=./evilb x` run the local package `evilb`. Seen by X and the lead, with an `evilb` that has a program of the name `good@1.0.0`. Without `--bun` or `--no` npx hands `--package` to the program, as AegisQ reads it.

**Cause:** AegisQ takes both for flags without a value. npx does not know them as such, skips the next word, and goes on reading flags behind it.
**Fix:** take `--bun` for bun only; after a flag that npm does not have as a switch, treat the package as not known. Its own list is in `npx-cli.js` and the definitions of its configuration.
**Severity:** X says high. The lead says medium, as for A-1 of the last review.

### M-2 (X M2), medium, older: `uvx --python` with the name of a directory
`mcp.rs:1763` (`other_python`).

`uvx --python 99999 good@1.0.0` runs `./99999/bin/python3` where that exists (seen by X and the lead). X saw the same for `python`, `1.2.3.4.5`, `python-3` and `3.13,<4`. `docs/POLICY.md` says that a server with another interpreter is not approved.

**Fix:** accept only `3`, `3.N` and `3.N.N` with the name of a known implementation before it; the note for the rest.

### M-3 (A7), medium, older: `pipx run good@1.2.3`
`mcp.rs:1738` (`pipx`). pipx 1.22.0 without uv on the `PATH` runs the directory `./1.2.3` (seen by A and the lead). `pipx run --spec good@1.2.3 good` does the same (A). pipx 1.7.1 refuses the line.

**Cause:** `pypi_spec` reads `@` as uv does. `docs/POLICY.md` names this form for uv only.
**Fix:** read the package of pipx with `requirement`, as `--with` is.

## List B

- **A8, low, older:** `npx good@1.2.3` runs the copy in the project's `node_modules`, if there is one. No document says so.
- **X M3, low, older:** `pipx run good` runs a file `good` in the working directory. Approved, not pinned.
- Some real versions are refused after uv's `@` (`v1.2.3`, `1.2.3-1`, `1!1.2`). This is the safe side.

## Not checked

Lines of yarn dlx, docker, podman and `cmd /c`; Windows; the tests of the file but for the changed one.
