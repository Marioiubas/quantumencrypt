# U5: MCP configurations

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `51814f58459c8dfa985eb94c313ce973f59638e5b9ebd71bca26752f473594af` ("new"), compared with `6edadcd` ("old") and `b6f67ba` ("older"). Reports: [SA](reviewers/SA.md), [SX](reviewers/SX.md) (adversary), [V](reviewers/V.md) (lead).

## Verdict

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-discovery/src/ai/mcp.rs` | `5ab944f8f40d803278548b5d8d66cc5633694bc35612534748b12284b3aa24eb` | **changes requested** | none | list A: SX-2 = SA-2 medium. List B: SX-7 low; SA-7 info |

`user_configs.rs` and `callsite.rs` are unchanged and were approved earlier.

## Read and checked

SA read lines 1700-2330, SX 1621-1645 and 1690-2480, both the difference; the rest was not read again. SA ran 296 server entries, SX 1,558. No entry that old refuses passes in new.

## List A

### SX-2 = SA-2, medium, older, the rest of SX-7 of the last review: a local directory passes as the approved package
`mcp.rs:1773` (`pypi_spec`).

| Server command, with `good` approved | `policy check` (all three) | What `uvx` runs |
|---|---|---|
| `uvx --from "good @ 1.2.3" good` | exit 0, recorded as pinned | the directory `./1.2.3` (seen by SX and the lead) |
| `uvx --with "good@1.2.3" good==1.0` | exit 0 | by the source of uv a location (read by SA; not seen by the lead) |
| `uvx --from good@1.2.3 good` | exit 0, right | the registry |

`"good[x] @ 1.2.3"` and `uv tool run` do the same. `docs/POLICY.md` promises that an approved package is known to come from the default registry.

**Cause:** the text after `@` is trimmed before it is read as a version. With a blank it is not a version for uv but a location (PEP 508). The new test at `mcp.rs:3616` expects the wrong reading: `("good @ 1.2.3", true)`.
**Fix:** a blank beside `@` gives `Spec::Other`; so does every `@` in `--with`. Change the test. Not built.

## List B

- **SX-7, low, older.** `mcp.rs:1637` (`npm_spec`). `npx good@${V}` counts as the approved package, not pinned, without a word about the variable.
- **SA-7, info, new.** `mcp.rs:1967` (`exact_pep440`). `good@v1.0`, `good@1.0RC1`, `good@1!2.0` and `good@1.0-1` lose their name and fail the policy. The safe side.

## Old findings

SA-4 = SX-8: **fixed**, also with tabs, no-break spaces, line ends and parts of the scheme. SX-7: **partly**, see list A. SX-9 (a bridge that is a container image): the text in `docs/SECURITY_ASSUMPTIONS.md` is accepted.

## Not checked

The rest of the file, Windows clients, `--ai-user-configs`, whether each client passes its arguments on unchanged.
