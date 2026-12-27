# U5: MCP servers

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `6edadcd89b45b1300cdddece6585d4f21763fe262724ff4a622ca6cbc8620b46`, compared with `b6f67ba` ("old"). Reports: [SA](reviewers/SA.md), [SX](reviewers/SX.md) (adversary), [V](reviewers/V.md) (lead).

## Verdict

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-discovery/src/ai/mcp.rs` | `0a8d69bb4d9196d46bd4fbff71dfcde37283b1cccf08758d778a8af91cccaf4e` | **changes requested** | none | SA-4 = SX-8, SX-7 medium (list A); SX-9 medium, SA-8 info (list B) |

`user_configs.rs` and `callsite.rs` are unchanged and were approved earlier.

## Read and checked

SX read lines 1,130 to 2,860 but for about 80, SA 1,880 to 2,380 and 2,660 to 2,800; the first 1,100 lines and the tests were not read again. 76 configurations through `scan --ai`, half of them through `policy check`; 400 files changed at random, no panic. The change itself does what it says, and nothing that was seen before is lost.

## List A

### SA-4 = SX-8, medium, older: an address that was not read is still silent with a blank before the variable
`mcp.rs:2149-2168`, `is_variable`.
Input: `npx` with `["mcp-remote@1.0.0", " ${URL}", "--resource", "https://good.example/"]`, also `"--sse= ${URL}"` and `"https${X}:evil.example/sse"`; name and host approved. `policy check`: exit 0 in both programs. Without the blank: exit 1. This is KR-2 with one character more.
**Fix:** trim in `is_variable` as `is_address` does; and after a bridge count any text with a variable in it as an address, unless the flag before it is known to take something else.

### SX-7, medium, older: a local directory counts as the approved package
`mcp.rs:1751-1778` (`pypi_spec`).
Input: `uvx good@evildir`, `uvx --from "good @ file:evildir" good`, with `good` approved: exit 0 in both programs (the lead). SX ran `uvx` 0.11.32: it builds `./evildir`. docs/POLICY.md promises that an approved package is "known to come from the default registry". It is reported as not pinned.
**Fix:** after `@` only a version or `latest`; all else is `Spec::Other`, as in `npm_spec`.

## List B

SX-9, medium, older: a bridge that is a container image (`docker run -i supercorp/supergateway@sha256:… --sse ${URL}`), approved with its digest, is not known as a bridge, so the address that was not read is not mentioned (repeated). Who approves it approves one exact image, and which images are bridges is a question of coverage: a line in the docs is enough. SA-8, information: `mcp_remote` of npm is taken for the bridge `mcp-remote`; the safe side.

## Old findings

KR-2: **fixed** for the reported forms, not for those of SA-4. KX-2 = KR-1: **fixed**, with `--from`, `pipx run` and `uv tool run` too. KR-5, KX-3, KX-4, KX-5: open; docs/SECURITY_ASSUMPTIONS.md says them.

## Not checked

Windows clients; whether each client passes on an argument with a blank before the variable; `pipx` was not run.
