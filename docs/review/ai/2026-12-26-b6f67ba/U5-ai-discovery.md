# U5: AI discovery

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `b6f67ba5c9fd334a2ae8ecd2bd54f8048f95ecba0fc63c7e7805d7f59d277698`, compared with `7691e3b`. Reports: [KR](reviewers/KR.md), [KX](reviewers/KX.md) (adversary). V is the lead.

## Verdict

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-discovery/src/ai/mcp.rs` | `63155062616f9a9645394761f0634d4dcfe290d84a4724e213fe1fdf3b0b48ef` | **changes requested** | **KR approves** | KR-2 low, list A (the rest of SA-1); KX-2 = KR-1 low, list A2; KX-3, KX-4, KR-5 low; KX-5, KR-7 info |

`ai/user_configs.rs` and `ai/callsite.rs` are unchanged and were approved earlier. `ai/endpoint.rs` has no gate: the change was read, KR read the whole file, and no fault was found in the change (KR-6 info).

## Read and checked

KR and KX read all code of `mcp.rs` outside the tests. V ran 25 server entries through `scan --ai` and `policy check` with both programs: 10 that passed before fail now, as they should, and none the other way. KX tried 12,000 random servers with a secret in arguments and addresses; no output had it but as the name of a package.

## Findings of this unit

### KR-2, low, older, list A: SA-1 is closed for `--flag ${URL}`, not for `--flag=${URL}`
`mcp.rs:2147`: `let of_flag = one || takes_value(flag);`.
Input: `npx supergateway@1.0.0 --sse=${URL} --cors=https://good.example`, the package and `good.example` approved. `policy check` exits 0, also with `--streamableHttp=$URL` and with the two in the other order. With a blank in place of the `=` it exits 1 (repeated). docs/POLICY.md says that an address that could not be read is never approved.
It needs a second address that is approved, so it is low. It is on list A because it is one word, and a finding of the last list A that is not closed.
**Fix:** `let of_flag = takes_value(flag);`.

### KX-2 = KR-1, low, older, list A2: a bridge under another spelling of its PyPI name
`mcp.rs:2056`, `:2711`. PyPI takes `mcp_proxy`, `MCP-Proxy` and `mcp-proxy` for one package. `uvx mcp_proxy==1.0.0 ${URL}` is "pinned", without a word on the bridge or the address, and passes when that spelling is approved. **Fix:** compare such names in lower case with `-` for each run of `-_.`.

### List B
KX-3 (`headersHelper`, a command beside an approved address, gives no note; that a client runs it is from memory), KX-4 (an address in `env`), KR-5 (an approved bridge passes whatever it starts, with a note only), KX-5, KR-7.

## Dissent

KR puts all of this on list B and approves; KX requests a change for KX-2. **Decision: changes requested**, for KR-2.

## Not checked

The real clients, bridges, `npm` and `uv` (but for `npx --bun`); `--ai-user-configs`; more than 256 servers in one file.
