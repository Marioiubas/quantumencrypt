# U10: data policy (experimental, off by default)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `cfbac697ac59ca816ea62907801be9f7a2492d13c9781c2cf50d05dd46da70d2`, compared with `98982a7`. Reports of the reviewers, with inputs, lines and fixes for every finding: [AX](reviewers/AX.md), [U10A](reviewers/U10A.md), [U10B](reviewers/U10B.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-policy/src/data/format.rs` | `fb6379f42d7a822e9d8f3e3f5ee030fa328f5c9c52a71d110b913d5fcf1a8b05` | approved | none | U10A-2 low |
| `crates/aegisq-policy/src/data/resolve.rs` | `66eec7c42f203d16fafcb1af5e8238425c93dc3ea7712ea46c0c2a0c57d37323` | approved | none | none |
| `crates/aegisq-policy/src/data/engine.rs` | `6ebc1c8ea27eaeb9cc7a9cda4b69bf9dbb6915e7da7c3d265b67b040bb71a0c0` | approved | none | U10A-1 (new), U10A-5, U10B-2 low |
| `crates/aegisq-policy/src/data/flowset.rs` | `2e5d6e05d74aef7390aeef7ed895ecfb9fe6c29c147c2705c61f6c8b4723aa6d` | approved | none | none |
| `crates/aegisq-policy/src/data/replay.rs` | `b0ecc8d475b7c5b466fd449d24c669a6f70e07fec2c4cecedf334d1491362c78` | **changes requested** | U10A approves, U10B does not | U10B-1 medium; U10B-4 low |

## Read and checked

`engine.rs`, `resolve.rs`, `flowset.rs` and `replay.rs` in full, by two reviewers who did not see each other's work. `format.rs`: the whole change and the parts that decide.

Held: about 153,000 random decisions, none looser than its organisation except U10B-2.

## Findings

### U10B-1, medium, older: a reroute to a new destination counts as a tightening
`crates/aegisq-policy/src/data/replay.rs:269`, `:276`. Confirmed by the lead by reading only. A change from `allow` to `reroute` to a destination that got no data before passes `--fail-on-change loosening`. This contradicts FP-13.
**Fix:** a reroute is a tightening only if its new destination was allowed for the same data before; else count it as a loosening or as undecided.

### Low and info
U10A-1 = U10B-3 (NEW, `engine.rs:1712-1718`), U10A-2 (`format.rs:1005`), U10A-5 (`engine.rs:1792`, `:2333`, the rest of V9-4), U10B-2 (`engine.rs:1833-1844`, `:2296`: a request without a project can get a looser answer than its organisation), U10B-4 (`replay.rs:265-291`), U10A-3, U10A-4.

## Dissent

U10A approves `replay.rs`, U10B does not. **Decision: changes requested**: the lead read the code and finds that U10B is right.

## Not checked

Arithmetic of date windows beyond the cases run. The file of waivers.
