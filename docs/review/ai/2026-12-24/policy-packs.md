# Policy packs against their primary sources

AI check, done twice and separately: [U9-r1](reviewers/U9-r1.md), sections 7 to 9, and [PACK-adv](reviewers/PACK-adv.md) (tried to find errors). Checkers and author are AI models, possibly of the same family, so they can share blind spots. This is no `verified_by`, and none was written. The packs are not gated.

| Pack (`examples/policies/`) | SHA-256 | Verdict |
|---|---|---|
| `cnsa-2.0.toml` | `16b4a4a0ba3234f502a089a75f1bd4f7df2e86576e44441a9bce869b67331341` | **changes requested** (2 of 2) |
| `nist-ir-8547.toml` | `fc7602572a8f67f6934db656571d2b11ad4080394efc0d954fd095b1a553b0cd` | **changes requested** (2 of 2) |
| `eu-pqc-roadmap.toml` | `ec2751964c228dbf38773dc62892c93d21399f1fa3a001feb9d693365fa07ad2` | **changes requested** (2 of 2) |

**What held:** all 30 quotes are word for word in the source at the cited place, and all 30 dates are as written there. The rules change on the day after each date. The three sources have the hashes that the packs name: NSA's FAQ 2.2, NIST IR 8547 (final) and the EU roadmap 1.1. Neither checker found a later version. NSA's host refuses direct downloads from here, so its file came through a fetching service; somebody who can open the address should compare the hash.

## Findings (consolidated)

| ID | Severity | Finding | Fix | Source |
|---|---|---|---|---|
| PACKb-1 | medium | **The CNSA pack passes weak algorithms in a CBOM of another tool.** Its rules match AegisQ's spelling of a name, and such a component keeps its own: `SHA1` and `AES128-GCM`, both with the right OID, give "passed: 0 violation(s)", exit 0, at 2032-01-01. `MLDSA65`, `ML_KEM_768`, `DESede` and `arc4` too. Only a "best effort" note on stderr. Reproduced by the lead | Compare the recognised name too, in the engine; or match by family | PACK-adv F1 |
| PACKb-2 | medium (U9-r1: low) | The CNSA pack says it lists the names AegisQ knows, and misses Skipjack, RIPEMD-128, Whirlpool, Tiger, Rainbow, SIKE, Streamlined NTRU Prime. Skipjack is "classically broken" in the scan and passes the pack, where AES-128 fails. Reproduced by the lead for three of them | Add them, and a test that runs each known name against the pack | U9-r1-8, PACK-adv F2 |
| PACKb-3 | medium | **RSA-1024 is shown as only "pending" by the NIST and EU packs.** With `--fail-on high`, as the header recommends, an RSA-1024 certificate passes until the end of 2035. NIST disallows it already, in SP 800-131A Rev. 2, to which IR 8547 refers. Only the CNSA pack warns that pending is not allowed. Gate reproduced by the lead | An undated rule with SP 800-131A as its source, or say so in the text of all packs | PACK-adv F3 |
| PACKb-4 | medium (PACK-adv: info) | A server that allows only TLS 1.2 (`ssl_protocols TLSv1.2`) passes all three packs in 2036, and the gap is not named. The reason given for the rule on older versions, only quantum-vulnerable key exchange, fits TLS 1.2 as well. Reproduced by the lead | A rule, or name the gap | U9-r1-7, PACK-adv F9 |
| PACKb-5 | low | NIST wrote on 2026-12-03 that it will soon release a more aggressive timeline. The NIST pack does not say so. No new timeline was found | Mention it, and check again before a release | U9-r1-9 |
| PACKb-6 | low | The CNSA header cites FAQ pages 23-24 for AES-128 and SHA-256, which are not named there; CNSA 1.0 has no rule and is not in the "left out" list; the FAQ's firmer statements on 2030 (pages 9, 18, 19) are missing; RSA encryption falls under the later date; "should" is shown as a requirement in two entries | See the reports | U9-r1-10, PACK-adv F4, F6 to F8 |
| PACKb-7 | low | The EU header gives one of two ways to a high risk; page 10 names long transitions as another. The Commission's FAQ of April 2026 is not mentioned | Quote page 10, cite the FAQ | PACK-adv F5 |

## The findings of 2026-12-23

| Finding | Result | Why |
|---|---|---|
| PP-F1 | **partly** | The weaker keys and old protocols named then are caught now. TLS 1.2 has the same gap (PACKb-4) |
| PP-F2, F3, F6 | fixed, answers accepted | Run with both versions. For PP-F3, other weak hashes are still missing (PACKb-2) |
| PP-F4 | **partly** | Known names still pass (PACKb-2) |
| PP-F5 | fixed, with a wrong page (PACKb-6) | The header says it for the CNSA pack only (PACKb-3) |

## Not checked

EO 14412, EO 14306, OMB M-26-15 and CNSSP 15. One checker says that the NIST header names the wrong order as the source of its TLS 1.3 date; the lead did not check this. SP 800-131A was read only in the relevant tables. The severities in the packs are the author's own.
