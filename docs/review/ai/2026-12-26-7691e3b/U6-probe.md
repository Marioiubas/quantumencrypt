# U6: probe

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `7691e3bca1432dcc9927b1383cd8ef44b5518165d9bbf3425926f5df711ed456`, compared with `328392d`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [HA](reviewers/HA.md), [HB](reviewers/HB.md), [XP](reviewers/XP.md), [V](reviewers/V.md).

## Verdicts

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-probe/src/lib.rs` | `294f40fc406fa6e2ccf8e96d2a3cf0f2fdaa34421f72a3801bcdab50cfc761ca` | approved | none | XP-1 info |
| `crates/aegisq-probe/src/tls.rs` | `ff6f21cac66f9d6db685167eb059518191652e369f92867f2e7d051f232e2606` | approved | none | HB-2 = HA-2 low |
| `crates/aegisq-probe/src/legacy.rs` | `6c0a764280566750a21c019909db9f51702b7f94b4bed4ecede7ae510bf21819` | approved | none | HB-2 = HA-2 low |

The other nine gated files of the probe are unchanged and were approved earlier. XP attacked them as well.

## Read and checked

HA and HB read the three files (HB without the SSH report in `lib.rs`, which did not change). **This time an adversary tested the probe:** XP ran 100 hostile servers and 644 answers with damaged bytes. There was no hang, no panic, no false "complete", and no connection to an address outside the list. Credentials of a proxy that a server sends back were masked, within the limits that the code states.

U6A-1 and U6A-2 were run again with their old inputs and with other versions and certificates (V): both are gaps or findings now.

## Findings of this unit

None of high or medium severity.

**HB-2 = HA-2, low, partly older:** a second certificate that the question cannot fit is taken for "there is none": P-521 with TLS 1.0 or 1.1 only, secp256k1, Ed448. The key that is missed has the same class as the RSA key that is reported. List B; P-521 needs two bytes more in the old ClientHello.

XP-1, XP-3, HB-4, info. V-7: T13 says "about nine" connections; an ordinary server gets 10 or 11.

## Not checked

IPv6, real name servers, real servers other than OpenSSL.
