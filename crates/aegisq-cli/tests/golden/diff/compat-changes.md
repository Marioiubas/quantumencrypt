# Post-quantum migration progress: simulated-bank

Comparison of the AegisQ scan of **simulated-bank** (2026-01-01T00:00:00Z) with the scan of **simulated-bank** (2026-01-01T00:00:00Z).

> **Warning:** The earlier input: the report's summary counts 61 finding(s) and the report has 57: findings may have been taken out of it.

> **Warning:** The later input: the report's summary counts 61 finding(s) and the report has 58: findings may have been taken out of it.

> **Warning:** The scans were made with different AegisQ versions (0.4.0 and 0.8.0). New or resolved findings may come from changed detection rules.

## Estate

| | Before | After | Change |
|---|---:|---:|---:|
| Need action | 38 | 37 | -1 |
| critical | 9 | 8 | -1 |
| high | 17 | 17 | +0 |
| medium | 6 | 5 | -1 |
| low | 12 | 13 | +1 |
| Post-quantum or hybrid | 13 | 14 | +1 |
| Suppressed | 0 | 1 | +1 |

## Resolved (3)

No longer detected. Confirm the old cryptography is also gone from deployed systems and that old keys were revoked.

| Asset | Location | Status | Priority | Note |
|---|---|---|---|---|
| certificate legacy-partner.example | `pki/legacy-partner.pem:1` | classically-broken | critical |  |
| certificate Example Bank Root CA | `pki/root-ca.pem:1` | quantum-vulnerable | medium |  |
| certificate payments-signing.bank.example | `pki/payments-signing.pem:1` | quantum-vulnerable | low |  |

## New (4)

| Asset | Location | Status | Priority | Note |
|---|---|---|---|---|
| MD5 | `services/identity/identity.py:16` | classically-broken | critical |  |
| RSA | `services/identity/identity.py:11` | quantum-vulnerable | low |  |
| RSA-2048 | `services/identity/identity.py:7` | quantum-vulnerable | low |  |
| SHA-256 | `services/identity/identity.py:20` | quantum-resistant | info |  |

## Newly suppressed (1)

Excluded from the counts above by an `aegisq:ignore` comment. Check each reason.

| Asset | Location | Status | Priority | Note |
|---|---|---|---|---|
| SHA-1 | `infra/ssh/sshd_config:4` | classically-broken | critical | legacy jump host, tracked in RISK-7 |

## How to read this

- Findings are matched by path, detector, asset, algorithm and usage, not by line number, so moved code is not reported as changed. A renamed file appears as one resolved and one new finding.
- *Unchanged* means that the file still has as many uses of the algorithm for the same purpose. Where one weak use was replaced by another one, the finding is unchanged as well, and `--fail-on-new` does not fail.
- *Resolved* means not detected by static analysis in the newer scan. It is evidence of progress, not proof that the cryptography is gone from production.
- Priorities are as assessed by each scan's own policy; `before → after` is shown where a priority or a status changed.
