# Post-quantum migration progress: simulated-bank

Comparison of the AegisQ scan of **simulated-bank** (2026-01-01T00:00:00Z) with the scan of **simulated-bank** (2026-01-01T00:00:00Z).

> **Warning:** The scans were made with different AegisQ versions (0.4.0 and 0.8.0). New or resolved findings may come from changed detection rules.

## Estate

| | Before | After | Change |
|---|---:|---:|---:|
| Need action | 41 | 41 | +0 |
| critical | 10 | 10 | +0 |
| high | 17 | 17 | +0 |
| medium | 6 | 6 | +0 |
| low | 14 | 14 | +0 |
| Post-quantum or hybrid | 14 | 14 | +0 |
| Suppressed | 0 | 0 | +0 |

## How to read this

- Findings are matched by path, detector, asset, algorithm and usage, not by line number, so moved code is not reported as changed. A renamed file appears as one resolved and one new finding.
- *Resolved* means not detected by static analysis in the newer scan. It is evidence of progress, not proof that the cryptography is gone from production.
- Priorities are as assessed by each scan's own policy; `before → after` is shown where a priority or a status changed.
