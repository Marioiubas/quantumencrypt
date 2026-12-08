# Security policy

## Scope

AegisQ Discovery is a read-only analysis tool; `aegisq probe` adds allow-listed live probing. Security issues in scope include:

- any way to make the scanner read, decode, store or emit **private key material**;
- leakage of secrets from scanned files into reports beyond the documented, redacted evidence excerpts;
- code execution, file writes outside the requested outputs, or network access triggered by scanned content;
- crashes or resource exhaustion caused by crafted input, including responses from a probed server;
- any way to make `aegisq probe` contact an endpoint that is not in its allow-list;
- misclassification that marks quantum-vulnerable or classically broken cryptography as safe (`hybrid-pq` / `quantum-resistant`).

## Supported versions

| Version | Security fixes |
|---|---|
| 1.x, once released | the latest 1.x minor release, as a patch release |
| `1.0.0-rc.N` | the latest release candidate, until 1.0.0 is released |
| 0.x | none: upgrade to the latest release ([docs/MIGRATING.md](docs/MIGRATING.md)) |

No version has been released yet; until one is, fixes land on the default branch only.

## Reporting

Report vulnerabilities privately through GitHub Security Advisories on this repository (Security, "Report a vulnerability"), not in public issues, discussions or pull requests. Include the AegisQ version (`aegisq --version`) or commit, the command you ran, and a minimal reproducing input where possible. Never send real private keys, credentials or scan reports of real systems: reports are a map of an organisation's cryptographic weaknesses ([docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)); make a synthetic input that shows the problem instead.

## What happens after a report

1. The maintainers acknowledge the report in the advisory within 7 days, and tell you whether they can reproduce it.
2. They assess it with you in the private advisory, agree on its severity, and prepare the fix in the advisory's private fork. A fix follows the normal workflow: a failing test first, then the change, with a threat-model row where it applies.
3. The fix ships as a new release with checksums, build provenance and a signature over the checksums ([docs/VERIFYING_RELEASES.md](docs/VERIFYING_RELEASES.md)). The advisory is published with it, names the affected and fixed versions, requests a CVE through GitHub where one applies, and credits you unless you prefer otherwise.
4. **Disclosure within 90 days.** The aim is to publish the fix and the advisory within 90 days of the report. If a fix needs longer, the date is agreed with you; if the issue is already public or exploited, the advisory and the fix are published as soon as they are ready. Please keep the issue private until the advisory is published or the 90 days have passed, whichever is first.

## Expectations

AegisQ v0.1 is a prototype without an external security review. Do not rely on it as the sole evidence for regulatory, audit or procurement decisions. Before any AegisQ component that *implements* cryptography is released (gateway, vault), it will require:

- independent review by cryptographers;
- known-answer tests against NIST vectors;
- interoperability testing against independent implementations;
- fuzzing and constant-time analysis;
- validated providers where applicable.
