# Security policy

## Scope

AegisQ Discovery is a read-only analysis tool; `aegisq probe` adds allow-listed live probing. Security issues in scope include:

- any way to make the scanner read, decode, store or emit **private key material**;
- leakage of secrets from scanned files into reports beyond the documented, redacted evidence excerpts;
- code execution, file writes outside the requested outputs, or network access triggered by scanned content;
- crashes or resource exhaustion caused by crafted input, including responses from a probed server;
- any way to make `aegisq probe` contact an endpoint that is not in its allow-list;
- misclassification that marks quantum-vulnerable or classically broken cryptography as safe (`hybrid-pq` / `quantum-resistant`).

## Reporting

Report vulnerabilities privately through GitHub Security Advisories on this repository ("Report a vulnerability"), not in public issues. Include a minimal reproducing input where possible.

## Expectations

AegisQ v0.1 is a prototype without an external security review. Do not rely on it as the sole evidence for regulatory, audit or procurement decisions. Before any AegisQ component that *implements* cryptography is released (gateway, vault), it will require:

- independent review by cryptographers;
- known-answer tests against NIST vectors;
- interoperability testing against independent implementations;
- fuzzing and constant-time analysis;
- validated providers where applicable.
