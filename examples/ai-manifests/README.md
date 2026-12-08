# AI manifests fixture

Synthetic dependency manifests for AI discovery (`aegisq scan --ai`,
experimental, UNREVIEWED; docs/design/aibom.md AI-02). Each ecosystem
declares AI SDKs, agent frameworks or vector database clients next to
packages that are not AI (negative cases) and, in most, one cryptographic
library, so the tests can check that AI packages never become crypto
findings and crypto libraries never become AI assets.

Nothing here is real: no key, token or account appears in these files. The
marker `AEGISQCANARY7f3e9a1c` sits in a git URL used as a version, and the
tests check that it reaches no output format.
