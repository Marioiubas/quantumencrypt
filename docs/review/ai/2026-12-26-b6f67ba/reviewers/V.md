# V: the lead's checks of the old findings

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `b6f67ba5c9fd334a2ae8ecd2bd54f8048f95ecba0fc63c7e7805d7f59d277698`, compared with `7691e3b`. Every input was run with the release build of both versions. "Fixed" means that the input of the last review and the further forms named here behave.

## Setup

- `sha256sum -c docs/review/packages/dev2x-b6f67ba.sha256`: 59 OK. `cargo xtask candidate`: 212 files, digest `9ff79dff1d06cc159d79eb8b63c7d9e5581eb05edd569bb10886e7af96f5aa37`. Between the pin and `b2c5c95` no file in `crates` or `vendor` differs.
- Hosted runs on `b2c5c95`: CI 51999272980 and Fuzz 51999407806, both "success". Only the result was looked at.
- The changes were read in full before the author's answer, but for the tests in `algorithm.rs`.

## Inputs and results

| Old finding | What was run | Old | New |
|---|---|---|---|
| UA-1 = UB-1 = V-2 | 17 spellings of a quoted secret in a command: `\"`, doubled, backtick, `\u0022`, `&quot;`, joined, lists | most shown | all masked |
| UB-2, UB-3 = UA-2, XA-3 | tabs; `curl -u` with digits, variable, empty user; `withPassword` and nine relatives | shown | masked, but for two numbers (`1234:87654321`), as documented |
| UA-3 | five forms of `PWD={...}` | shown | four masked; `Password={tiger.lily}` and `PWD = {x}` still shown |
| XA-4, XA-6, SA-4 | seven forms | five shown | masked |
| UB-4 | two files with an invisible character in the name | masked | masked: the lead found no input that tells the versions apart in a scan. UB's 9,000 generated files say that it is better |
| UA-4, UA-5, UB-5, XA-7, V-3, V-8 | 32 forms | 31 shown | 30 masked; `PWD = {x}` and the end of `IDENTIFIED BY tiger-lily` are shown |
| V-1 | 1.9 MB in the old form, four other shapes | 35 s in the last review | 0.2 to 0.4 s, counted |
| XR-1 | zip of 15.6 KB with 140 members | 44 s in the last review | 9.6 s, counted |
| HB-1 | 5,700 keys of 28 operators, 217 KB | 26.6 s | 5.7 s, counted (busy machine); but see KX-1 |
| XS-1 | nested lists in `dynamic`, module, locals | missed | found; but see LEAD-2 |
| SA-1, XS-2 | 15 server entries through `policy check` | 6 pass wrongly | none passes; but see KR-2 |
| XS-3 | `PREFIX`, `prefix`, `DESTDIR`, `XDG_CONFIG_DIRS` | "pinned" | not pinned. `HOME` and its relatives stay pinned, which the documents say |
| V-6 | `context_servers` in two YAML files and one TOML file | "complete" | counted, incomplete |
| XA-1, XA-2, XA-5, SA-2 | the old inputs | missed | found, or counted (SA-2) |
| PB-1, PB-4, XG-1, XG-3 | versions and suites; 3DES 168 to 56 and 112; ECDSA 192 to 160; AES 256 to 128 | exit 0 | exit 1 |
| PB-2 | 5 names with an OID, 17 with RFC, ISO, CVE; 19 names read alone | exit 0, wrong size | exit 1, right size |
| PB-3 | 100,000 occurrences; 12,000 long names (3.6 MB) | | 1.3 s; 7.2 s; but see XP-3 |
| XG-2 = V-5 | SHA-3 and HMAC-SHA3 512 to 256 and back | wrong way round | "worsened" with priority `info`; back is unchanged |
| V-4 | curve with `urn:oid:`, P-384 to P-192 | exit 0 | exit 1 |
| RA-1 = XR-3, XR-2 | four kinds of long names; PE header at 0xffe, 0x1000, 0x9000 | not counted, not seen | counted, seen |
| CB-2 | each of three findings, one of them suppressed, taken out of a report | no word | "may have been taken out" |

## LEAD-2, low, older, list B

`version_template` in `.tf.json` as a list of texts (`["${var.t}"]`) gives the default algorithm and "complete"; a text in two lists gives nothing and "complete". The answer to XS-1 says that such a value is counted.

## Mistakes of the lead

One check of server entries gave exit 1 for all of them, because the folder had no source file and the scan was incomplete for that reason. The same made `context_servers` look counted in the old version. Both were repeated with a source file; the results here are from those runs. The first zips for SX-1 were stopped by the limit of the ratio and showed nothing; they were built again.
