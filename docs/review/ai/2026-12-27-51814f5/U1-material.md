# U1: masking of secrets

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `51814f58459c8dfa985eb94c313ce973f59638e5b9ebd71bca26752f473594af` ("new"), compared with `6edadcd` ("old") and `b6f67ba` ("older"). Reports: [MA](reviewers/MA.md), [MB](reviewers/MB.md), [MX](reviewers/MX.md) (adversary), [V](reviewers/V.md) (lead).

## Verdict

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-core/src/untrusted.rs` | `b202ba30c131f713d2f0fc044d7d15d0003c9ee0addeceb22dfb9a02e60e505b` | **approved** | none | list B: MA13-1 = MB-1 = MX-1, MA13-2 = MB-2, MX-3, MB-4 low; MA13-3, MA13-4, MB-3, MX-2, MX-4 info |

`material.rs`, `material/shapes.rs` and `recognised.rs` are unchanged and were approved earlier.

## Read and checked

MA read all product code of the file, parts of it less closely. MB read nearly all and skimmed tables of names. MX read the difference and about half of the file. By reading, the new way to mask what the old rule and the older rule mask covers both; generated texts agree.

| Reviewer | New against old and older |
|---|---|
| MA | 1,000,000 generated lines: 2 show what old hid (MA13-3), 699 are of the kind MA13-1. 118,446 real lines: none shows more |
| MB | 557,025 real, 1,000,000 generated and 900,000 altered lines, 4,553 files: none shows more than old; 7 generated lines more than older |
| MX | 2.3 million generated texts: 2 show more than old, 101 more than older |

No panic, and time grows with the length of the text.

## List A

None.

## List B

- **MA13-1 = MB-1 = MX-1, low, older (old has it, older hid it).** `untrusted.rs:2050-2054`. `mysql -u root; openssl version; $DB -pSecret123 shop` shows `-pSecret123`. After `openssl`, a word that sounds like the name of a secret is taken for an option. It needs `mysql`, then `openssl`, then a client that is only a variable or a path. **Fix:** leave alone only options that `openssl` has (`-pass`, `-passin`, `-passout`, `-psk`, `-proxy_pass`, …).
- **MA13-2 = MB-2, low, new against old (older had it).** Same place. `mysqldump db | openssl enc -aes-256-cbc -pbkdf2 -k tigerlily` becomes `-p[REDACTED] -k [REDACTED]`. No secret is shown, but the name of an algorithm goes. The same list of options is the fix, with `-pbkdf2`, `-pubin`, `-pubout`, `-pkeyopt` and the like.
- **MX-3, low, older.** `docker run -e "DB_PASSWORD=tiger lily" img` shows `lily`: the value ends at the first blank although a quotation mark opens before the name. The head of the module does not list it.
- **MB-4, low, by reading.** `crates/aegisq-cli/src/cmd/policy_test.rs:177, 207` cleans paths with `is_control` only and writes SARIF without `json_document` (feature `experimental-data-policy`).
- **MA13-4 and MX-4, info, older.** `token: std::map<a,b>=tiger-lily`, `password: [tiger-lily, 9lily]`, `password: Map<String, u8>=tiger-lily`, and some values behind a YAML anchor (`&pw`) are shown.
- **MA13-3 and MX-2, info, new.** `mysql x; /usr/bin/openssl kdf -pkeyopt key:a9&&password tiger9lily` shows `tiger9lily`, which old hid by luck. No real command looks so.
- **MB-3, info, new.** `mysql -h db -psecret shop` hides `shop` too. The safe side.

Do the first two if a new candidate is made anyway: it is one list in one place. They are no reason for one.

## Old findings

MA-1, MA-3 = MB-2 = MX-3, MA-4 = MX-2 and MX-1 = MB-1 = MA-5: **fixed**. MA-6: **fixed** for `-cipher` and `-ciphersuites`; MA13-2 is the same cause. MA-2 = MB-3 = MX-7: **partly**, MA13-1 is left. MX-4 and MX-5 are written down in the head of the module: accepted.

## Not checked

`untrusted/tests.rs`, Windows, every writer of the workspace.
