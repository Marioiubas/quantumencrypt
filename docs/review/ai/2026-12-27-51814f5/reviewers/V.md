# V: lead of the review, own checks

Reviewer: an AI session. No human reviewed anything here.
Pin `51814f58459c` ("new"), compared with `6edadcd` ("old") and `b6f67ba` ("older"). No product code was changed. The finding numbers are those of this review, unless "last review" stands beside them.

## An error of mine, and its repair

The first programs that I built for "old" and "older" were byte for byte the program of "new", because three worktrees shared one target directory. RX, RA and SX noticed it, each alone. I removed the wrong programs, built again with one target directory for each version, and told all seven reviewers that comparisons made before were void. Every report says that it threw them away or repeated them. SHA-256 (first 12 digits) of what was used in the end:

| Program | new | old | older |
|---|---|---|---|
| `aegisq` (`ast`, `experimental-ai`) | `46c71e5fb9fc` | `3b91b3726f7c` | `4598bd330d3d` |
| driver for the masking | `028ff5061788` | `c365868c68b4` | `9fe2206041f4` |

## Pin

- `cargo xtask candidate`: 214 files, digest `bab3e40d326ffc0cfe75d3d111677bf9800bab93a94fd295d96d3d894078f5bd`, as stated.
- All 59 hashes of `dev2x-51814f5.sha256` match the working tree. Between the pin and `f8b8687` only documents differ.
- 52 paths equal `6edadcd`, and for each there is an approval of exactly that hash in the ledger or in an earlier `ledger-entries.toml`.
- `kms/terraform.rs` differs from `6edadcd` only inside its test module.

## Read

The places of the code that the findings name, with what is around them, and the changed tests for them. I did not read the seven files from the first line to the last: the reviewers' reports say what they read. RESPONSE.md of the last review was read only when all seven reports were in.

## Old findings, own runs

| Finding of the last review | What I saw |
|---|---|
| MA-1, MA-3, MA-4, MX-1, MA-6 (`-cipher`), MA-2 (`-ptiger-lily`) | hidden in new, shown in old (MA-6: name kept) |
| MA-2, the rest | `$DB -psecret`, `-ptiger-key`, `-pSecret123`, `-ppassword1` after `mysql …; openssl …;` are still shown; older hid them |
| SX-2, SX-3, SX-4 | the reported inputs are found in new and older, not in old |
| SA-4, SX-7 | the reported inputs: exit 1 in new, 0 in old and older; the controls give 0 |
| RX-1 | RSA to `PKCS#1 v2.2 (RFC 8017)`, DH to `RFC 7919`, AES 256 to `512`, RSA to `99999`: exit 1 in new and older, 0 in old. BLAKE2b 224 to 256: 0 |
| RA-1 | a waiver for `AES-128-OTHER` covers nothing; one for `AES-128-XTS` covers XTS only |
| RX-3 | Rijndael, AES cipher, CMAC, Wrap, EAX and `128,256` hit `AES-128*` in new, not in old or older |
| RX-2 | a target that is an algorithm: fixed. A library, the key itself, a chain: exit 0 in all three |

I had no input for SA-1 = SX-1 of the last review, which is withheld; SA and SX tested the class.

## Findings of this review, repeated by me

- **Repeated:** RX-1 = RA-1n, RX-2, SX-1 = SA-1, SX-2 = SA-2, SA-3, SA-4, SA-5, MA13-1 = MB-1 = MX-1, MA13-2 = MB-2, MA13-4, MB-3, MX-2, MX-3, RX-3, RX-4 = RA-4n (the occurrences), RX-6 = RA-3n, RA-2n.
- **Partly:** MX-4. The list form and `Map<String, u8>=` are shown in all three programs; `password: &pw tigerlily9` was hidden in my run, while MB and MX saw other values after `&pw` shown.
- **By reading only:** MB-4.
- **Not repeated:** RX-5, RA-5n, RA-6n, SX-3, SX-4, SX-5, SX-6 = SA-6, SX-7, SA-7, MA13-3, the 99,000 certificates of RA-4n, the large generated runs, all timings.

For SX-2 I ran `uvx` 0.14.0 in a throwaway environment with a harmless package of my own: `uvx --from "good @ 1.2.3" good` ran the code of the local directory `./1.2.3`. `--from good@1.2.3` and `good@1.2.3` went to the registry. For `--with good@1.2.3` I saw only that the policy passes, not what `uvx` does with it. The session of SA was not permitted to run `uvx`; I had run it before that report came in.

## Not checked

The held-out and independent corpus, sign-off files, Windows, `scripts/verify.sh` (not to be run here), the test suite as a whole. No suggested fix was built.
