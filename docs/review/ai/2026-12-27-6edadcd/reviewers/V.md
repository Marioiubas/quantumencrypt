# V: lead of the review, own checks

Reviewer: an AI session. No human reviewed anything here.
Pin `6edadcd89b45`, compared with `b6f67ba5c9fd` and, where it matters, with `7691e3b`.
Programs of all three were built in throwaway copies (features `ast`, `experimental-ai`). No product code was changed.

## Pin

- `cargo xtask candidate`: 213 files, digest `cdb5ceaf…4631`, as stated.
- All 59 paths of `docs/review/packages/dev2x-6edadcd.sha256` match the working tree. `git diff 6edadcd HEAD -- crates vendor` is empty.
- 52 of the 59 are byte for byte those of the last review; 7 changed.
- `kms/terraform.rs` differs from the last candidate only inside its test module.

## Read

The whole difference to `b6f67ba` in `crates`, `vendor` and `testing`. In the files themselves: the changed functions with what is around them and what calls them (untrusted.rs 1560-1710, cbom_in.rs 700-960 and 1520-1560, diff.rs 790-960, beside.rs 1-260, nesting.rs 60-187, mcp.rs 2050-2230 and 2700-2760, and the reader of object keys in `parser/expr.rs`). I did not read the seven files from the first line to the last; the reviewers' reports say what they read.

## Old findings, own runs (old = b6f67ba, new = pin)

| Finding | Result | What I saw |
|---|---|---|
| UA-1 | fixed | The reported inputs are hidden. Forms whose inner name is no secret name are still shown, in all three programs: `md5('MY_TOKEN={"value": "tigerlily"}')`, `DB_PASSWORDS={"bob": "tigerlily"}`, `DB_SECRETS={"password": ["tigerlily", "x"]}` |
| XU-1 = UB-2, UA-2 | reported inputs fixed, but the fix shows others that were hidden | see MA-3 and MA-4. `password: tiger9lily=foo(1)` and `password: tiger9lily =x9` are still shown, as before |
| XU-2 = UA-4 | fixed | Still shown, as before: double quotes inside backticks |
| UB-1 = XU-6 | fixed | Still shown, as before: after `and`, `or`, `if`, `new` |
| UA-3 | fixed | |
| XU-3 | partly | `; openssl` and `&& openssl` are right. `; sudo openssl`, `/usr/bin/openssl` and ` ;openssl` still are not |
| XP-1 = PB-4 | fixed | Size given, then not given: exit 0 before, exit 1 now (RSA, ECDSA, DH, RSASSA-PSS). A signature of a certificate that is gone: the same |
| XP-2 | partly | A deny rule on `AES-128*` and the pack see eleven modes. I did not try waivers; RA did (RA-1). AES-GMAC, AES-CMAC, key wrap, EAX and a size written as a set are not covered, as before |
| XP-3 | fixed | 27.8 s before, 0.1 s now; the second form over 40 s, now 0.8 s |
| XP-5 | partly | Eleven forms of the key without `algorithmRef`, three kinds of rule. With a reference that leads to no algorithm it is not (RX-2) |
| XP-6 | fixed; answer accepted | `crypto/**` no longer matches. Patterns that begin with `*` do, and docs/SECURITY_ASSUMPTIONS.md says so |
| PB-2 = PA-1 = XP-7 | fixed | Level 5 to 1 is "worsened" for ML-KEM, ML-DSA, SLH-DSA, Falcon, AES-256, HMAC and SHA-512. A level that is no longer given is not listed |
| PA-2 | fixed | Both directions |
| KX-1, KR-3 | reported inputs fixed; the limit is not a bound (SA-1) | Object keys whose member names are objects: 252 KB 1.8 s, 504 KB 7.4 s, 2.0 MB over 70 s before; 0.1 s and "incomplete" now. A small file of that kind is still read |
| KR-2 | reported inputs fixed; see SA-4 | `--sse=${URL}`, `--streamableHttp=$URL`, `-s=${URL}`: exit 0 before, 1 now. Ports and headers with a variable still pass, rightly |
| KX-2 = KR-1 | fixed | `mcp_proxy`, `MCP-Proxy`, with `--from`, `pipx run`, `uv tool run` |
| SX-2 | fixed; the fix loses others (new SX-2) | Still lost, as before: `//see <?php foo(1)` (no blank after the sign and a call behind the tag) |
| SX-3 | fixed for Kotlin, Java, C, PHP | JavaScript with `--no-syntax` is not done, as the author says |
| LEAD-2 / XS-1 | answer accepted | docs/SECURITY_ASSUMPTIONS.md names what is not counted |
| XG-1 | answer accepted | The stated level is kept where it is lower; STABILITY.md says where it does not hold |

## The findings of MA, checked by me

I repeated MA-1 to MA-6 with a small program that calls `mask_secrets`, on the old and the new source. MA-1 and MA-3 I also saw in the output of `scan --format json`. All hold. One correction: `# password: value=correct horse battery …` in a comment of Python was shown by the old program too, for another reason; `authorization: header=Bearer …` and `password: Option<String>=…` were hidden before and are shown now.

## The findings of the other reviewers, checked by me

Repeated on both programs, with the result that the report states: MB-1 to MB-4; MX-1 to MX-5 and MX-7, MX-1 also in the JSON output of a scan; SX-1 to SX-6, SX-9, SX-7 and SX-8 as far as `policy check` goes; SA-1 to SA-5; RA-1 to RA-6; RX-1 to RX-3 (three of the names of RX-3).
Not repeated: that `uvx` builds the local directory (SX-7), the patches of MB and MX, RA-7 in full, RA-8, SA-7 to SA-9, RX-5, RX-6, and the large numbers of generated inputs.
For SA-1 = SX-1 I saw the time double with each step of the input, in both programs, and stopped at 50 s. The input is not written here (see U4).

## Speed

Sixteen repeated units of 20 to 80 KB through `mask_secrets`: linear, and about as fast as before.

## `testing/growth.rs` (outside the pin)

The change sleeps for half a second before the attempts from the fifth on. The sleep is not in the measured time. The line at 8 and the sixteen attempts are the same. Code that is really quadratic fails every attempt, with or without the pause. **It does not weaken the test.**

## Not checked

The author's `verify.sh`, the hosted CI and the hosted fuzzing were not repeated. No fuzzing beyond the random lines of MA. HTML and SARIF output were not looked at one by one.
