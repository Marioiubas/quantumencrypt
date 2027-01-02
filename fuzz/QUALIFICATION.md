# Which fuzzing hours count

The requirement is unchanged: 24 CPU-hours per target with no open crash, for all 40 targets, 960 CPU-hours in all (docs/PLAN_1.0.md, 09-02). On 2026-12-25 `ast_answer` became the 38th target, and `scan_file` and `redact` the 39th and 40th; counts below from before that say 37 and 888, or 38 and 912. This page says which hours count towards it. The rules follow the owner's decisions of 2026-12-22:

- "Count independently measured CPU-hours on trusted workers, including remote workers with appropriate monitoring."
- ComputeMesh is used "for bug discovery, but keep its self-reported hours separate".

`cargo xtask fuzz-ledger status` applies them (`xtask/src/fuzz_basis.rs`) and writes both numbers to [STATUS.md](STATUS.md): **recorded** hours, everything in the ledgers, and **qualifying** hours.

## The rules

A target's time in a ledger counts only if all of these hold:

| | Rule | What checks it |
|---|---|---|
| 1 | The ledger is not a ComputeMesh one | `event` |
| 2 | The CPU time was measured from outside the fuzzer | `cpu_seconds` and `wall_seconds`, which `fuzz-ledger run --bin-dir` takes from the kernel's account of the process (`/proc/PID/stat`). The time libFuzzer reports about itself does not count |
| 3 | The implementation is the frozen candidate | `implementation_sha256` equals the digest of [docs/CANDIDATE.md](../docs/CANDIDATE.md) |
| 4 | The worker is trusted | It is listed in [WORKERS.toml](WORKERS.toml), which only the owner edits |
| 5 | The run ended well | Exit status 0 |
| 6 | A remote worker was monitored | An outside record covers the time (below) |
| 7 | The run is counted once | Its run ID and target, and its worker, start, end and binary, so a copy under another run ID is found |

What counts is the smallest of the CPU time, the elapsed time and, for a remote worker, the time the monitor saw. A target qualifies at 24 such hours **and** with no crash recorded at the candidate, whoever found it: a crash found on a ComputeMesh worker blocks a target too. One target's surplus never makes up for another.

## Remote workers

A remote worker's own ledger is a claim. It counts only where somebody other than the job recorded the run. One kind is implemented, `github-hosted`: GitHub's own record of the run's jobs, saved as `fuzz/ledgers/monitor/RUN.ATTEMPT.json`:

```sh
gh api "repos/OWNER/REPO/actions/runs/RUN/attempts/ATTEMPT/jobs?per_page=100" > fuzz/ledgers/monitor/RUN.ATTEMPT.json
```

The record must show exactly one job `Fuzz <target>` of that run and attempt, at the ledger's commit, that succeeded on a runner of the group "GitHub Actions", with exactly one fuzzing step. The time counted is never more than that step took. Another kind of remote worker needs its own check in `fuzz_basis.rs` before it can be listed.

## Limits

- **The monitor sees the step, not the process.** GitHub's record shows that the step ran that long at that commit. That the step spent the time fuzzing follows from the workflow file at that commit, which a reviewer can read.
- **The records are not signed.** The committed JSON was downloaded by whoever added it. Fetching it again from GitHub is the check, while GitHub keeps the run.
- **A `local` worker has no outside monitor.** Listing one means that the owner vouches for the machine and for who can write its ledgers.
- **The CPU time is a lower bound by up to one clock tick** (10 ms), and includes the fuzzer's start-up.
- **Hours measure effort.** They do not show that the code has no bugs.
- **The nightly compiler and the harnesses are not part of the implementation digest.** The commit in each ledger names the harnesses; the compiler is in the job's log.

## State on 2027-01-02, twenty-sixth candidate

3,527.61 hours are recorded and **599.16 of 960 qualify**, 0 of 40 targets at 24 hours.

| Run at this candidate | Seconds a target | Result |
|---|---:|---|
| Long 1, [53100429510](https://github.com/Marioiubas/quantumencrypt/actions/runs/53100429510) | 18,000 | All 40 targets finished without a crash; 199.73 CPU-hours, at least 4.94 for each |
| Long 2, [53134299758](https://github.com/Marioiubas/quantumencrypt/actions/runs/53134299758) | 18,000 | All 40 targets finished without a crash; 199.72 CPU-hours, at least 4.95 for each |
| Long 3, [53196525624](https://github.com/Marioiubas/quantumencrypt/actions/runs/53196525624) | 18,000 | All 40 targets finished without a crash; 199.71 CPU-hours, at least 4.94 for each |

**Why it replaced the twenty-fifth.** The second long run of the twenty-fifth candidate, `e7f854c` ([53010463673](https://github.com/Marioiubas/quantumencrypt/actions/runs/53010463673)), stopped `data_policy` after 4.2 hours. The other 39 targets finished without a crash.

**What it found:** a check that was wrong, not a fault of the product. The input is a data policy with a mistake in it. AegisQ refuses it and names the flow with the mistake by its id, which here ends like the name of a secret: `flow 'se-outpasswd': match.destination[0]: the only named set is *external`. The target looks for credentials in such an error, by the same shapes that AegisQ refuses in a policy. A name of a secret, a colon and a text of eight characters is one of them. The error holds nothing of the file but the id, and an id may be any word. The check now leaves out the colon between an id and the words of AegisQ behind it, and looks for every shape as before. Input: `corpus/data_policy/regression-id-before-a-colon`, a small one made by hand.

**What it no longer sees:** a value quoted straight behind the id, if it is one word of small letters only (`flow 'db-passwd': correcthorse`), also with digits in brackets at its end; and the credentials of HTTP basic authentication behind an entry with the id `authorization`. No error of today writes a value there. The AI review of this candidate found the last two (B-51, [summary](../docs/review/ai/2027-01-01-f669860/SUMMARY.md)). In any other place of an error all shapes are found as before.

Checked before the pin: the input found passes. A new test gives every entry of the example documents the name of a secret and breaks each line in each of several ways; of the 747 different errors, 34 have the form of an assignment, and none gives a false alarm. (With the keys that the review missed in it, B-53, it is 1,059 and 100 now, and still none.) That test found the same mistake for the rules of `[[crypto.rule]]` before the fuzzer did. With a fault planted that quotes the value in the error, and the refusal of credentials taken out, the check failed for a password and for an access key.

The check of `kms_json` was made stricter at the same time, as the AI review of `e7f854c` proposed (B-50): an export with the mark of a tar at byte 257 is compared again. The review had tried this on 248,383 files without a false alarm.

The checks are part of the frozen implementation, so this makes the twenty-sixth candidate, `f669860`, and the count starts again from zero.

## The twenty-fifth candidate, 2026-12-31

It was the frozen one for a day. 394.42 hours had qualified at it when it was replaced.

| Run at that candidate | Seconds a target | Result |
|---|---:|---|
| Long 1, [52950542134](https://github.com/Marioiubas/quantumencrypt/actions/runs/52950542134) | 18,000 | All 40 targets finished without a crash |
| Long 2, [53010463673](https://github.com/Marioiubas/quantumencrypt/actions/runs/53010463673) | 18,000 | 39 targets finished without a crash; `data_policy` stopped after 4.2 hours |
| Long 3, [53054318600](https://github.com/Marioiubas/quantumencrypt/actions/runs/53054318600) | 18,000 | All 40 targets finished without a crash; 199.73 CPU-hours. It was running when the candidate was replaced, so its hours count for no later candidate |

The first long run of the twenty-fourth candidate, `69b9e4f` ([52909056128](https://github.com/Marioiubas/quantumencrypt/actions/runs/52909056128)), stopped `kms_json` after two and a quarter hours. The other 39 targets finished without a crash. The hours of that run are recorded and count for nothing here.

**What it found:** a check that was wrong, not a fault of the product. The input starts as a Java class file, goes on with a list of Google keys, and ends as a zip archive. A scan reads the three one after the other and reports the key. Named with `--kms-export`, the same file is read as one export from its first byte; it is none, and AegisQ says so and counts it as not read. The target asked for the same number of keys from both. It asks that no longer of a file that starts as another format (a key store, a class file, an executable, a tar). For every other file, one with a zip archive behind the export too, it asks as before. Input: `corpus/kms_json/regression-export-behind-a-class-file`, a small one made by hand.

Checked before the pin: the input found passes; the old check fails on the new test; 1,493,744 files put together from exports, archives, executables and the kept inputs gave no false alarm; and with a fault planted that loses one key of a named export, the check failed for 36,440 of 535,571 such files.

The checks are part of the frozen implementation, so this makes the twenty-fifth candidate, `e7f854c`, and the count starts again from zero.

## The twenty-fourth candidate, 2026-12-31

It was the frozen one for about three hours. The fifth long run of the twenty-third candidate, `a26df37`, stopped `scan_file` after two and a half hours.

**What it found:** in Ruby, a call without brackets can have a quotation mark at the end of its line as its argument, when the text goes on in the next line (`OpenSSL::Digest.new "`). Whether that argument is a literal was asked by a subtraction, one less two. A build that checks arithmetic, such as the ones for fuzzing and for tests, stops there. The scan catches this, counts the file as not read and calls itself incomplete, so nothing was reported as clean; but nothing in that file was reported either. A release build does not check, and reads the file as it should: the number that comes out equals no length. The fault came with `06be580` of 2026-12-25; none of the 35 recorded hours of `scan_file` met it. Input: `corpus/scan_file/regression-quotation-mark-alone`.

A new test, `tests/cut_short.rs` of aegisq-discovery, looks for more of the kind: calls in eleven kinds of source file, and every kept input of `scan_file`, cut off at each place, with signs behind it. It finds this fault in two seconds on the old code. On the fixed code a longer search found no other: 27.7 million scans of calls with up to three signs behind each place, and each input of `scan_file` cut and changed at every byte.

The fix makes the twenty-fourth candidate, `69b9e4f`, so the count starts again from zero.

## The twenty-third candidate, 2026-12-29 to 2026-12-31

800.87 hours had qualified for `a26df37` when it was replaced, about 20 for each target and 15 for `ast_ts` and `elf_pe`. They count no longer.

| Run at this candidate | Seconds a target | Result |
|---|---:|---|
| Short, [52607738841](https://github.com/Marioiubas/quantumencrypt/actions/runs/52607738841) | 900, then `minimise` | All 40 targets finished without a crash |
| Long 1, [52621543832](https://github.com/Marioiubas/quantumencrypt/actions/runs/52621543832) | 18,000 | All 40 targets finished without a crash |
| Long 2, [52674687651](https://github.com/Marioiubas/quantumencrypt/actions/runs/52674687651) | 18,000 | 38 targets finished without a crash. `ast_ts` and `elf_pe` were lost, see below |
| Long 3, [52720390224](https://github.com/Marioiubas/quantumencrypt/actions/runs/52720390224) | 18,000 | All 40 targets finished without a crash |
| Long 4, [52775983702](https://github.com/Marioiubas/quantumencrypt/actions/runs/52775983702) | 18,000 | All 40 targets finished without a crash |
| Long 5, [52844591346](https://github.com/Marioiubas/quantumencrypt/actions/runs/52844591346) | 18,000 | `scan_file` found the fault above after 2.5 hours. The other 39 targets finished without a crash |

**Two jobs of the second long run were lost.** GitHub ended `ast_ts` and `elf_pe` with "The hosted runner lost communication with the server", at different times. No log, no input and no hours were kept, so neither gets hours from that run and both need one more. The cause is not known. GitHub names a lost network and a machine short of memory or processor time as possible causes. Against memory: the fuzzer ends itself at 2 GB, or at one allocation over 256 MB, and in the first long run the two peaked at 1,339 MB and 850 MB. A crash of the fuzzer would have left a log and the input. But which input was running cannot be known, so this is an open observation, not a clean result. In the third long run both finished without a crash.

## State on 2026-12-29, sixth candidate of the day

1,131.65 hours are recorded and **0 of 960 qualify**. The AI review of the twenty-second candidate, `f087e3f`, found one fault, an old one ([its summary](../docs/review/ai/2026-12-29-f087e3f/SUMMARY.md)): a call in C# with many parts was not reported as chosen at run time where its class is written by a name of `using`. No target sees that: `scan_file` knows no combination of parts. Tests hold it now.

The fix makes the twenty-third candidate, `a26df37`, so the count starts again from zero.

**The short run of the twenty-second** ([run 52582830544](https://github.com/Marioiubas/quantumencrypt/actions/runs/52582830544), 900 s a target, then `minimise`): all 40 targets finished without a crash. Of the 33 that had finished by 19:20 UTC, three tried no new input, since reading the kept inputs took all their time: `ast_go`, `ast_java` and `config_tls`; the other seven were not looked at for this.

This time the code did not run on the author's machine before it was pushed: what changed is one line for C# with `#if`, and the short run on GitHub comes before any long one. The AI review of the change asked for no further one ([its summary](../docs/review/ai/2026-12-29-a26df37/SUMMARY.md)).

## State on 2026-12-29, fifth candidate of the day

1,131.65 hours are recorded and **0 of 960 qualify**. The AI review of the twenty-first candidate, `c259816`, found two faults that came from the last fixes ([its summary](../docs/review/ai/2026-12-29-c259816/SUMMARY.md)): a secret in the literal after an escaped quotation mark was shown, and a call in C# with many parts was no longer reported as chosen at run time without syntax analysis. No target sees either: `redact` does not compare with an older version, and `scan_file` knows no combination of parts. Tests hold both now.

The fix makes the twenty-second candidate, `f087e3f`, so the count starts again from zero.

**The short run of the twenty-first** ([run 52538409511](https://github.com/Marioiubas/quantumencrypt/actions/runs/52538409511), 900 s a target, then `minimise`) ended without a crash. 10 of the 40 targets tried no new input, since reading the kept inputs took all their time: `ast_answer`, the seven that parse source code, `scan_file` and `suppress_apply`. The reduction left 440,898 of 461,817 inputs, so the kept inputs are now about as few as they get, and 900 seconds are too short for these ten.

Before it was pushed, exactly this code ran on the author's machine: all 40 targets for 90 seconds each, `redact` for 1,800 seconds more (91,297 inputs), `scan_file` for 1,200 (98,826) and eleven others for 600. These runs start from the small committed corpus, so nearly all of their inputs are new. There was no crash. The targets that parse source code tried between 500 and 2,100 inputs each in the 90 seconds, and `ast_csharp` 16,498 in its 600, so for them this says little. These runs count no hours.

**One input was slow:** a damaged Python file of 6 KB with deep nesting took `ast_python` 12 seconds, and 27 when it was run again alone. The analysis looks at its limit of 750 ms after every 16 nodes, and here the work for 16 nodes takes many seconds in the instrumented build. The program itself gives up after 1.4 seconds (debug build), says that the file was read with line rules only, and calls the scan incomplete; its parser process is stopped after 5 seconds in any case. `540d041` behaves the same, so this is not new, and nothing was changed for it. In a long run such inputs cost time, but fail nothing.

## State on 2026-12-29, fourth candidate of the day

1,131.65 hours are recorded and **0 of 960 qualify**. The AI review of the twentieth candidate, `ace308a`, found three faults that came from the last fixes ([its summary](../docs/review/ai/2026-12-29-ace308a/SUMMARY.md)): time that grows with the square of the number of empty `#elif` parts in C#, a secret after `%20` that was taken for a format, and a call whose parts were not all read without that being said. The first takes an input of some 100 KB to be seen, and the inputs of a run are far shorter. No target sees the other two. Tests hold all three now.

The fix makes the twenty-first candidate, `c259816`, so the count starts again from zero.

**The short run of the twentieth** ([run 52499368783](https://github.com/Marioiubas/quantumencrypt/actions/runs/52499368783), 900 s a target, then `minimise`): at 13:10 UTC, 31 of the 40 targets had finished, without a crash. The other nine (the seven slow ones that parse source code, `config_tls` and `suppress_apply`) were still at work, eight of them on the reduction. Of the 31, four tried no new input, since reading the kept inputs took all their time: `ast_answer`, `config_ssh`, `oci` and `scan_file`. The reduction left 316,606 of 1,972,543 inputs for the 31, about one in six, so later runs spend less of their time on reading. The other nine ended without a crash later. None of them had tried a new input either, so it was 13 of 40; their reduction kept between 26% and 56% of the inputs.

Before it was pushed, exactly this code ran on the author's machine: all 40 targets for 90 seconds each, `redact` for 1,800 seconds more (95,172 inputs), `scan_file` for 1,200 (106,322) and eleven others for 600. These runs start from the small committed corpus, so nearly all of their inputs are new. There was no crash and no input that took too long. The targets that parse source code tried between 850 and 3,200 inputs each in the 90 seconds, and `ast_csharp` 10,463 in its 600, so for them this says little. These runs count no hours.

## State on 2026-12-29, third candidate of the day

1,131.65 hours are recorded and **0 of 960 qualify**. The AI review of the nineteenth candidate, `540d041`, found two faults that came from the last fixes ([its summary](../docs/review/ai/2026-12-29-540d041/SUMMARY.md)): in C#, a call in an `#elif` part could be lost, and what follows an AWS access key ID in a `Bearer` token was shown. No fuzz target sees either: `scan_file` has no second reading to compare with, and `redact` does not compare with an older version. Tests hold both now, one of which compares generated C# with every combination of its parts.

The fix makes the twentieth candidate, `ace308a`, so the count starts again from zero.

**The short run of the nineteenth** ([run 52463748321](https://github.com/Marioiubas/quantumencrypt/actions/runs/52463748321), 900 s a target): all 41 jobs ended without a crash, but **13 of the 40 targets tried no new input**: `ast_answer`, `ast_csharp`, `ast_go`, `ast_java`, `ast_python`, `ast_rust`, `ast_ts`, `ast_wrappers`, `config_ssh`, `config_tls`, `oci`, `scan_file` and `suppress_apply`. A run first reads the inputs that earlier runs kept, and the fuzzer looks at its time limit only after that. For these targets the reading alone took longer than the 900 seconds; for `ast_python`, with 18,901 inputs, it took 7,697. So for them the run was a replay of old inputs on new code. Short runs of earlier candidates had the same weakness, and "without a crash" said more here than it should have.

**What this means for the hours.** The time of that reading is in the recorded hours, since the process is busy with the target. In the long run below it was about 111 of the 300 minutes for `ast_python`, about 50 for `ast_csharp`, `ast_rust`, `ast_go`, `ast_ts` and `suppress_apply`, and under 40 for the others (from the fuzzer's own rounded rate). It grows with each run. Therefore the kept inputs are reduced to those that add coverage before the next campaign (`minimise`), and the log of each job shows where the reading ended.

Before it was pushed, exactly this code ran on the author's machine: all 40 targets for 90 seconds each, `redact` for 1,800 seconds more (141,310 inputs), `scan_file` for 1,200 (115,037), `ast_python` for 900 (31,054) and eleven others for 600. These runs start from the small committed corpus, so nearly all of their inputs are new. There was no crash and no input that took too long. The targets that parse source code tried between 900 and 2,500 inputs each in the 90 seconds, and `ast_csharp` 13,208 in its 600, so for them this says little. These runs count no hours.

## State on 2026-12-29, second candidate of the day

1,131.65 hours are recorded and **0 of 960 qualify**. The AI review of the eighteenth candidate, `a05e150`, found that `redact` stops on `a%2feyJhbGciOi7`: a token with a known prefix right beside `%2f`, `%2b`, `%3d` or `\u002f` was shown ([its summary](../docs/review/ai/2026-12-29-a05e150/SUMMARY.md)). The local round below had not found it in 138,882 inputs. The check was right, so the masking rules changed and the check did not. Inputs: `corpus/redact/regression-*` with `token`, `padding`, `two-values` and `escaped-address` in the name.

The fix makes the nineteenth candidate, `540d041`, so the count starts again from zero.

**The long run of the seventeenth candidate**, `876d2dd` ([run 52404689155](https://github.com/Marioiubas/quantumencrypt/actions/runs/52404689155), 18,000 s a target), ended: all 40 targets ran five hours without a crash. Its 200.01 hours are recorded and do not qualify. `redact` ran those five hours without finding the value beside `%3d` that the AI review of that candidate had found by reading, and on which its check stops. So a clean run of this target says little about spellings that are rare in its inputs.

**The short run of the eighteenth** ([run 52432148961](https://github.com/Marioiubas/quantumencrypt/actions/runs/52432148961)) tested nothing: no target could be built. The workflow took the newest nightly compiler, and the one of 2026-12-29 (`543beefeb`) does not compile `asn1-rs` 0.6.2, a published package that AegisQ uses. The workflow names a nightly by date now, 2026-12-28, which is the one of the long run above. A later compiler needs a change here, and if the same reaches the stable compiler, a newer `asn1-rs`.

Before it was pushed, exactly this code ran on the author's machine: all 40 targets for 90 seconds each, `redact` for 1,800 seconds more (131,326 inputs), `scan_file` for 1,200 (99,190) and eleven others for 600. There was no crash and no input that took too long. The targets that parse source code tried between 1,400 and 4,100 inputs each in the 90 seconds, and `ast_csharp` 10,804 in its 600, so for them this says little. These runs count no hours.

## State on 2026-12-29, first candidate of the day

931.64 hours are recorded and **0 of 960 qualify**. The AI review of the seventeenth candidate, `876d2dd`, found by reading and by its own generator what the target `redact` had not found in 15 minutes on GitHub: a value next to `%2f`, `%2b` or `%3d` could be shown, and the target stops on it ([its summary](../docs/review/ai/2026-12-28-876d2dd/SUMMARY.md)). Inputs: `corpus/redact/regression-*-escape`. The check of the target is stricter now: it also reads the run after such an escape, and it found one more form.

The fix makes the eighteenth candidate, `a05e150`, so the count starts again from zero. A first long run of the seventeenth ([run 52404689155](https://github.com/Marioiubas/quantumencrypt/actions/runs/52404689155)) goes on, to look for more, and its hours will be recorded when it ends. They will not qualify.

Before it was pushed, exactly this code ran on the author's machine: all 40 targets for 90 seconds each, `redact` for 1,800 seconds more (138,882 inputs), `scan_file` for 1,200 (131,175) and eleven others for 600. There was no crash and no input that took too long. The six targets that parse source code tried between 800 and 2,400 inputs each in the 90 seconds, and `ast_csharp` 6,058 in its 600, so for them this says little. These runs count no hours.

## State on 2026-12-28

931.64 hours are recorded and **0 of 960 qualify**. The long campaign was started on the sixteenth candidate, `c2c2a5e`, on 2026-12-28, after a review that asked for no change:

- **Run 1** ([run 52234304042](https://github.com/Marioiubas/quantumencrypt/actions/runs/52234304042), 18,000 s a target): all 40 targets ran five hours without a crash. 199.77 of its 200.01 hours qualified for that candidate.
- **Run 2** ([run 52281836466](https://github.com/Marioiubas/quantumencrypt/actions/runs/52281836466), the same candidate and time): `redact` stopped after about three hours. The other 39 targets ran five hours without a crash. 194.76 of its 197.88 hours qualified for that candidate.

**What `redact` found:** a value of 12 hexadecimal digits right after an escaped slash (`\u002f`), so that 16 digits show in a row in the report. The masking rules read the escape as the character that it stands for, and saw 12, which is too short for a secret. The check of the target looks at the text as it is, and saw 16. The value was no secret of 16 digits, but a report should not show such a row. The same held for `%2f` before 14 digits, and for other escapes that end in hexadecimal digits. Now the text as it is counts as well. The check of the target is unchanged. Input: `corpus/redact/regression-digits-next-to-an-escape`.

The fix makes a new candidate, `876d2dd`, so the count starts again from zero.

## Short runs on 2026-12-26

They count for nothing here, and their hours are not recorded. The first run of the ninth candidate on GitHub, 900 s a target ([run 51881838469](https://github.com/Marioiubas/quantumencrypt/actions/runs/51881838469) at `856d383`), stopped three of 40 targets. The AI review of the same day found the first of them by reading as well ([its summary](../docs/review/ai/2026-12-26-328392d/SUMMARY.md)).

| Target | What it found | Fix | Regression test |
|---|---|---|---|
| `elf_pe` | In an executable whose tables lie at the end of the address space, a sum of offsets overflows. The build for fuzzing checks this and stops; the released build does not check it | The sums stop at the largest number | `a_table_at_the_end_of_the_address_space_is_empty`; corpus input |
| `redact` | An excerpt shows a space for an invisible character, and what follows it was then masked by other rules than in the file | What follows such a character is also read alone | `a_run_after_an_invisible_character_is_also_read_alone`; corpus input |
| `hcl` | An input took longer than the target allows. It is not known which: inputs of this target are not uploaded. The review found three shapes that are slow in the third-party parser, and the author a fourth | Three more changes of the parser in `vendor/`, and a limit on the names of one object ([vendor/README.md](../vendor/README.md)) | `nested_heredocs_parse_in_time_proportional_to_their_depth`, `an_object_with_very_many_keys_is_refused_in_time` |

**That these changes fix what the `hcl` target met is likely, not shown.** On the author's machine the target ran with them for 40 minutes and 2.56 million inputs without a slow one.

Before the tenth candidate was pinned, all 40 targets ran on the author's machine for 90 seconds each, and twelve of them (`elf_pe`, `redact`, `hcl` and `scan_file` among them) for 600 seconds more. One change came after that, to how names in source code are looked up (`source/imports.rs`). `scan_file` and the seven targets that parse source code then ran for 300 seconds each on exactly the tenth candidate. There was no crash and no input that took too long. These runs count no hours.

After the eleventh candidate was pinned, and before it was pushed, all 40 targets ran on exactly its code on the author's machine for 90 seconds each, and the same twelve for 600 seconds more. There was no crash and no input that took too long. The targets that parse source code tried between 1,200 and 2,800 inputs each in that time, so for them this says little. These runs count no hours.

After the twelfth candidate was pinned, and before it was pushed, all 40 targets ran on exactly its code on the author's machine for 90 seconds each, and the same twelve for 600 seconds more. There was no crash and no input that took too long. The targets that parse source code tried between 1,200 and 3,500 inputs each in that time, so for them this says little. These runs count no hours.

After the thirteenth candidate was pinned, and before it was pushed, the same was done on exactly its code: 40 targets for 90 seconds each, and twelve for 600 seconds more. There was no crash and no input that took too long. The machine did other work beside it, and the targets that parse source code tried between 300 and 1,500 inputs each, so for them this says very little. These runs count no hours.

After the fourteenth candidate was pinned, and before it was pushed, the same was done on exactly its code: 40 targets for 90 seconds each, and twelve for 600 seconds more. There was no crash and no input that took too long. The seven targets that parse source code tried between 1,200 and 2,400 inputs each, so for them this says little. These runs count no hours.

The same was done on exactly the code of the fifteenth candidate, before it was pushed: 40 targets for 90 seconds each, `scan_file` for 1,200 seconds more (128,654 inputs) and eleven others for 600. There was no crash and no input that took too long. The targets that only parse source code tried between 1,400 and 4,400 inputs each, so for them this says little. These runs count no hours.

The same was done on exactly the code of the sixteenth candidate, before it was pushed: 40 targets for 90 seconds each, `scan_file` for 1,200 seconds more (153,495 inputs) and eleven others for 600. There was no crash and no input that took too long. The targets that only parse source code tried between 500 and 3,500 inputs each, so for them this says very little. These runs count no hours.

The same was done on exactly the code of the seventeenth candidate, before it was pushed: 40 targets for 90 seconds each, `scan_file` for 1,200 seconds more (132,807 inputs) and eleven others for 600. There was no crash and no input that took too long. The targets that only parse source code tried between 500 and 1,700 inputs each, so for them this says very little. This candidate reads C# with `#if` in a new way, and none of the inputs of `ast_csharp` had an `#if`, not even after 51,101 more in four runs of 480 seconds. So the corpora of `ast_csharp` and `scan_file` have files with it since then, and the dictionary the four directives. With them `ast_csharp` ran three times 480 seconds (56,251 inputs; almost half of those it kept have an `#if`) and `scan_file` once (43,998), also without a crash. These runs count no hours.

## Short runs on 2026-12-25

They count for nothing here, and their hours are not recorded. Before the seventh candidate, `e2684ad`, was pinned, all 38 targets ran on the author's machine for 90 s each without a crash. The first run of it on GitHub, 900 s a target ([run 51790082886](https://github.com/Marioiubas/quantumencrypt/actions/runs/51790082886)), stopped two of 38 targets:

- **`probe_ssh`: a panic in the masking rules** (`untrusted.rs`), which are used on every text that goes into a report. In a comparison such as `password.equals("...")` with characters of several bytes before and after the name of the method, a position was counted from the wrong end. In a scan this ended the whole scan, with an error; with other characters the text in the comparison could stay unmasked. In the product since `fac40d1`, and no review found it. Input: `corpus/probe_ssh/regression-method-name-between-characters`.
- **`ast_rust`: a panic in the analysis of Rust macros** that are not known, new in `e2684ad`. In a scan it cost the syntax analysis of that file, which was counted. Input: `corpus/ast_rust/regression-character-before-a-name-in-a-macro`.

Both are fixed in the eighth. To look for others of the kind, 10,558 texts from the tests were read again with such a character at every place, 4.8 million cases in the masking rules, the names of algorithms and the source analysis, 4.1 million in the readers of settings, Terraform, AI servers and rule files, and 40,000 files through `scan --ai`. There were no others. `tests/characters.rs` in `aegisq-core` and in `aegisq-discovery` keep a small part of this.

The two targets that are new since then were tried on the code of the eighth, which has the faults that the review found. `redact` found the panic in the masking rules (U1B-1) by itself after about 2,900 inputs. `scan_file` found nothing in 600 seconds and 22,360 inputs, but fails on the inputs of U1B-1 and PB-1 when it is given them. On the fixed code all 40 targets ran for 90 seconds each and twelve of them for another 600, on the author's machine, without a crash or an input that took too long. `redact` (83,874 inputs) and `scan_file` (66,707) then ran for 600 seconds more on exactly the ninth candidate, also clean. These runs count no hours.

Two limits of the targets: those that parse source code try only about 5 to 20 inputs a second, so an hour of theirs tests much less than an hour of the others; and no target read the call sites of AI libraries (`ai/callsite.rs`) until the ninth candidate; `scan_file` does now.

## State on 2026-12-24

533.74 hours are recorded and **0 of 888 qualify**. The AI review of 2026-12-23 asked for changes, and the owner approved them, so there was a third candidate, `4cfb921`, and the count started again from zero ([docs/CANDIDATE.md](../docs/CANDIDATE.md)).

Short runs then tested the third candidate before the hours were spent: locally all 37 targets for two and for five minutes, and on GitHub a run of 900 s a target ([run 51558669140](https://github.com/Marioiubas/quantumencrypt/actions/runs/51558669140): 19 targets ended without a crash, 16 stopped, two were still running when this was written; a run of 18,000 s, [51555040513](https://github.com/Marioiubas/quantumencrypt/actions/runs/51555040513), was stopped after its first crash). Their hours are not recorded and count for nothing. They found:

- **A panic in the product**, new in `4cfb921`: a line over 2,000 bytes that starts with a comment holding non-ASCII characters ended the whole scan, in C, C++, PHP and the other languages read without a syntax tree. Input: `corpus/suppress_apply/regression-long-line-after-a-comment`.
- **A small fault of the product**: in Python that does not parse, a string could be missed after an empty part of another. Input: `corpus/ast_python/regression-empty-string-part`.
- **Four checks that were out of date**, where the output was right: any 24 letters with a digit counted as a secret (14 of the 16 targets that stopped on GitHub), DER keys in PEM blocks of executables, and masked parts in the label of a key. Inputs: `corpus/*/regression-long-word-with-a-digit`, `corpus/elf_pe/regression-der-key-in-a-pem-block`, `corpus/jar/regression-masked-word-in-a-label` and `corpus/jar/regression-header-inside-a-label`.

All are fixed since the fourth candidate, `00ebf5f`, an interim one; the 16 inputs from GitHub pass on it. The fifth was `fac40d1`; the sixth, `98982a7`, differs from it in two characters, and no hour was recorded for it. The eighth, `cfbac69`, of 2026-12-25, was replaced after its review without an hour recorded. So was the ninth, `328392d`, of the same day. So was the tenth, `7691e3b`, of 2026-12-26. So was the eleventh, `b6f67ba`, of the same day. So was the twelfth, `6edadcd`, of 2026-12-27. So was the thirteenth, `51814f5`, of the same day. So was the fourteenth, `22909f2`, of the same day. So was the fifteenth, `97dccee`, of the same day. The sixteenth, `c2c2a5e`, of 2026-12-28, was replaced after its second long run (above). The seventeenth, `876d2dd`, of the same day, was replaced after its AI review. The eighteenth, `a05e150`, of 2026-12-29, was replaced after its AI review. The nineteenth, `540d041`, of 2026-12-29, was replaced after its AI review. The twentieth, `ace308a`, of 2026-12-29, was replaced after its AI review. The twenty-first, `c259816`, of 2026-12-29, was replaced after its AI review. The twenty-second, `f087e3f`, of 2026-12-29, was replaced after its AI review. The twenty-third, `a26df37`, of 2026-12-29, was replaced after its fifth long run. The twenty-fourth, `69b9e4f`, of 2026-12-31, was replaced during its first long run. The twenty-fifth, `e7f854c`, of 2026-12-31, was replaced after its second long run. The twenty-sixth, `f669860`, of 2027-01-01, is the one now.

Before it was pinned, all 37 targets ran on the author's machine for 120 s each, which counts for nothing here. `kms_json` found one fault: `--kms-export` lost keys behind a NUL byte that a plain scan reported (both said that the scan was incomplete). Input: `corpus/kms_json/regression-nul-between-keys`. With the fix, all 37 ran without a crash (41.7 million inputs), and the six that later changes touch ran again for 90 s.


From the second candidate:

- 184.09 hours are from the only run at the second candidate, `6ee797e` ([run 51435947601](https://github.com/Marioiubas/quantumencrypt/actions/runs/51435947601) at `2d38681`, 18,000 s a target). 179.84 of them qualified for it.
- 36 targets ran without a crash. `kms_json` stopped on a check that was wrong, not on a fault of the parser: the check did not allow for the name of a member of a ZIP file in a warning. The input is `corpus/kms_json/regression-zip-member-label`.

## State on 2026-12-23

This section and the next describe the first candidate and the step to the second.

349.65 hours are recorded and **0 of 888 qualify**: hours count for one candidate only, and the fixes below make a new one. 325.38 of them qualified for the old candidate, `f8f01a7`. The owner listed `github-hosted` in `WORKERS.toml` on 2026-12-23.

- 8.50 hours were spent before the CPU time was measured. They can never qualify.
- 0.61 hours: the first hosted run with measured CPU time ([run 51193693663](https://github.com/Marioiubas/quantumencrypt/actions/runs/51193693663) at `4615fb2`, 60 s a target, 36 of 37 targets, no crash).
- 165.99 hours: campaign run 1 ([run 51243936511](https://github.com/Marioiubas/quantumencrypt/actions/runs/51243936511) at `729f98a`, 18,000 s a target). 32 targets ran five hours without a crash. The 5.97 hours of the four below do not count.
- 174.55 hours: run 2 ([run 51311257874](https://github.com/Marioiubas/quantumencrypt/actions/runs/51311257874) at `55739ef`, the same candidate and time). 33 targets ran five hours without a crash, `config_ssh` among them. The same four stopped, after 0.9 to 4.7 hours.

| Target | What campaign run 1 found |
|---|---|
| `hcl` | A short, crafted Terraform file keeps the third-party HCL parser busy for longer than any useful limit, and `aegisq scan` with it. Reproduced with the release build of the command |
| `oci` | A warning about a missing image layer repeats a control character from the image's manifest |
| `jar` | A very long PEM label is cut at 160 characters, so the evidence of the private-key finding no longer ends in `PRIVATE KEY-----` |
| `ast_wrappers` | In a damaged source file, a value can be reported as resolved through a name that is empty |
| `config_ssh` | Nothing: GitHub lost contact with the runner after an hour, so there is no ledger entry. The cause is not known |

The first four reproduce with their saved inputs. **Hours count for one candidate only, so a fix starts the count again from zero.** The owner approved the fixes on 2026-12-23, with a second run at the old candidate to look for more before the new one is pinned.

## The fixes

| Target | Fix | Regression test |
|---|---|---|
| `hcl` | The parser is built from `vendor/` with a change ([vendor/README.md](../vendor/README.md)) | `unclosed_nesting_parses_in_time_proportional_to_its_depth` |
| `oci` | A layer path with a control character is refused, and the scan is incomplete | `a_layer_path_with_a_control_character_is_refused_and_never_repeated`; corpus input |
| `jar` | A private key label over 64 characters is left out of the finding; the same for a long section name of an executable | `a_private_key_label_too_long_for_the_evidence_is_left_out`, `the_longest_section_name_and_label_fit_in_the_evidence`; corpus input |
| `ast_wrappers` | An identifier without text is not a constant, a function or a parameter | `an_identifier_without_text_is_never_bound`; corpus input |

The three corpus inputs failed the replay before the fixes and pass after them.

Run 2 found the same four problems again, with other inputs, and no new one. Its seven saved inputs all pass with the fixes, so none was added to the corpus.

`1.0.0-rc.1` has the `hcl` problem too: at `f64be83` files of 147 and 125 bytes took 15 and 12 seconds.

The parser had two causes, not one. The first fix left shapes whose time still doubled with each level; a search over token combinations showed them. What was checked for the final change, on 2026-12-23, with a throwaway program that is not committed:

- **Same result.** 13.8 million parses (as a body, an expression and a template) of random edits of the HCL seeds and of a grown corpus gave the same tree, or the same error at the same position, as the parser as published. This is testing, not a proof.
- **Time.** All 2.3 million inputs built from up to three repeated tokens (of a list of 57) at depth 12, compared with depth 15 where one took long: none grew exponentially. The same search finds 63 cases in one quarter of the inputs with the parser as published. 12.9 million random longer shapes gave none either. A shape outside these lists could still be slow.
- **The parser's own tests.** The 50 tests that are published with it pass, and verify and CI run its integration tests. Its 26 unit tests pass too, run once with the helper crate of its repository and four Terraform files of ours in place of its test data.

## Two more, found by a search for slow inputs

Fuzzing seldom finds an input that is only slow. On 2026-12-23 a throwaway program, not committed, repeated pieces of each target's seeds and measured how the time grew: 55 seconds for each of the 37 targets. As a control, the same program with the HCL parser as published found its known problem with each of four random seeds. It found two more problems, both in our own code. They are fixed in the same candidate.

| Where | Problem | Fix | Regression test |
|---|---|---|---|
| Syntax analysis of source files | The limit of 750 ms was checked too rarely. A TypeScript file of 64 KB took 13 seconds | The clock is read every 16 nodes, and in one loop that did not read it | `the_time_limit_holds_when_every_step_is_slow` |
| Path patterns in `aegisq.toml` | The time to build a pattern grew with the square of its length: 6 seconds at 32 KB, and the file may have 1 MiB | A pattern over 1024 characters is refused | `a_scope_pattern_longer_than_the_limit_is_refused_and_not_quoted` |

Both tests fail without the fix. With it, no file of the search takes `aegisq scan` longer than 1.2 seconds, and the findings, warnings and counts for 921 published Rust packages (941 MB) are the same as before. The search is random and reaches little inside compressed archives, so a slow input can still exist.

On 2026-12-24 the same search ran on the fifth candidate, 30 to 45 seconds for each target, and a second program scanned over 20,000 files made of repeated pieces of code, in 59 names of files that AegisQ reads, with the command itself. They found three more problems in our own code, all older than this candidate and fixed in it:

| Where | Problem | Regression test |
|---|---|---|
| Source files | The time to read quotes in a row grew with the square of their number: over 25 seconds for 1 MB | `long_runs_of_quotes_are_read_in_linear_time` |
| Names of API keys (`--ai`) | A long line of them was read again for each name: over 25 seconds for 1 MB | `a_long_line_of_names_is_read_in_linear_time` |
| `aegisq:ignore` | A long line was read again for each finding on it: 51 seconds for 400 KB | `many_findings_on_a_long_line_are_marked_in_linear_time` |

After the fixes the search finds no more, and the findings for this repository and its examples are the same. The memory that the C parsers for source files use is not limited: see [PERFORMANCE.md](../docs/PERFORMANCE.md).

## Starting a job again

If a job of a campaign fails for a reason outside the fuzzer, start a new run for it. Re-running it makes a second attempt, whose ledger and job record name another attempt than the first jobs, and what does not match is refused.
