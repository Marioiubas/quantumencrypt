# U1: masking of secrets

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

Commit `b6f67ba5c9fd334a2ae8ecd2bd54f8048f95ecba0fc63c7e7805d7f59d277698`, compared with `7691e3b`. Inputs, lines and fixes for every finding are in the reports of the reviewers: [UA](reviewers/UA.md), [UB](reviewers/UB.md), [XU](reviewers/XU.md) (adversary). V is the lead, who checked the old findings and repeated the new ones.

## Verdict

| Path | SHA-256 | Verdict | Dissent | Open findings |
|---|---|---|---|---|
| `crates/aegisq-core/src/untrusted.rs` | `aca36ec07c8f381385a3661fd50589840048462c1572427f939b408e10fa500b` | **changes requested** | **UB approves**: rates XU-1 (= UB-2) low and did not find UA-1 | UA-1, XU-1 = UB-2 = UA-2 medium (list A); XU-2 = UA-4 medium (list B); XU-3 low, new; UB-1 = XU-6, UB-3, UB-4, UA-3, XU-4, XU-5, XU-7 low; UA-5 info |

`recognised.rs`, `material.rs` and `material/shapes.rs` are unchanged and were approved earlier.

## Read and checked

UB read the whole file. UA read nearly all of it; the parts that were left out are named in the report. XU read about half of the changes and tested the rest from outside. UA and UB did not know of each other. Together they compared the old and the new program on about 1.3 million generated lines and 170,000 real ones. The new version masks far more: every list A finding on masking of the last review is closed for the inputs that were tried, and so are nearly all that the author claims of list B ([SUMMARY.md](SUMMARY.md)). In more than 540,000 altered texts, with overflow checks on, nothing panicked. Time grows in proportion to the size in all shapes that were tried.

## Findings of this unit

All were repeated by the lead with `aegisq scan --json`. The secret must stand on the line of a finding to reach a report, which is why none is high.

### UA-1, medium, **new**, list A: a secret in JSON after a name in capitals or an option is shown again
`untrusted.rs:1683-1690`, `:1739-1741`, `:1759-1760`.

    h = hashlib.md5(b'DB_SECRETS={"password": "tigerlily"}').hexdigest()

The last candidate masked it. This one writes `DB_SECRETS=[REDACTED] "tigerlily"}`: the mark stands beside the secret. The same in JavaScript (`SECRET={"token": "..."}`), PHP (`APP_SECRET={"key": "..."}`) and by `redact` in `docker run -e 'DB_SECRETS={"password": "..."}'`. It needs a name in capitals or with `--` that says "secret", a literal around it, and a blank after the inner colon.
**Cause:** a value that starts with `{` is read as one word of a shell. It ends at the blank, and the reading goes on behind the inner name. This came with the fix for UA-3 of the last review.
**Fix:** do not take that way when a name with a colon or `=>` follows the `{`; or push the span and go on reading at its start.

### XU-1 = UB-2 = UA-2, medium, older with a space, **new with a tab**, list A: an unquoted value with `=` in it is taken for a type
`untrusted.rs:1584-1594`.

    h = hashlib.md5(x)  # password: Sommer2024=x9

The whole value is shown by both programs. With a tab after the colon the last candidate masked it and this one does not, since tabs are blanks now. Also `# password: tigerlily=, rotate` and `db_password: Tr0ub4=dor` (shows `Tr0ub4=`). A `=` at the very end is read as padding and masked.
**Fix:** take the text before `=` for a type only when it is a word for one, or when a literal or a call follows.

### XU-2 = UA-4, medium, older, list B: a call that takes a key, inside a literal of the other quotation mark
`cur.execute("SELECT DES_ENCRYPT(a, 'tigerlily')", hashlib.md5(x))` is shown by both. It is not among the limits that the module text names. SQL is mostly written like this, so it should be the first of list B to be closed, or be named there.

### Low and info
- **XU-3, new:** after `mysql` on the same line, `openssl ... -srppass x` gives `-srp[REDACTED] x`. Repeated.
- **UB-1 = XU-6:** `DB_PASSWORD=tiger9lily run("x")` shows the value; older, with a tab new. Repeated.
- **UB-3, UB-4, UA-3, XU-4, XU-5, XU-7:** further forms, older. UA-5: an algorithm name in the place of a password is hidden; the finding keeps it.

## Dissent

UB approves. UA requests changes for UA-1, XU for XU-1. **Decision: changes requested.** UA-1 is a leak that the last candidate did not have, in a form that is ordinary in scripts, and it was repeated in three languages. UB saw XU-1 only as a partial leak (`Tr0ub4=[REDACTED]`); the lead saw the whole value.

## Not checked

The tests of the module; most of the 126 differences of a random run that UA only counted; memory at its peak; callers of plain `redact` with a secret that begins on an earlier line; a long fuzz run.
