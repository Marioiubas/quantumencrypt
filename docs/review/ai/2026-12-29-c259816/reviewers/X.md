# X: adversary (review of `c259816`)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

X had the code and the questions, not RESPONSE.md, no earlier review and no result of the others. The text below is X's own; file names in it are of a temporary folder that is not kept.

**In the summary** X-1 is A-11, X-2 is B-38, X-3 is A-12 and X-4 is B-39. **Repeated by the lead:** the inputs of X-1 with `.append`, `<<`, `+=`, `strcat` and `?:`, all of X-2, a chain like that of X-3, and X-4. Not repeated: X's counts. **Where the lead differs:** X rates X-1 "high", the lead "medium" (see the dissent in the summary).

---

## Adversarial review of candidate c259816 (before: ace308a) - reviewer X

Reviewer and author are both AI models, possibly of the same family. All secrets are made up.

### Verdict
| File | Verdict |
|---|---|
| crates/aegisq-core/src/untrusted.rs | changes requested (X-1; X-2 with it or as a written limit) |
| crates/aegisq-discovery/src/source/code.rs | changes requested (X-3; the line to change is in source/dynamic.rs) |

### Findings

#### X-1 HIGH, list A, regression: a secret in the next literal is shown
untrusted.rs:840-852 (`around`, in `written_spans`), with `plain_literals`. A value opened by an escaped quotation
mark of the OTHER kind now ends with the literal that holds the mark, even if that literal ends right there and the
value is in the next one. The older programs masked up to the closing escaped mark. Operators `+`, `.`, `&` and
nothing are bridged by another rule; `).append(`, `<<`, `,`, `.concat(`, `; s +=`, `<>`, `^`, a call, `?:` are not.

    in   sb.append("ALTER USER bob IDENTIFIED BY \'").append("tiger lily").append("\'");
    new  sb.append("ALTER USER bob IDENTIFIED BY \'[REDACTED]").append("tiger lily").append("\'");
    all four older programs
         sb.append("ALTER USER bob IDENTIFIED BY \'[REDACTED]\'");

Same regression against all four older programs (new shows `tiger lily`):

    os << "password=\'" << "tiger lily" << "\'";
    echo "password=\'", "tiger lily", "\'";
    s = "password=\'"; s += "tiger lily"; s += "\'";
    strcpy(s, "password=\'"); strcat(s, "tiger lily"); strcat(s, "\'");
    s = "password=\'" + (dev ? "tiger lily" : pw) + "\'";
    s = "password=\'" + getenv("DB", "tiger lily") + "\'"
    ["mysql -u root --password=\'", "tiger lily", "\'"].join("")

`\u0027` and `%27` in place of `\'` leak too: masked by ace308a and 540d041; a05e150 and 876d2dd showed those two.
It reaches the evidence of a finding, with and without syntax analysis. Java line
`sb.append("ALTER USER bob IDENTIFIED BY \'").append("tiger-lily").append("\'"); byte[] d = MessageDigest.getInstance("MD5").digest(b);`
gives a finding whose evidence holds `tiger-lily`; so does JS
`const q = "password=\u0027".concat("tiger-lily").concat("\u0027"); crypto.createHash("md5");`.
A Python `print(...)` of the same shape with a `hashlib.md5` call in it was masked there by another rule.
Not new: with a mark of the SAME kind (`"{\"password\": \"").append("tiger lily")`) all versions show it.
Possible direction (not tried): where the end is moved forward, still mask the literals between the new and the old end.

#### X-2 MEDIUM, regression: an earlier stray mark, or a value not closed on its line, shows the rest of a value
Same place. `plain_literals` pairs a stray mark with one inside the value.

    in   curl -d '{\"password\": \"it'\''s tiger lily
    new  curl -d '{\"password\": \"[REDACTED]'\''s tiger lily
    old  curl -d '{\"password\": \"[REDACTED]

    in   'POST /login' body '{\"password\": \"it's tiger lily...
    new  'POST /login' body '{\"password\": \"[REDACTED]'s tiger lily...

    in   5" 'IDENTIFIED BY \'tiger"lilymoon\''
    new  5" 'IDENTIFIED BY \'[REDACTED]"lilymoon\''
    old  5" 'IDENTIFIED BY \'[REDACTED]\''

The first two need a value whose end is not on the line; the last needs an odd `"` earlier. Rarer than X-1. If X-1 is
fixed by masking less eagerly to the literal's end, retest these; else write them down as a limit (list B).

#### X-3 MEDIUM, list A, regression with --no-syntax: algorithm missing and no "?"
source/dynamic.rs:312-316 `Call::merge`: `(Fixed, _) => {}`. Now that every reading of a call says `Unread`, the readings
are deduplicated to one and merged into the call of the plain reading, which joins lines over directives and says
`Fixed` (it saw only the first part). `Unread` is dropped. Before, the readings differed, so "?" was kept.

    class A {
    void F(string name) {
    h = HashAlgorithm
    #if C0
    .Create("SHA256");
    #elif C1
    .Create("SHA256");
      ... C2, C3 "SHA256", C4 "SHA384", C5 "SHA512"
    #elif C6
    .Create("MD5");
    #elif C7
    .Create("SHA512");
    #endif
    } }

    new, no syntax:   3 SHA-256, SHA-384, SHA-512          (MD5 missing, no "?")
    ace308a, both:    3 ?, SHA-256, SHA-384, SHA-512
    new, with syntax: 3 ?, SHA-256, SHA-384, SHA-512

Smallest chain that fails: 8 branches without `#else`. Of 126 plain chains (3 to 11 branches) 16 lose MD5 in the new
program, 0 in ace308a, 540d041 and a05e150. Contrary to docs/SECURITY_ASSUMPTIONS.md ("reported as not decided where
the parts ... are not read in each combination", said without an exception for --no-syntax). By reading, a file whose
syntax analysis fails or times out takes the same path in a default scan; I did not provoke that.
Same cause, but already so in ace308a with --no-syntax: nested `#if` around the name and three parts with `.Create(..)`.
Possible fix (not tried): let `Unread` win over `Fixed` in `merge`.

#### X-4 LOW, list B: more masked after a format that ends in `$`, `@` or an invisible character
untrusted.rs `ends_format`. `printf("password: %20s$", digest, name)`: new `printf("password: [REDACTED]"[REDACTED]`,
old `printf("password: [REDACTED]", digest, name)`. Only next to a secret name; 428 of 44,800 generated format lines
changed at all, and the sampled ones were of this kind or an improvement.

### What was checked
- Read: the diff, `written_spans`, `character`, `ends_format`, `plain_literals`, `Decoded`, all of the C# part of code.rs,
  `scan` and `merge` in dynamic.rs, the changed tests, the C# paragraph of SECURITY_ASSUMPTIONS.md.
- Masking: about 120 hand-made lines on all programs; 180,000 generated lines on five programs (3,732 show more than
  ace308a, 1,659 of them more than every older one; in these the names MD5/RS256/md5(x) never became masked).
- `fuzz_redact`: 75,000 generated inputs (escapes, invisible and multi-byte characters, broken UTF-8): no failure, no panic.
- Time: 26 repeated patterns up to 1.6 MB and 2 up to 3.2 MB through `mask_secrets`: linear.
- C#: about 20,500 generated files with well-formed calls, each compared with every combination of its parts written out,
  with and without syntax analysis (about 15,000 of them also on ace308a). With syntax analysis no algorithm was lost
  without "?" beyond the written limit (one file where no reading finds the call, same before).
- C# time: 11 shapes, 5,000 and 20,000 repetitions (some 60,000): linear. The largest files of 5 shapes were not
  scanned (over the size limit).

### Not checked
Memory was not measured, only capped at 12 GB. Real corpora. `redact_from`/`Context` over many lines beyond the fuzz inputs. Languages other than C#
for `#if`. Whether each "?" was needed was only checked by hand on about a dozen shapes.

### Answers
A. Yes, something masked before is now visible (X-1, X-2), and the new end can fall before the value ends. Useful text:
   generally better than before; X-4 is the exception. No non-boundary cut, panic or quadratic time found.
B. With syntax analysis yes, within the written limits. With --no-syntax no (X-3). "?" on a call read in full: only found
   where the other parts are later arguments (`Create("SHA256"` and four `#if` with `, 1`), which the documentation covers.
   Time is linear.
C. The evidence leak of X-1 and the silent miss of X-3. No fuzz failure, no panic.
