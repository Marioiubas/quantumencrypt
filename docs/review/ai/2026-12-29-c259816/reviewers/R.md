# R: reviewer (review of `c259816`)

> **This is an AI review. No human reviewed anything recorded here.** Reviewers and author are AI models, possibly of the same family, so they can share blind spots. A clean result is not proof of security.

R had the code and the questions, not RESPONSE.md, no earlier review and no result of the others. The text below is R's own; file names in it are of a temporary folder that is not kept.

**In the summary** R-1 is A-11 and R-2 is A-12; the cut in unterminated values is B-38. **Repeated by the lead:** the main inputs of both, on all five programs, and the large file of R-2. Not repeated: R's counts.

---

## Review R of candidate c259816 (before: ace308a)

Reviewer and author are both AI models, possibly of the same family, so blind spots may be shared.

### Verdict
- `crates/aegisq-core/src/untrusted.rs`: **changes requested** (R-1).
- `crates/aegisq-discovery/src/source/code.rs`: **changes requested** (R-2). The counting itself is right; its result is thrown away in `source/dynamic.rs`.

### Findings

#### R-1 (medium, list A, regression): a secret after `\'`, `%27` or `\u0027` in a `"` literal is shown
`untrusted.rs:840-852` (the new cut "with one of the other kind that it stands in"). A value opened by an escaped `'` now ends at the `"` that closes its literal. Where the value goes on through an operator or a call, the rest is no longer masked.

Smallest realistic input (PHP, one line; the line has an MD5 finding, so it is evidence):

    $q = "UPDATE u SET password = \'" . md5("tiger-lily") . "\'";

- c259816: `$q = "UPDATE u SET password = \'[REDACTED]" . md5("tiger-lily") . "\'";`
- ace308a, 540d041, a05e150, 876d2dd: `$q = "UPDATE u SET password = \'[REDACTED]\'";`

Confirmed in `Finding::evidence` of a real scan, with and without syntax analysis; also for Java with `MessageDigest.getInstance("MD5").digest("tiger-lily".getBytes())`. Also shown now, and masked in all four older programs:

    cout << "password=\'" << "tiger-lily" << "\'";
    x = "password=\'tiger" + f("-lily") + "\'"
    x = "password=\'" + (a ? "tiger lily" : "moon") + "\'"
    x = "password=\'".concat("tiger-lily").concat("\'")
    std::string("password=\'").append("tiger-lily").append("\'")
    console.log("password: \'", "tiger lily", "\'");
    db.query("UPDATE u SET password=\'" + escape("tiger-lily") + "\' WHERE id=1");

With `%27` and `\u0027`, ace308a and 540d041 mask these forms, a05e150 mostly does not. The same lines with a plain `'` are masked in every version, c259816 included. Two literals joined directly by `+`, `.`, `&` or `..` are still masked. With `\"` in a `"` literal most of these forms are shown in all versions tested: older limit, list B.
Possible direction: do not cut where the value has no closing mark in its literal and an operator (`+ . & || <<`) or `.name(` follows the literal; cut at `;`, `,` outside a call, `}`. Not tried. `console.log(.., ..)` would stay open and could be a written limit.

A cut in unterminated values is also new, only in contrived text: `the '{\"password\": \"tiger 'lily moon` shows `lily moon` (info, list B).

#### R-2 (medium, list A, regression): "chosen at run time" is lost when every reading says it
`source/dynamic.rs:313` (`Call::merge`, unchanged code) with `code.rs` `skips_in`/`lack`. `merge` keeps `Fixed` against `Unread`. Now all readings agree on `Unread`, so they are made one and merged into the reading of the whole file, which has the parts one after another. If the first part closes the call (`"SHA256");`), that reading says `Fixed` and the "?" is gone. In ace308a the readings differed, so the "?" stayed.

Input (`m/b.cs`):

    class A { void F(string name) {
    var h = HashAlgorithm.Create(
    #if A
    "SHA256");
    #elif B0
    "SHA384");
    #elif B1
    "SHA512");
    #elif B2
    "SHA256");
    #elif B3
    "SHA384");
    #elif B4
    "SHA512");
    #elif B5
    "SHA256");
    #elif B6
    "SHA1");
    #elif B7
    "MD5");
    #elif B8
    "SHA384");
    #elif B9
    "SHA512");
    #endif
    } }

- c259816 `--no-syntax`: line 2 SHA-256, SHA-384, SHA-512. **MD5 and SHA-1 are missing and nothing says so.**
- ace308a: the same three and `?`.
- With syntax analysis both say `?`. But the default mode falls back when parsing takes over 750 ms: with 2 MB of ordinary code appended, c259816 in default mode also loses it, ace308a does not.

An 11-directive form with nested `#if` is in the appendix. Contrary to docs/SECURITY_ASSUMPTIONS.md: "A call that selects its algorithm is reported as not decided where the parts ... are not read in each combination".
Tried fix: in `merge`, let `Unread` win over all but `Later`. On 21,000 generated files it changed 88 results, each only by an added `?`, all without syntax; every `?` of ace308a that was lost came back.

### What was read
Whole diff; `code.rs` except the PHP part read lightly; in `dynamic.rs` `calls_in`, `merge`, `scan`; `scan_source_full`; in `untrusted.rs` the header, `Decoded`, `Visible`, `character`, `ends_format`, `secret_spans`, `written_spans`, `plain_quotes`, `plain_literals`, `escaped_quotes`, `inner_values`, `without_quotes`, `plain_spaces`, `render`, `excerpt`, `Context`, `runs`, `pieces`, `random_runs`, `named_values`; `fuzz_redact`, `unredacted`. NOT read line by line: `Reader`, command and SQL rules, `url_secrets`, `known_tokens`, `byte_lists`, the random-text judges.

### What was run
- C#: 15,000 generated files (up to 150 combinations, about 144,000 combination files, both modes, about 188,000 named results), own generator: receiver in parts, call starting or closing in a part, empty parts, comments, `#pragma`/`#region`, ternaries, 1-4 branches, nesting to 4. Plus 6,000 small files. All combinations compared.
  - Names missing without `?` on their line: the R-2 cases, all without syntax; else calls whose name and bracket no reading joins, and calls that select nothing (`new HMACMD5(`), both written limits.
  - No algorithm name that any of the four older programs gave is lost without `?`. `?` lost against ace308a: 14 files, all R-2. The older three say `?` more often; the samples looked at were calls read in full.
  - `?` on a call whose names are all told: 359 of 18,944 (2 %).
- Time, C#: 11 shapes at three sizes (deep, many, long `#elif` chains, long blanks after open calls): linear, about as ace308a.
- Masking: 300,000 generated lines against ace308a: 809 show a piece that was masked (all from the new cut, by the samples read), 0 the other way. In another 200,000, no output has less text left than with ace308a (compared by length). About 165 hand-written forms against older programs.
- Format strings, digests, places in files (31 lines): one line is masked that ace308a shows, `"secret=%20s'md5'"`, as in 540d041.
- `fuzz_redact`: 126,000 structured inputs, no failure, slowest 0.38 s. `mask_secrets` on 13 shapes of 100-400 kB: linear.

### Answers
- **A.** Yes, something masked before is visible: R-1. The end can fall before the value ends only by that cut. Nothing new that users need was hidden, but for the one line above. Positions: always at an ASCII quotation mark; no panic. `ends_format` calls strictly fewer texts a format than before, so it decodes more. No quadratic time.
- **B.** `Combinations::of` and `lack` hold: the count of texts, caps, nesting, exits from the part around a call, and the range that a reading must cover. `?` is missing only by R-2. It is seldom said without need. Nothing older is lost but the `?` of R-2. Time and memory linear.
- **C.** Claims complete but is not: R-2. Secret in output: R-1. No new finding in a comment or string seen, no panic, no input failing `redact`, no unbounded growth.

### Not checked
Whether the report warns when parsing was given up; `Context` over many lines beyond the fuzz target; depth beyond file size 2 MiB; the fix for R-1.

### Appendix: small nested form of R-2 (`--no-syntax`; SHA-256 missing)
    class A { void F(string name) {
    h = HashAlgorithm.Create(
    #if A0
    "SHA1");
    #elif B01
    #if A1
    "MD5")
    #elif B11
    #if A2
    "SHA512"
    #elif B21
    "SHA384");
    #endif
    #endif
    #elif B02
    "SHA256"
    #elif B03
    // n
    #endif
    );
    } }
