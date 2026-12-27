# The author's answer to the review of `b6f67ba`

Written 2026-12-26 by the implementing agent. The owner had allowed it on 2026-12-25 to fix what a review finds and to pin new candidates without asking each time. **This is not a review.** "What was done" says what the author changed; where a test is named, it passes. Whether a finding is really closed is for the next reviewer to say, who must not be the author. The reports of the review are unchanged: start at [SUMMARY.md](SUMMARY.md).

The changes made the twelfth candidate. Every changed file has a new hash, so approvals of this review and of those before hold only for files that are byte for byte the same in it ([CANDIDATE.md](../../../CANDIDATE.md)).

## Open

- **EXT-F3 is not fixed here.** It concerns published software of others, and its details stay out of this repository.
- **SX-1 (medium): each archive on disk has its own time.** Many small archives together can hold a scan for minutes, in proportion to their number. The scan says that it is incomplete. An optional limit for a whole scan is a decision for the owner.
- **XP-4 = PB-3 (medium): a protocol that offers less is not "worsened"** unless a deprecated version or a broken suite came to it. **PB-1 (medium): the `size` of a secret key in a CBOM is compared nowhere**, as a secret key is no finding. Both would need more than a small change: a protocol would have to keep the algorithms it offers, and an algorithm would have to take on the sizes of the keys that refer to it. docs/SECURITY_ASSUMPTIONS.md now says both.
- **Other findings of list B that stay as they are:**
  - secrets shown: UB-3 (a PIN of up to five digits), UB-4 (paths and braces, `\u003d`), XU-4 (functions whose password argument is not known), XU-5 (a salt that is hashed with a value), XU-7 (an apostrophe without its pair). The comment of `untrusted.rs` names them now. UA-5, names of algorithms that are hidden, is on the safe side;
  - reports and rules: PB-5 (a weaker digest in a signature that is not broken), PB-6, PA-3, PA-5 to PA-9, XP-8 (linear, but slow for one very long algorithm with many keys), XP-9;
  - Terraform and MCP: KR-4 and KX-6 (key specs that are not counted), KR-5 (who approves a bridge approves what it starts), KX-3 to KX-5 (`headersHelper`, addresses and proxies in `env`): docs/SECURITY_ASSUMPTIONS.md now says these. KR-6 and KR-7 are unchanged;
  - archives and source lines: SR-1 = SX-4 (only with `--no-syntax`), SR-2, SR-3, SR-4, SR-5, SX-5.
- **What the last answers listed as open** is still open ([7691e3b](../2026-12-26-7691e3b/RESPONSE.md), [328392d](../2026-12-26-328392d/RESPONSE.md), [cfbac69](../2026-12-25-cfbac69/RESPONSE.md)), but for the level that falls and what is closed below.
- **Which further files are gated** is for the owner. SX-2 and SX-3 were in `source/lexical.rs`, which has no gate, and an approval of the gated files says nothing about it.
- **The mutation run was not repeated** on the changed engine.

## Two answers that were not accepted, rightly

- **"All else there is counted" (XS-1, LEAD-2).** It holds for the files that were meant and not for all of Terraform. docs/SECURITY_ASSUMPTIONS.md now names what is not counted.
- **"The stated level is compared" (XG-1).** The level was replaced by that of the table where the name is exact, before `diff` saw it. It is kept now where it is lower (PB-2 below). Three texts said more than the code did; STABILITY.md now also says where it still does not hold.

## The causes that the summary names

1. **A budget counts steps, not work.** For XP-3 the author looked at the other callers of `says` and `recognised`: names are cut at `MAX_NAME` there. For KX-1 the charge for a key with an object in it now grows with the square of its length, as the work does.
2. **A fix covers the example, not the cause.** The tests below run each form over a table of names, not the input of the finding alone.
3. **A fix brings a new fault.** The summary asks for a comparison of the old and the new program on generated input. That was done for masking and for `diff` before the pin, and found five faults in the author's first version of these fixes: two forms that masking showed again (`alg :f("x")`, `secret: password: x`), a default hidden without need (`keep: bool=False`), stated bits that `diff` no longer looked at, and a public key with the name of a hash that counted as safe. A sixth was found by timing: a line with both kinds of quotation mark took three times as long. All six are fixed; the numbers are below. The generators are not in the repository.

## Findings

"Fails without the fix": the new tests were run on the code of `b6f67ba`, and failed.

### Secrets in evidence (`untrusted.rs`)

| ID | What was done | Test in `untrusted/tests/twelfth.rs` | Fails without the fix |
|---|---|---|---|
| UA-1 | After a long value in a literal of the shell, reading goes on at its start and not behind it, so the names in it are read | `the_names_in_a_value_that_is_a_map_are_read` | yes |
| XU-1 = UB-2, UA-2 | What stands before an `=` after a colon is a type only if it looks like one, or a literal or a call follows. `password: Sommer2024=x9` is a value | `a_value_with_an_equals_sign_is_no_type` | yes |
| XU-2 = UA-4 (list B) | A call in a literal is read with the other kind of quotation mark, too | `a_call_in_a_literal_of_the_other_kind_is_read` | yes |
| UB-1 = XU-6 (list B) | A word before the name of a call belongs to it only after `new`, `await`, `or` and the like | `a_value_before_a_call_is_no_part_of_its_name` | yes |
| UA-3, XU-3 (list B) | `mysql` is known after `;`, `\|`, `&`, `(`, `./` and `bin\`, and a later `openssl` ends its reach | `the_command_mysql_begins_and_ends_at_a_sign_of_the_shell` | yes |

`the_new_readings_take_linear_time` passes with both.

**800,000 generated lines** from pieces (names, operators, types, calls, quotation marks, commands): the eleventh candidate showed the value in 338,851, this one in 301,312. Five lines show it that did not before, all of a kind that no program or file has (`'password'\t?=str=x`). **The high number is no measure of real leaks, and it is not small either:** many of these lines have no name of a secret (`digest`, `host`), or operators and brackets that do not fit together, and the author did not sort them. Of 429,000 different lines of installed libraries and programs that name a secret, a key or one of the commands, 30 read differently: 26 hide more, mostly a harmless word, and four show more, none of them a secret.

### Reports, rules and `diff`

| ID | What was done | Test | Fails without the fix |
|---|---|---|---|
| XP-2 | 128, 192 or 256 beside an AES whose name has the mode makes the AES of that size, for rules and waivers | `a_rule_sees_the_size_beside_aes_with_its_mode` | yes |
| XP-3 | Name and field are cut before they are compared | `a_long_name_and_a_long_field_take_linear_time` (120 KB: 27 s, now below 0.1 s) | yes |
| XP-5 | A key without `algorithmRef` is read by its own name, OID and size, for rules, `diff`, certificates and protocols | `a_public_key_without_a_reference_is_read_by_its_name_and_size`, `a_key_that_refers_to_no_algorithm_is_compared_by_its_own_name_and_size` | yes |
| XP-6 | The location of an asset without a place is `bom-ref:` and its reference, so no `paths` rule takes it for a path, but for `*` and `**` at the start. **This changes what reports show**; fingerprints stay | `no_paths_rule_matches_an_asset_without_a_place` | yes |
| PB-2 = PA-1 = XP-7 | A stated NIST level that is lower than that of the name is kept, and one that falls is "worsened" | `a_lower_level_is_worse_beside_every_name` | yes |
| PA-2 | Curves that are not known are compared by their numbers, on both sides | `curves_that_are_not_known_are_compared_by_their_numbers` | yes |
| XP-1 = PB-4 (list B) | Whether something is weaker is asked before a milder status counts as "improved", so a size that is no longer given is "worsened" | `a_size_that_is_no_longer_given_is_worse` | yes |

**160,000 generated pairs of CBOMs** with one asset, its size, bits, level or curve changed, by the `diff` of both candidates. About 1,900 more are "worsened"; of these about 620 were "improved". About 1,200 are "new" and "resolved" where the key now has the name of its size, and in about 3,060 only another priority is shown. 132 no longer fail a gate: in those the size or curve grew, or the two sides made no sense together. About 3,800 differing pairs were left out because what they state contradicts itself (more bits with a lower level).

### Terraform, MCP and source lines

| ID | What was done | Test | Fails without the fix |
|---|---|---|---|
| KX-1, KR-3 | A key that is an expression costs half a step for each byte, up to the limit there was, and one with an object in it the square of an eighth of its length | `an_object_with_very_many_keys_is_refused_in_time` | yes |
| KR-2 | `--flag=${URL}` of a bridge is an address that is not read, and gives an asset that nothing approves | `an_address_of_a_bridge_that_is_not_read_is_never_silent` | yes |
| KX-2 = KR-1 | The name of a PyPI package is compared as PyPI does it: `mcp_proxy` is `mcp-proxy` | the same test | yes |
| SX-2 | `<?` in a comment of PHP ends it only where what follows can be code of the page | `an_opening_tag_in_a_comment_of_php_hides_no_call` | yes |
| SX-3 | Brackets in comments open no call. **Not done:** block comments of JavaScript, where a regular expression can look like one | `a_bracket_in_a_comment_opens_no_call` | yes |

## Compared with the eleventh candidate

- 922 Rust crates, the Go and Python libraries of the test machine and two repositories: 14,141 findings, the same with both programs. The time for one of the repositories is the same within what the machine varies.
- After the pin: 26,000 generated assets of CBOMs under 22 rules, twice with waivers. No finding lost a violation of a rule on a name but where a waiver for `AES-256*` now covers an AES with 256 beside it. Keys that name a post-quantum algorithm no longer have the status "unknown".
- After the pin: 22,000 generated source files with comments and weak calls, mostly PHP. 20 files lost a finding, each of a call in a comment; 14 have one more.
- 69 lines of results for the inputs of earlier reviews, and 20 inputs of the last one: the same with both programs.
- 50 kinds of file, each grown to several sizes: none takes more than in proportion. A crafted line with both kinds of quotation mark can take up to twice the work of masking, because a call in a literal is read once more. Of the shapes tried, 200 KB of `openssl_pkey_new(['…' => 1024]);` in PHP took about 10 seconds instead of 6.
- The gates on the corpus, main and AI, pass with the same numbers as before. The recall on the sources held out is still 11.4 percent (5 of 44).

## Limits of this answer

- The author of the fixes also wrote the tests and the generators. They find what somebody thought of.
- Times are from one shared machine.
- Local fuzzing before the pin counts for nothing towards the hours of 1.0 ([fuzz/QUALIFICATION.md](../../../../fuzz/QUALIFICATION.md)).
