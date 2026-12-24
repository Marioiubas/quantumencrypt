//! In-source suppressions.
//!
//! A finding is suppressed when its own line, or a comment line directly
//! above it, contains `aegisq:ignore`, optionally followed by a reason:
//!
//! ```text
//! h = hashlib.md5(data)  # aegisq:ignore cache key only, not security relevant
//!
//! // aegisq:ignore legacy partner, migration tracked in RISK-142
//! Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");
//! ```
//!
//! Suppressed findings are not deleted. They remain in the JSON report and
//! the CBOM, are listed with their reasons in the Markdown report, and are
//! marked as suppressed in SARIF, so a reviewer can see exactly what was
//! silenced and why. Private-key findings can never be suppressed.

use aegisq_core::{AiAsset, AssetKind, Finding, KeyMaterialKind};
use std::collections::HashMap;

pub const TOKEN: &str = "aegisq:ignore";
/// The reason recorded on an AI asset when the comment's reason matches an
/// AI credential pattern ([`crate::ai::credentials::value_pattern`]).
pub const REASON_WITHHELD: &str = "reason not recorded: it matches a credential pattern";

const COMMENT_STARTS: &[&str] = &["#", "//", "--", "/*", "*", ";", "<!--", "%", "'", "rem ", "REM "];

/// The comment's own text after the token: cut at the first comment
/// terminator (`*/`, `-->`), so code after a block comment never becomes
/// part of it, without leading separators. `None` when the line carries no
/// suppression.
fn comment_after_token(line: &str) -> Option<&str> {
    let at = line.find(TOKEN)?;
    let rest = &line[at + TOKEN.len()..];
    // `aegisq:ignored` or `aegisq:ignore_foo` is not the token.
    if rest.chars().next().is_some_and(|c| c.is_alphanumeric() || c == '_') {
        return None;
    }
    let cut = ["*/", "-->"].iter().filter_map(|t| rest.find(t)).min().unwrap_or(rest.len());
    Some(rest[..cut].trim_start_matches([':', '-', ' ', '\t']).trim())
}

/// The reason recorded on a finding: [`comment_after_token`], redacted.
/// Since W1-19b-v1-leftovers it ends at the comment's terminator, as an AI
/// asset's does; it used to run to the end of the line.
fn reason_on(line: &str) -> Option<String> {
    comment_after_token(line).map(aegisq_core::finding::redact)
}

/// The reason after the token for an AI asset (PR-ast-2), stricter than
/// [`reason_on`]: [`comment_after_token`], withheld whole
/// ([`REASON_WITHHELD`]) when it matches an AI credential pattern, and with
/// every run of key-alphabet characters (letters, digits, `+ / = _ -`) of 16
/// or more that mixes letters and digits masked, so a fragment of a
/// base64url key does not pass through, also when it is too short for
/// [`aegisq_core::finding::redact`].
fn ai_reason_on(line: &str) -> Option<String> {
    let rest = comment_after_token(line)?;
    if crate::ai::credentials::value_pattern(rest).is_some() {
        return Some(REASON_WITHHELD.to_string());
    }
    let mut masked = String::with_capacity(rest.len().min(200));
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        let mixed = run.chars().any(|c| c.is_ascii_digit()) && run.chars().any(|c| c.is_ascii_alphabetic());
        out.push_str(if run.len() >= 16 && mixed { "[REDACTED]" } else { run });
        run.clear();
    };
    for c in rest.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-') {
            run.push(c);
        } else {
            flush(&mut run, &mut masked);
            masked.push(c);
        }
    }
    flush(&mut run, &mut masked);
    Some(aegisq_core::finding::redact(&masked))
}

fn is_comment_only(line: &str) -> bool {
    let t = line.trim_start();
    COMMENT_STARTS.iter().any(|c| t.starts_with(c))
}

fn suppressible(f: &Finding) -> bool {
    !matches!(f.asset, AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, .. })
}

/// The suppression covering 1-based `line`: on the line itself, or on a
/// comment-only line directly above it.
fn reason_for(lines: &[&str], line: Option<usize>, on: fn(&str) -> Option<String>) -> Option<String> {
    let line = line.filter(|l| (1..=lines.len()).contains(l))?;
    on(lines[line - 1]).or_else(|| {
        let prev = lines.get(line.wrapping_sub(2)).filter(|_| line >= 2)?;
        if is_comment_only(prev) {
            on(prev)
        } else {
            None
        }
    })
}

/// The answers of [`reason_for`] for one file. Each line is read once: a long
/// line can hold thousands of findings.
struct Reasons<'t> {
    lines: Vec<&'t str>,
    on: fn(&str) -> Option<String>,
    known: HashMap<usize, Option<String>>,
}

impl<'t> Reasons<'t> {
    fn new(text: &'t str, on: fn(&str) -> Option<String>) -> Self {
        Reasons { lines: text.lines().collect(), on, known: HashMap::new() }
    }

    fn at(&mut self, line: Option<usize>) -> Option<String> {
        self.known.entry(line?).or_insert_with(|| reason_for(&self.lines, line, self.on)).clone()
    }
}

/// Mark the findings of one file that are covered by an `aegisq:ignore`.
/// Returns the number of findings suppressed.
pub fn apply(text: &str, findings: &mut [Finding]) -> usize {
    if !text.contains(TOKEN) {
        return 0;
    }
    let mut reasons = Reasons::new(text, reason_on);
    let mut n = 0;
    for f in findings.iter_mut() {
        if let Some(r) = reasons.at(f.location.line) {
            if suppressible(f) {
                f.suppressed = Some(r);
                n += 1;
            } else {
                f.notes.push("aegisq:ignore does not apply to private keys".into());
            }
        }
    }
    n
}

/// The reason an `aegisq:ignore` gives for a 1-based line of `text`, as
/// [`apply`] would record it, if one covers the line. For findings added
/// after the file's own text is gone (helper calls across files).
pub fn reasons(text: &str) -> impl FnMut(usize) -> Option<String> + '_ {
    let mut reasons = text.contains(TOKEN).then(|| Reasons::new(text, reason_on));
    move |line| reasons.as_mut()?.at(Some(line))
}

/// Mark the AI assets of one file that are covered by an `aegisq:ignore`,
/// as [`apply`] does for findings. AI credential assets are never
/// suppressed inline (docs/design/aibom.md 3.4): a pull request must not be
/// able to hide its own key. The reason is read by [`ai_reason_on`], which
/// keeps no part of a key on the line. Returns the number suppressed.
pub fn apply_ai(text: &str, assets: &mut [AiAsset]) -> usize {
    if !text.contains(TOKEN) {
        return 0;
    }
    let mut reasons = Reasons::new(text, ai_reason_on);
    let mut n = 0;
    for a in assets.iter_mut() {
        if let Some(r) = reasons.at(a.location.line) {
            if a.is_suppressible() {
                a.suppressed = Some(r);
                n += 1;
            } else {
                a.notes.push("aegisq:ignore does not apply to AI credentials".into());
            }
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegisq_core::{Location, Usage};

    fn at(line: usize) -> Finding {
        Finding::new(
            AssetKind::Algorithm,
            Some(aegisq_core::algorithm::md5()),
            Usage::Integrity,
            Location { path: "a.py".into(), line: Some(line) },
            "t",
        )
    }

    /// A long line with many findings is read once, not once for each.
    #[test]
    fn many_findings_on_a_long_line_are_marked_in_linear_time() {
        let started = std::time::Instant::now();
        let text = format!("x = 1 # {TOKEN} {}", "Ab1 ".repeat(250_000));
        let mut findings = vec![at(1); 20_000];
        assert_eq!(apply(&text, &mut findings), findings.len());
        let reason = findings[0].suppressed.clone();
        let mut read = reasons(&text);
        assert!(reason.is_some() && (0..20_000).all(|_| read(1) == reason));
        assert_eq!((read(0), read(2)), (None, None));
        let asset = AiAsset::new(aegisq_core::AiKind::AiSdk, "openai", at(1).location, "t", aegisq_core::Confidence::High);
        let mut assets = vec![asset; 20_000];
        assert_eq!(apply_ai(&text, &mut assets), assets.len());
        assert!(started.elapsed() < std::time::Duration::from_secs(60), "{:?}", started.elapsed());
    }

    #[test]
    fn same_line_and_comment_above() {
        let text = "a = md5(x)  # aegisq:ignore cache key only\n# aegisq:ignore: legacy, RISK-1\nb = md5(y)\nc = md5(z)\n";
        let mut fs = vec![at(1), at(3), at(4)];
        assert_eq!(apply(text, &mut fs), 2);
        assert_eq!(fs[0].suppressed.as_deref(), Some("cache key only"));
        assert_eq!(fs[1].suppressed.as_deref(), Some("legacy, RISK-1"));
        assert!(fs[2].suppressed.is_none());
    }

    #[test]
    fn code_line_above_does_not_suppress_the_next_line() {
        let text = "a = md5(x)  # aegisq:ignore\nb = md5(y)\n";
        let mut fs = vec![at(2)];
        assert_eq!(apply(text, &mut fs), 0);
    }

    #[test]
    fn near_miss_tokens_and_block_comments() {
        assert_eq!(reason_on("x # aegisq:ignored"), None);
        assert_eq!(reason_on("/* aegisq:ignore test vector */").as_deref(), Some("test vector"));
        assert_eq!(reason_on("<!-- aegisq:ignore -->").as_deref(), Some(""));
    }

    #[test]
    fn ai_assets_are_suppressed_except_credentials() {
        use aegisq_core::{AiKind, Confidence};
        let asset = |kind, line| {
            AiAsset::new(kind, "openai", Location { path: "requirements.txt".into(), line: Some(line) }, "t", Confidence::High)
        };
        let text = "# aegisq:ignore approved for the batch job\nopenai==1\nx  # aegisq:ignore\ny\n";
        let mut a = vec![asset(AiKind::AiSdk, 2), asset(AiKind::AiCredential, 3), asset(AiKind::AiSdk, 4)];
        assert_eq!(apply_ai(text, &mut a), 1);
        assert_eq!(a[0].suppressed.as_deref(), Some("approved for the batch job"));
        assert!(a[1].suppressed.is_none());
        assert_eq!(a[1].notes, ["aegisq:ignore does not apply to AI credentials"]);
        assert!(a[2].suppressed.is_none());
    }

    /// PR-ast-2: a suppression reason on an AI asset carries no fragment of
    /// a key on the same line, whether the key follows a block comment or
    /// sits in the comment itself.
    #[test]
    fn ai_reasons_carry_no_key_fragment() {
        use aegisq_core::{AiKind, Confidence};
        let text = "/* aegisq:ignore */ new OpenAI({ apiKey: \"sk-proj-Ab3dEfGh_ZQXZQXZQXZQXZQXZQ-cdEFghIJ\", baseURL: \"https://api.openai.com\" })\n\
                    const u = \"https://api.mistral.ai\"; // aegisq:ignore sk-proj-Ab3dEfGhZQXZQXZQXZQXZQXZQ_cdEFghIJ\n\
                    x = 1 // aegisq:ignore token Ab3dEfGh_ZQXZQXZQXZQ-cdEFghIJ12\n\
                    <!-- aegisq:ignore approved by RISK-142 --> <b>Ab3dEfGh</b>\n\
                    z = 3 /* aegisq:ignore: batch job */ w(\"Ab3dEfGh\")\n";
        let mut a: Vec<AiAsset> = (1..=5)
            .map(|l| AiAsset::new(AiKind::AiEndpoint, "h", Location { path: "a.ts".into(), line: Some(l) }, "t", Confidence::High))
            .collect();
        assert_eq!(apply_ai(text, &mut a), 5);
        let reasons: Vec<&str> = a.iter().map(|x| x.suppressed.as_deref().unwrap()).collect();
        assert_eq!(reasons, ["", REASON_WITHHELD, "token [REDACTED]", "approved by RISK-142", "batch job"]);
        for r in reasons {
            assert!(!r.contains("Ab3dEfGh") && !r.contains("cdEFghIJ") && !r.contains("ZQX"), "{r}");
        }
        // Findings: the reason is cut at the terminator as well (W1-19b).
        let mut fs = vec![at(4)];
        apply(text, &mut fs);
        assert_eq!(fs[0].suppressed.as_deref(), Some("approved by RISK-142"));
    }

    /// W1-19b-v1-leftovers: a finding's reason is only the comment's own
    /// text, cut at the first block-comment terminator, as an AI asset's is.
    #[test]
    fn a_finding_reason_ends_at_the_comment_terminator() {
        let cases = [
            ("<!-- aegisq:ignore reason -->", "reason"),
            ("<!-- aegisq:ignore reason --> <b>after</b>", "reason"),
            ("x = md5(y) /* aegisq:ignore: test vector */ z(\"after\")", "test vector"),
            ("/* aegisq:ignore a */ b */", "a"),
            ("<!-- aegisq:ignore -->", ""),
            ("# aegisq:ignore plain reason", "plain reason"),
        ];
        for (line, want) in cases {
            let mut fs = vec![at(1)];
            assert_eq!(apply(&format!("{line}\n"), &mut fs), 1, "{line}");
            assert_eq!(fs[0].suppressed.as_deref(), Some(want), "{line}");
        }
    }

    #[test]
    fn private_keys_cannot_be_suppressed() {
        let mut f = at(1);
        f.asset = AssetKind::KeyMaterial { kind: KeyMaterialKind::PrivateKey, format: "PKCS#8".into() };
        let mut fs = vec![f];
        assert_eq!(apply("-----BEGIN PRIVATE KEY----- aegisq:ignore\n", &mut fs), 0);
        assert!(fs[0].suppressed.is_none());
        assert_eq!(fs[0].notes.len(), 1);
    }
}
