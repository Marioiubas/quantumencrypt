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

pub const TOKEN: &str = "aegisq:ignore";

const COMMENT_STARTS: &[&str] = &["#", "//", "--", "/*", "*", ";", "<!--", "%", "'", "rem ", "REM "];

/// The reason after the token, without comment terminators. `None` when the
/// line carries no suppression.
fn reason_on(line: &str) -> Option<String> {
    let at = line.find(TOKEN)?;
    let rest = &line[at + TOKEN.len()..];
    // `aegisq:ignored` or `aegisq:ignore_foo` is not the token.
    if rest.chars().next().is_some_and(|c| c.is_alphanumeric() || c == '_') {
        return None;
    }
    // Strip comment terminators before separators, so `<!-- aegisq:ignore -->`
    // does not leave a stray `>`.
    let rest = rest.trim_end().trim_end_matches("*/").trim_end_matches("-->");
    let rest = rest.trim_start_matches([':', '-', ' ', '\t']).trim();
    Some(aegisq_core::finding::redact(rest))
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
fn reason_for(lines: &[&str], line: Option<usize>) -> Option<String> {
    let line = line.filter(|l| (1..=lines.len()).contains(l))?;
    reason_on(lines[line - 1]).or_else(|| {
        let prev = lines.get(line.wrapping_sub(2)).filter(|_| line >= 2)?;
        if is_comment_only(prev) {
            reason_on(prev)
        } else {
            None
        }
    })
}

/// Mark the findings of one file that are covered by an `aegisq:ignore`.
/// Returns the number of findings suppressed.
pub fn apply(text: &str, findings: &mut [Finding]) -> usize {
    if !text.contains(TOKEN) {
        return 0;
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut n = 0;
    for f in findings.iter_mut() {
        if let Some(r) = reason_for(&lines, f.location.line) {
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

/// Mark the AI assets of one file that are covered by an `aegisq:ignore`,
/// as [`apply`] does for findings. AI credential assets are never
/// suppressed inline (docs/design/aibom.md 3.4): a pull request must not be
/// able to hide its own key. Returns the number suppressed.
pub fn apply_ai(text: &str, assets: &mut [AiAsset]) -> usize {
    if !text.contains(TOKEN) {
        return 0;
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut n = 0;
    for a in assets.iter_mut() {
        if let Some(r) = reason_for(&lines, a.location.line) {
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
