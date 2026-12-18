//! The one place xtask touches the network: an HTTPS GET through `curl`.
//!
//! curl is used rather than an HTTP client crate so the workspace's
//! dependency tree (and the review surface of its lockfile) does not grow for
//! repository tooling, and so the proxy and CA settings of the machine apply
//! as they did for the Python scripts. Only https:// URLs are accepted, a
//! redirect may not leave HTTPS, and a body larger than `limit` is refused.
//! Callers check what they fetched against a pinned SHA-256 where one exists.

use std::process::{Command, Stdio};

pub fn https_get(url: &str, limit: u64) -> Result<Vec<u8>, String> {
    if !url.starts_with("https://") || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("refusing to fetch {url:?}: not a plain https:// URL"));
    }
    let out = Command::new("curl")
        .args(["--fail", "--silent", "--show-error", "--location", "--proto", "=https", "--proto-redir", "=https"])
        .args(["--max-time", "300", "--retry", "3", "--max-filesize", &limit.to_string(), "--output", "-", "--", url])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("curl: {e} (curl is needed to fetch {url})"))?;
    if !out.status.success() {
        let why = String::from_utf8_lossy(&out.stderr);
        return Err(format!("{url}: download failed: {}", why.trim()));
    }
    if out.stdout.len() as u64 > limit {
        return Err(format!("{url}: larger than {limit} bytes"));
    }
    Ok(out.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_https_urls_are_fetched() {
        for bad in ["http://example.com/x", "file:///etc/passwd", "https://a b", "ftp://x", "https://x\n-o /tmp/y"] {
            assert!(https_get(bad, 10).unwrap_err().contains("not a plain https:// URL"), "{bad}");
        }
    }
}
