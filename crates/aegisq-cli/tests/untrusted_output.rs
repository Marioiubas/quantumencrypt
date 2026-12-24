//! Nothing secret and nothing that changes how a terminal or a Markdown
//! viewer shows a report leaves `aegisq scan`, in any output format or on
//! stderr (AI review of 2026-12-23: U1-F1, U1-F5, U2-F1, U5-F3; the rules are
//! in `aegisq_core::untrusted`).
//!
//! The secrets are made up, and written in pieces so that no secret scanner
//! takes this file for a leak.

use aegisq_core::untrusted::is_unsafe_char;
use std::path::Path;
use std::process::Command;

/// Every output of a scan of `root`: name and text.
fn outputs(root: &Path) -> Vec<(&'static str, String)> {
    let out = tempfile::tempdir().unwrap();
    let file = |n: &str| out.path().join(n);
    let mut c = Command::new(env!("CARGO_BIN_EXE_aegisq"));
    c.env_remove("SOURCE_DATE_EPOCH").arg("scan").arg(root).args(["--min-priority", "info", "--format", "text"]);
    c.arg("--json").arg(file("json")).arg("--cbom").arg(file("cbom")).arg("--sarif").arg(file("sarif"));
    c.arg("--markdown").arg(file("markdown"));
    let mut names = vec!["json", "cbom", "sarif", "markdown"];
    if cfg!(feature = "experimental-ai") {
        c.arg("--ai").arg("--aibom").arg(file("aibom")).arg("--inventory-feed").arg(file("feed"));
        names.extend(["aibom", "feed"]);
    }
    let run = c.output().expect("run aegisq");
    assert_eq!(run.status.code(), Some(0), "{}", String::from_utf8_lossy(&run.stderr));
    let mut all = vec![("text", String::from_utf8(run.stdout).unwrap()), ("stderr", String::from_utf8(run.stderr).unwrap())];
    all.extend(names.into_iter().map(|n| (n, std::fs::read_to_string(file(n)).unwrap())));
    all
}

fn write(root: &Path, rel: &str, body: impl AsRef<[u8]>) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

/// Lines with cryptography the rules report and a secret, and the secret (in
/// more than one piece when the line splits it).
fn secret_lines() -> Vec<(&'static str, String, Vec<String>)> {
    let b64 = "Zk3qT9xLw2VbRnPy7HsDcGfJ5mKa8QeU+/0tXiOl4Y".to_string();
    let url = "Zk3qT9-Lw2VbR_Py7HsDcGf-5mKa8QeUv_0tXiOl4Y".to_string();
    let hex = "9f3ac7e15b08d264a1f7c39e62b05d8841ce7a9d30f6b2e5".to_string();
    let colons = hex.as_bytes().chunks(2).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(":");
    let (head, tail) = b64.split_at(20);
    let pem = "MHcCAQEEIFakeFakeFake0123456789abcdefFakeFakeFakeFakoAoGCCqGSM49".to_string();
    let openai = format!("{}-proj-{}", "sk", "Ab3dEf6hIj9kLm2nOp5qRs8t");
    let aws = format!("{}{}", "AKIA", "Q3EXAMPLEKEY7Z2B");
    let github = format!("{}_{}", "ghp", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
    let slack = format!("{}-{}", "xoxb", "123456789012-abcdefGHIJKLmnop");
    let one = |f, l: String, s: &str| (f, l, vec![s.to_string()]);
    vec![
        one("b64.py", format!("h = hashlib.md5(m); k = \"{b64}\""), &b64),
        one("url.py", format!("h = hashlib.md5(m); k = \"{url}\""), &url),
        one("hex.py", format!("h = hashlib.md5(m); k = \"{hex}\""), &hex),
        one("colons.py", format!("h = hashlib.md5(m); k = \"{colons}\""), &colons),
        ("split.py", format!("h = hashlib.md5(m); k = \"{head}\" + \"{tail}\""), vec![head.into(), tail.into()]),
        one("pem.py", format!("h = hashlib.md5(m); k = \"-----BEGIN EC PRIVATE KEY-----\\n{pem}\\n\""), &pem),
        one("jwk.js", format!("const h = crypto.createHash('md5'), j = {{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"{url}\"}};"), &url),
        one("openai.py", format!("h = hashlib.md5(m); c = Client(\"{openai}\")"), &openai),
        one("aws.py", format!("h = hashlib.md5(m); c = Client(\"{aws}\")"), &aws),
        one("github.py", format!("h = hashlib.md5(m); c = Client(\"{github}\")"), &github),
        one("slack.py", format!("h = hashlib.md5(m); c = Client(\"{slack}\")"), &slack),
        one("password.py", "h = hashlib.md5(m); password = \"tigerlily\"".into(), "tigerlily"),
        one("short.py", "h = hashlib.md5(m); passwd='pansy7'".into(), "pansy7"),
        one("hmac.py", "h = hmac.new(b\"snapdragon\", m, hashlib.md5)".into(), "snapdragon"),
        one("const.py", "ROSE = \"foxglovefoxglove\"\nh = hmac.new(ROSE, m, hashlib.md5)".into(), "foxglove"),
        one("dynamic.py", "h = hmac.new(b\"marigold\", m, hashlib.new(alg))".into(), "marigold"),
        one("login.py", "h = hashlib.md5(get(\"https://bot:hyacinth@db.example/x\"))".into(), "hyacinth"),
        one("ignored.py", format!("h = hashlib.md5(m)  # aegisq:ignore token {url}"), &url),
        one("nginx.conf", format!("ssl_protocols TLSv1 {b64};"), &b64),
        // U1b-1 to U1b-7: a key on another line than its call, keys of common
        // calls, numbers, addresses, a named constant, other alphabets.
        one("lines.py", "h = hmac.new(\n    b\"periwinkle\", m, hashlib.md5)".into(), "periwinkle"),
        one("concat.py", "h = hmac.new(key=(\n    \"open \"\n    \"honeysuckle\"), msg=m, digestmod=\"md5\")".into(), "honeysuckle"),
        one("jwt.py", "import jwt\nt = jwt.encode(\n    body,\n    \"larkspur\", algorithm=\"HS256\")".into(), "larkspur"),
        one("continued.py", "password = \\\n    \"wisteria\"; h = hashlib.md5(m)".into(), "wisteria"),
        one("signing.py", "SIGNING_KEY = \"rainbow42\"\nh = hmac.new(SIGNING_KEY, m, hashlib.md5)".into(), "rainbow42"),
        one("literal.js", "const h = crypto.createHmac('md5', 'bluebell');".into(), "bluebell"),
        one("literal.go", "h := hmac.New(md5.New, []byte(\"buttercup\"))".into(), "buttercup"),
        one(
            "Literal.java",
            "h = Mac.getInstance(\"HmacMD5\"); h.init(new SecretKeySpec(\"chrysanthemum\".getBytes(), \"HmacMD5\"));".into(),
            "chrysanthemum",
        ),
        one("numbers.py", "h = hmac.new(bytes([0x9f, 0x3a, 0xc7, 0xe1, 0x5b, 0x08, 0xd2, 0x64]), m, hashlib.md5)".into(), "0xc7, 0xe1"),
        one("token.py", "h = hashlib.md5(get(\"https://db.example/x?token=hydrangea7\"))".into(), "hydrangea7"),
        one("base85.py", "h = hashlib.md5(m); k = \"wmIH)PaA8vNk{Qs*ZT0cR%yLb2Gd+Jx=\"".into(), "wmIH)PaA8vNk{Qs*ZT0cR%yLb2Gd+Jx="),
        one("invisible.py", "h = hashlib.md5(m); pass\u{200b}word = \"tiger\u{200b}iris\"".into(), "iris"),
    ]
}

/// No 8 characters of `secret` in a row (or all of a shorter one).
fn assert_gone(out: &str, secret: &str, at: &str) {
    let n = secret.len().min(8);
    for i in 0..=secret.len() - n {
        assert!(!out.contains(&secret[i..i + n]), "{:?} of a secret is in {at}", &secret[i..i + n]);
    }
}

#[test]
fn no_piece_of_a_secret_is_in_any_output() {
    let t = tempfile::tempdir().unwrap();
    let lines = secret_lines();
    for (file, line, _) in &lines {
        write(t.path(), file, if file.ends_with(".py") { format!("import hashlib, hmac\n{line}\n") } else { format!("{line}\n") });
    }
    let all = outputs(t.path());
    for (name, out) in &all {
        for (file, _, secrets) in &lines {
            for s in secrets {
                assert_gone(out, s, &format!("{name}, from {file}"));
            }
        }
    }
    // Not because the file was passed over: each one has a finding, and the
    // algorithm is still in its evidence.
    let json = &all.iter().find(|(n, _)| *n == "json").unwrap().1;
    let doc: serde_json::Value = serde_json::from_str(json).unwrap();
    let findings = doc["findings"].as_array().unwrap();
    for (file, _, _) in &lines {
        let of: Vec<_> = findings.iter().filter(|f| f["location"]["path"] == *file).collect();
        assert!(!of.is_empty(), "{file} has no finding");
        let shown = format!("{of:?}").to_lowercase();
        assert!(["md5", "tlsv1", "hmac", "hs256"].iter().any(|a| shown.contains(a)), "{file}: {shown}");
    }
}

/// U1b-6, U1b-7, U1b-13, U5b-6: a secret in a dependency, a notebook's kernel
/// and an image's or package's place, none of them source code.
#[test]
fn no_credential_of_a_declared_name_or_version_is_in_any_output() {
    let t = tempfile::tempdir().unwrap();
    let body = "Zq9Xw7Lk3Vb5Nm1Pr8Td6Gh2Js4Fa0Yc";
    write(
        t.path(),
        "package.json",
        format!(
            r#"{{"dependencies":{{"jose":"https://h.example/x.tgz?token={body}","elliptic":"https://bob:{body}@h.example/x.tgz",
            "openai":"=sk-{body}","@langchain/hf_{body}":"1.0.0","langchain":"1.0.0-hf_{body}"}}}}"#
        ),
    );
    write(t.path(), "requirements.txt", format!("cryptography @ https://ghp_{body}0a1b@h.example/c.whl\nlangchain-hf_{body}==1.0\n"));
    write(t.path(), "n.ipynb", format!(r#"{{"cells": [], "metadata": {{"kernelspec": {{"language": "hf_{body}00"}}}}}}"#));
    for (name, out) in outputs(t.path()) {
        assert_gone(&out.to_lowercase(), &body.to_lowercase(), name);
        assert!(name == "stderr" || name == "sarif" || !out.is_empty(), "{name}");
    }
}

/// U1b-9 and U1b-10: a private key without a PEM header is a finding in every
/// output, and nothing of its value is in any; a key file that nothing could
/// read fails the gate.
#[test]
fn a_private_key_in_another_form_is_reported_and_not_shown() {
    let t = tempfile::tempdir().unwrap();
    let url = "Zk3qT9-Lw2VbR_Py7HsDcGf-5mKa8QeUv_0tXiOl4Y";
    let b64 = "Zk3qT9xLw2VbRnPy7HsDcGfJ5mKa8QeU+/0tXiOl4Yc=";
    write(t.path(), "key.jwk", format!(r#"{{"kty":"EC","crv":"P-256","d":"{url}"}}"#));
    write(t.path(), "wg0.conf", format!("[Interface]\nPrivateKey = {b64}\n"));
    // `-----BEGIN PRIVATE KEY-----` and a body, as base64.
    let secret = "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCk1JRkFLRUZBS0VGQUtF";
    write(t.path(), "secret.yaml", format!("kind: Secret\ndata:\n  tls.key: {secret}\n"));
    for (name, out) in outputs(t.path()) {
        for s in [url, b64, &secret[40..]] {
            assert_gone(&out, s, name);
        }
        if matches!(name, "json" | "cbom" | "sarif" | "markdown") {
            for file in ["key.jwk", "wg0.conf", "secret.yaml"] {
                assert!(out.contains(file), "{file} is not in {name}");
            }
        }
    }
    let gate = |file: &str, body: &str| {
        let t = tempfile::tempdir().unwrap();
        write(t.path(), "main.py", "print(1)\n");
        write(t.path(), file, body);
        let run = Command::new(env!("CARGO_BIN_EXE_aegisq")).arg("scan").arg(t.path()).args(["--fail-on", "info"]).output().unwrap();
        run.status.code()
    };
    assert_eq!(gate("notes.txt", "words\n"), Some(0));
    assert_ne!(gate("server.key", b64), Some(0));
    assert_ne!(gate("key.json", &format!(r#"{{"kty":"EC","d":"{url}"}}"#)), Some(0));
}

/// `markdown` without its inline code, in which HTML and links are inert.
fn outside_code(markdown: &str) -> String {
    let unescaped = markdown.replace("\\`", "");
    unescaped.lines().map(|l| l.split('`').step_by(2).collect::<Vec<_>>().join("")).collect::<Vec<_>>().join("\n")
}

/// Hostile names of files, packages and directives.
#[cfg(unix)]
#[test]
fn a_hostile_name_changes_nothing_around_it() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("pro\u{1b}[2Jject\u{202e}<b>");
    let img = "<img src=x onerror=alert(1)>";
    let link = "[click](https:evil.example)";
    for (n, bad) in ["\u{1b}[31m", "\u{9b}2J", "\u{202e}", "a\nb", "a\r", "\u{2066}", "a|b", img, link].iter().enumerate() {
        write(&root, &format!("{n}{bad}.py"), "import hashlib\nh = hashlib.md5(m)\ng = hashlib.new(alg)\n");
        write(&root, &format!("{n}{bad}.pem"), "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
        write(
            &root,
            &format!("{n}/{bad}/x.py"),
            "import hashlib\nh = hashlib.sha1(m)  # aegisq:ignore \u{1b}[2J <img src=y> [a](b) \u{202e}\n",
        );
    }
    write(&root, "package.json", format!("{{\"dependencies\": {{\"node-forge\": \"1.0.0\u{202e}{img}\"}}}}"));
    write(&root, "sshd_config", "KexAlgorithms diffie-hellman-group1-sha1,\u{1b}]0;x\u{7},<img src=z>,[k](https:evil.example)\n");
    write(&root, "nginx.conf", "ssl_protocols TLSv1 \u{202e}<img src=w>;\n");
    let all = outputs(&root);
    for (name, out) in &all {
        let bad: Vec<_> = out.chars().filter(|c| *c != '\n' && is_unsafe_char(*c)).collect();
        assert!(bad.is_empty(), "{name}: {bad:?}");
        assert!(name == &"stderr" || out.contains("md5") || out.contains("MD5") || *name == "aibom", "{name}: {out}");
    }
    let get = |n: &str| all.iter().find(|(m, _)| *m == n).unwrap().1.clone();
    let md = get("markdown");
    let prose = outside_code(&md);
    for live in ["<img", "](https:evil", "](b)", "<b>"] {
        assert!(!prose.replace("\\<", "").replace("\\]", "").contains(live), "{live} is live in {prose}");
    }
    // A name cannot add a row or a column to a table.
    for row in md.lines().filter(|l| l.contains(".py")) {
        assert!(row.starts_with("| ") || row.trim_start().starts_with("- "), "{row}");
    }
    let sarif: serde_json::Value = serde_json::from_str(&get("sarif")).unwrap();
    for r in sarif["runs"][0]["results"].as_array().unwrap() {
        let text = r["message"]["text"].as_str().unwrap();
        assert!(!text.replace("\\]", "").contains("]("), "{text}");
        assert!(!text.contains(is_unsafe_char), "{text}");
    }
    // Paths keep their exact value in the JSON, so that a policy's patterns
    // and a baseline still match.
    let json: serde_json::Value = serde_json::from_str(&get("json")).unwrap();
    let paths: Vec<&str> = json["findings"].as_array().unwrap().iter().filter_map(|f| f["location"]["path"].as_str()).collect();
    assert!(paths.contains(&"3a\nb.py"), "{paths:?}");
}
