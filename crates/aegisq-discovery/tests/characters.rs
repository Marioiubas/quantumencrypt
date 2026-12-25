//! The readers of files take a character of more than one byte at any place
//! (`characters.rs` in `aegisq-core` has the same for the masking rules). A
//! panic in one of them would end the scan of a file, or of all files.

use aegisq_discovery::fuzz;

/// White space of several bytes among them: it ends a word as a space does, and
/// the reader that steps one byte on from it panics (U1B-1).
const CHARACTERS: [char; 6] = ['\u{20ac}', '\u{fffd}', '\u{85}', '\u{a0}', '\u{2003}', '\u{3000}'];

/// `s` with `c` put in at every place, in place of every character, and
/// around every word.
fn variants(s: &str, c: char) -> Vec<String> {
    let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    let mut out = Vec::new();
    for (at, ch) in s.char_indices() {
        out.push(format!("{}{c}{}", &s[..at], &s[at..]));
        out.push(format!("{}{c}{}", &s[..at], &s[at + ch.len_utf8()..]));
        if word(ch) && !s[..at].ends_with(word) {
            let end = s[at..].find(|ch| !word(ch)).map_or(s.len(), |i| at + i);
            out.push(format!("{}{c}{}{c}{}", &s[..at], &s[at..end], &s[end..]));
        }
    }
    out
}

/// Where a panic would be, the message names the input.
fn all(what: &str, read: fn(&[u8]), prefix: &[u8], text: &str) {
    for c in CHARACTERS {
        for v in variants(text, c) {
            let input = [prefix, v.as_bytes()].concat();
            let ended = std::panic::catch_unwind(|| read(&input));
            assert!(ended.is_ok(), "{what}: {v:?}");
        }
    }
}

#[cfg(feature = "ast")]
#[test]
fn source_code_may_have_any_character_anywhere() {
    let rust = "cfg_if! { const BITS: usize = 1024; }\nfn f() { m!(let bits = 1, |n| n, bits => x); RsaPrivateKey::new(&mut r, BITS); }\n";
    all("rust", fuzz::fuzz_ast_rust, &[], rust);
    let python = "try:\n  from md5 import new as n\nexcept ImportError: import hashlib as h\nM = 'md5'\nx = h.new(M, f\"{a['b']}\")\n";
    all("python", fuzz::fuzz_ast_python, &[], python);
    let java = "class A { static final String M = \"MD5\"; void f() { MessageDigest.getInstance(M + \"\"); g(K.b(\"(\"), 1); } }";
    all("java", fuzz::fuzz_ast_java, &[], java);
    let go = "package a\nimport m \"crypto/md5\"\nconst b = 1024\nfunc f() { m.New(); rsa.GenerateKey(r, b); crypto.MD5.New() }\n";
    all("go", fuzz::fuzz_ast_go, &[], go);
    let csharp = "using M = System.X.MD5; class A { const int B = 1024; void F() { M.Create(); new RSACryptoServiceProvider(B); } }";
    all("c#", fuzz::fuzz_ast_csharp, &[], csharp);
    let script = "import{createHash as q}from\"crypto\";const m='md5';q(m).update(`${a}(`);crypto.createHash(process.env.H||\"sha1\");";
    for file in 0..6 {
        all("ts", fuzz::fuzz_ast_ts, &[file], script);
    }
}

/// The line of a finding is masked before it is shown, so an address with a
/// password beside a call is read too.
#[cfg(feature = "ast")]
#[test]
fn the_line_of_a_finding_may_have_any_character_anywhere() {
    for beside in ["u:pw@tcp(h)/db", "u:pw@unix(/s)/db", "u:pw@udp(h)/db", "u:pw@/db", "https://u:pw@h/", "--password 'a b' -u u:pw"] {
        let python = format!("import hashlib\nh(\"{beside}\", hashlib.md5(b\"x\"))\n");
        all("python", fuzz::fuzz_ast_python, &[], &python);
        let go = format!("package a\nimport \"crypto/md5\"\nfunc f() {{ g(`{beside}`, md5.New()) }}\n");
        all("go", fuzz::fuzz_ast_go, &[], &go);
        let rust = format!("fn f() {{ g(\"{beside}\", md5::compute(b\"x\")); }}\n");
        all("rust", fuzz::fuzz_ast_rust, &[], &rust);
    }
}

#[test]
fn settings_may_have_any_character_anywhere() {
    let tls = "server { ssl_protocols TLSv1 TLSv1.3; ssl_ciphers 'RC4-SHA:!MD5\n  AES128-SHA'; # \"x\n ssl_ecdh_curve X25519:P-256; }";
    all("tls", fuzz::fuzz_config_tls, &[], tls);
    all("ssh", fuzz::fuzz_config_ssh, &[], "Match user a\n  KexAlgorithms +diffie-hellman-group1-sha1,x@y\nCiphers \"3des-cbc\" # c\n");
    let hcl = "resource \"aws_kms_key\" \"a\" { customer_master_key_spec = var.p ? \"RSA_2048\" : lookup(m, \"k\", local.x) }\nlocals { x = \"ECC_NIST_P256\" }\n";
    all("hcl", fuzz::fuzz_hcl, &[], hcl);
    all("dotenv", fuzz::fuzz_dotenv, &[], "export OPENAI_API_KEY=\"sk-abcdef\" # c\nBASE_URL='https://u:p@h.example/v1?k=v'\n");
    let mcp = r#"{"mcpServers": {"a": {"command": "uvx", "args": ["--from", "p==1.0", "x"], "env": {"K": "${V}"}}}}"#;
    all("mcp", fuzz::fuzz_mcp_config, &[], mcp);
}
