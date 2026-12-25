//! Ordinary code that an earlier version read as clean: review findings V2-1 to
//! V2-13. Each case is a whole file, scanned with syntax analysis and with line
//! rules alone. A weak use must be reported or listed as a selection made at
//! run time (`?`), never be missing without a trace.

use aegisq_discovery::{scan_bytes_with, ScanStats};

#[path = "../../../testing/growth.rs"]
mod growth;

fn scanned(path: &str, src: &str, syntax: bool) -> (Vec<String>, ScanStats) {
    let mut stats = ScanStats::default();
    let found = scan_bytes_with(path, src.as_bytes(), time::OffsetDateTime::UNIX_EPOCH, syntax, &mut stats);
    let mut out: Vec<(usize, String)> = found.into_iter().filter_map(|f| Some((f.location.line?, f.algorithm?.name))).collect();
    out.extend(stats.runtime_selections.iter().map(|r| (r.line, "?".to_string())));
    out.sort();
    (out.into_iter().map(|(l, n)| format!("{l} {n}")).collect(), stats)
}

/// The findings with syntax analysis, which the `ast` feature turns on.
#[track_caller]
fn analysed(path: &str, src: &str, want: &[&str]) {
    if cfg!(feature = "ast") {
        let (found, stats) = scanned(path, src, true);
        assert_eq!(found, want, "with syntax analysis, {path}: {src}");
        assert_eq!(stats.syntax_fallbacks, 0, "{path}: {src}");
    }
}

#[track_caller]
fn lines_only(path: &str, src: &str, want: &[&str]) {
    assert_eq!(scanned(path, src, false).0, want, "line rules only, {path}: {src}");
}

#[track_caller]
fn both(path: &str, src: &str, want: &[&str]) {
    analysed(path, src, want);
    lines_only(path, src, want);
}

/// V2-1. What stands in a comment or a string imports nothing, binds nothing
/// and renames nothing, in any language.
#[test]
fn an_import_in_a_comment_or_a_string_decides_nothing() {
    // (file, the real import, the call, another import, what the call is)
    let cases = [
        ("a.py", "from hashlib import md5", "x = md5(b)", "from oldlib import md5", "MD5"),
        ("a.py", "import hashlib as h", "x = h.md5(b)", "import foo as h", "MD5"),
        ("a.go", "import h \"crypto/md5\"", "var x = h.New()", "import h \"crypto/sha256\"", "MD5"),
        ("a.kt", "import java.security.MessageDigest as D", "val x = D.getInstance(\"MD5\")", "import a.b.C as D", "MD5"),
        (
            "a.cs",
            "using H = System.Security.Cryptography.MD5;",
            "class A { object x = H.Create(); }",
            "using H = System.Security.Cryptography.SHA256;",
            "MD5",
        ),
        ("a.js", "import {createHash as h} from \"crypto\";", "h(\"md5\");", "import {randomUUID as h} from \"crypto\";", "MD5"),
        ("a.js", "const h = require(\"crypto\").createHash;", "h(\"md5\");", "const h = require(\"crypto\").randomUUID;", "MD5"),
        ("a.js", "const {createHash: h} = require(\"crypto\");", "h(\"md5\");", "const {randomUUID: h} = require(\"crypto\");", "MD5"),
        ("a.js", "import * as c from \"crypto\";", "c.createHash(\"md5\");", "import * as c from \"./sha256\";", "MD5"),
        ("a.rs", "use md5::Md5 as H;", "fn f() { let x = H::new(); }", "use sha2::Sha256 as H;", "MD5"),
    ];
    for (path, import, call, other, want) in cases {
        let texts: &[&str] = match path {
            "a.py" => &[
                "# @",
                "#: ; @",
                "\"\"\"\n@\n\"\"\"",
                "'''doc\n  it's\n@\n'''",
                "s = \"a; @\"",
                "s = r'\\\\; @'",
                "s = f\"\"\"\n@\n\"\"\"",
            ],
            "a.go" => &["// @", "/*\n@\n*/", "var s = `\n@\n`", "var r = '\"' // @"],
            "a.js" => &["// @", "/*\n@\n*/", "s = `\n@\n`;", "s = `${a(`b`)}\n@\n`;", "r = /[\"'`/]/; // @", "a = b / c; // it's @"],
            "a.rs" => &[
                "// @",
                "/*\n/* nested */\n@\n*/",
                "const S: &str = r#\"\n\"@\n\"#;",
                "const S: &str = \"\n@\n\";",
                "/// don't @",
                "const C: char = '\"'; // @",
            ],
            "a.cs" => &[
                "// @",
                "/*\n@\n*/",
                "class B { string s = @\"\"\"\n@@\n\"; }",
                "class B { char c = '\"'; } // @",
                "class B { string s = \"\"\"\n@@\n\"\"\"; }",
            ],
            _ => &["// @", "/*\n@\n*/", "val s = \"\"\"\n@\n\"\"\"", "val c = '\"' // @"],
        };
        for text in texts {
            let text = if text.contains("@@") { text.replace("@@", other) } else { text.replace('@', other) };
            // Beside the import, and between it and the call.
            let mut sources = vec![format!("{import}\n{text}\n{call}\n")];
            if text.starts_with(['#', '/']) && !text.contains('\n') {
                sources.push(format!("{import}  {text}\n{call}\n"));
            }
            // A using directive stands before every declaration.
            if matches!(path, "a.cs" | "a.go") {
                sources = vec![format!("{import}\n{call}\n{text}\n")];
            }
            for src in sources {
                let src = if path == "a.go" { format!("package a\n{src}") } else { src };
                let line = src.lines().position(|l| l == call).unwrap() + 1;
                both(path, &src, &[&format!("{line} {want}")]);
            }
        }
        // The same import as code still counts.
        let src = format!("{}{other}\n{call}\n", if path == "a.go" { "package a\n" } else { "" });
        let found = scanned(path, &src, false).0;
        assert!(!found.iter().any(|f| f.ends_with(want)) || call.contains("createHash") || path == "a.kt", "{src}: {found:?}");
    }
}

/// V2-1: a mark that opens nothing hides no import after it.
#[test]
fn an_open_quote_or_comment_mark_hides_no_import() {
    lines_only("a.py", "s = 'it\nfrom hashlib import md5 as h\nx = h(b)\n", &["3 MD5"]);
    lines_only("a.py", "s = \"\"\"\nfrom hashlib import md5 as h\nx = h(b)\n", &["3 MD5"]);
    lines_only("a.js", "t = /* open\nimport {createHash as h} from 'crypto';\nh('md5');\n", &["3 MD5"]);
    both("a.js", "const p = <p>don't</p>;\nimport {createHash as h} from 'crypto';\nh('md5');\n", &["3 MD5"]);
    both("a.js", "const g = 'src/*.js', r = /\\/*x/;\nimport {createHash as h} from 'crypto';\nh('md5'); // */\n", &["3 MD5"]);
    both("a.rs", "fn f<'a>(x: &'a str) {}\nuse md5::Md5 as H;\nfn g<'b>() { let x = H::new(); }\n", &["3 MD5"]);
    both("A.kt", "/* a /* b */ c */\nimport java.security.MessageDigest as D\nval x = D.getInstance(\"MD5\")\n", &["3 MD5"]);
}

/// V2-6. A name that is imported twice may be either.
#[test]
fn a_name_imported_twice_keeps_both_readings() {
    let py = "try:\n    from hashlib import md5\nexcept ImportError:\n    from md5 import new as md5\nx = md5(b\"a\").hexdigest()\n";
    both("a.py", py, &["5 MD5"]);
    let turned = "try:\n    from fast import md5\nexcept ImportError:\n    from hashlib import md5\nx = md5(b\"a\").hexdigest()\n";
    both("a.py", turned, &["5 MD5"]);
    both(
        "a.py",
        &turned.replace(
            "fast import md5\nexcept ImportError:\n    from hashlib import md5",
            "hashlib import md5\nexcept ImportError:\n    from fast import md5",
        ),
        &["5 MD5"],
    );
    both("a.py", "if old:\n    import hashlib as h\nelse:\n    import blake3 as h\nx = h.md5(b)\n", &["5 MD5"]);
    both(
        "a.js",
        "let h;\nif (n) { var { createHash: g } = require('crypto'); } else { var { createHash: g } = require('./own'); }\ng('md5');\n",
        &["3 MD5"],
    );
    both(
        "a.rs",
        "#[cfg(a)]\nuse md5::Md5 as H;\n#[cfg(b)]\nuse sha2::Sha256 as H;\nfn f() { let x = H::new(); }\n",
        &["5 MD5", "5 SHA-256"],
    );
    // Two names with two readings each, on one line.
    let two = "try:\n    from hashlib import md5, sha1\nexcept ImportError:\n    from a import md5, sha1\nx = md5(b) + sha1(b)\n";
    both("a.py", two, &["5 MD5", "5 SHA-1"]);
}

/// V2-6: more readings than are kept are said to be missing.
#[test]
fn a_name_with_too_many_readings_is_counted() {
    let src: String = (0..20).map(|i| format!("from m{i} import f\n")).collect::<String>() + "f(1)\n";
    let (_, stats) = scanned("a.py", &src, true);
    assert!(!stats.incomplete_because().is_empty());
}

/// V2-7. How bundlers write imports.
#[test]
fn minified_imports_are_read() {
    for import in [
        "import{createHash as h}from\"crypto\";",
        "import c,{createHash as h}from\"crypto\";",
        "import{randomBytes as r,createHash as h}from'node:crypto';",
        "import { createHash\n  as h } from \"crypto\";",
        "import {/* one */ createHash as h /* two */} from \"crypto\";",
        "import { // one, two\n createHash as h\n} from \"crypto\";",
        "const{createHash:h}=require(\"crypto\");",
        "const {createHash : h} = require ( \"crypto\" );",
        "const h=require(\"crypto\").createHash;",
        "const a=1,h=require('crypto').createHash,b=2;",
        "const { createHash: h } = await import('crypto');",
    ] {
        let line = import.lines().count() + 1;
        both("a.js", &format!("{import}\nh(\"md5\");\n"), &[&format!("{line} MD5")]);
        both("a.mjs", &format!("{import}h(\"md5\");\n"), &[&format!("{} MD5", line - 1)]);
    }
    for import in
        ["import*as c from\"crypto\";", "import d,*as c from\"crypto\";", "const c=require (\"crypto\");", "import c from\"crypto\";"]
    {
        both("a.js", &format!("{import}\nc.createHash(\"md5\");\n"), &["2 MD5"]);
    }
}

/// V2-5, and the reading of comments and strings for V2-1.
#[test]
fn imports_are_followed_in_linear_time() {
    let scan = |path: &'static str| move |src: &String| drop(scanned(path, src, false));
    growth::assert_linear("Python imports on one line", 25_000, |n| "from q import a;".repeat(n / 8) + &"a;".repeat(n), scan("a.py"));
    growth::assert_linear("Rust imports on one line", 25_000, |n| "use q::a;".repeat(n / 4) + &"a;".repeat(n), scan("a.rs"));
    let marks = ["\"\"\"", "'", "/*", "`", "r#\"", "@\"", "a", " ", "\\", "\n", "'''", "//", "#", "*/", "${"];
    for (path, import) in [("a.py", "import a"), ("a.js", "import a"), ("a.kt", "import a"), ("a.rs", "use a::b;"), ("a.cs", "using a;")] {
        for step in [1, 2, 4, 7] {
            let make = |n: usize| (0..n).map(|i| marks[(i * step + i / 97) % marks.len()]).collect::<String>() + "\n" + import;
            growth::assert_linear(&format!("marks in {path}, step {step}"), 5_000, make, scan(path));
        }
        for open in marks {
            let make = |n: usize| format!("{import}\n{}", format!("{open} x").repeat(n));
            growth::assert_linear(&format!("open {open} in {path}"), 5_000, make, scan(path));
        }
    }
}

/// V2-2. Brackets in a string are text, and arguments nest.
#[test]
fn what_stands_in_an_argument_does_not_hide_the_call() {
    let deep = |n: usize| format!("{}x{}", "f(".repeat(n), ")".repeat(n));
    let py = [
        ("AES.new(@, AES.MODE_ECB)", "AES-ECB"),
        ("AES.new(@, 1)", "AES-ECB"),
        ("AES.new(@, mode=AES.MODE_ECB)", "AES-ECB"),
        ("AES.new(@, AES.MODE_CBC, iv)", "AES-CBC"),
        ("hmac.new(@, m, hashlib.md5)", "HMAC-MD5"),
        ("HMAC.new(@, m, MD5)", "HMAC-MD5"),
        ("jwt.encode(@, k, algorithm=\"RS256\")", "RSA"),
        ("rsa.generate_private_key(@, key_size=1024)", "RSA-1024"),
    ];
    let keys = [
        "b\"Th1s(1sASecretK!\"",
        "b'a)'",
        "'\"('",
        "\"it's (\"",
        "b\"a,b\"",
        "b\"[{(\"",
        "\"\\\"(\"",
        "bytes.fromhex(str(os.environ.get(\"K\")))",
        "f(\"(\", g(h(i(j()))))",
    ];
    for (call, want) in py {
        for key in keys.iter().map(|k| k.to_string()).chain([deep(3), deep(8)]) {
            let src = format!("c = {}\n", call.replace('@', &key));
            for syntax in [false, true] {
                let found = scanned("a.py", &src, syntax).0;
                assert!(found.contains(&format!("1 {want}")), "{src}: {found:?}");
            }
        }
    }
    let go = "package a\nfunc f() {\n\tx := @\n}\n";
    for (call, want) in [
        ("rsa.GenerateKey(r(\"(\", \",\"), 1024)", "RSA-1024"),
        ("rsa.GenerateKey(r([]int{1, 2}, a[b(1, 2)]), 1024)", "RSA-1024"),
        ("rsa.GenerateKey([]R{a, b}[0], 1024)", "RSA-1024"),
        ("pbkdf2.Key([]byte(\"a(b\"), s, 1, 32, sha1.New)", "PBKDF2-HMAC-SHA-1"),
    ] {
        for syntax in [false, true] {
            let found = scanned("a.go", &go.replace('@', call), syntax).0;
            assert!(found.contains(&format!("3 {want}")), "{call}: {found:?}");
        }
    }
    for (path, call, want) in [
        ("a.c", "void f(void) { EVP_MD_fetch(g(a, \"(,\"), \"MD5\", 0); }", "MD5"),
        ("a.c", "void f(void) { RSA_generate_key_ex(r(a, b(c(d))), 1024, e, 0); }", "RSA-1024"),
        ("a.c", "void f(void) { SSL_CTX_set_cipher_list(g(a, b), \"RC4-MD5\"); }", "RC4"),
        ("a.php", "<?php $c = openssl_encrypt(f(\"(,\", g(h(i()))), 'des-ecb', $k);", "DES"),
        ("a.php", "<?php $c = openssl_digest([1, 2][0], 'md5');", "MD5"),
        ("a.rs", "fn f() { let k = RsaPrivateKey::new(&mut g(a, \"(\"), 1024); }", "RSA-1024"),
        ("a.rs", "fn f() { let k = RsaPrivateKey::new_with_exp(&mut g(a, b), 1024, e); }", "RSA-1024"),
        ("a.cs", "class A { void F() { var p = new RsaKeyGenerationParameters(E(\"(,\", f(g(1))), r, 1024, 80); } }", "RSA-1024"),
        ("a.js", "crypto.generateKeyPairSync('rsa', { a: { b: { c: { d: '}' } } }, modulusLength: 1024 });", "RSA-1024"),
        ("a.js", "importSPKI(f(a, '('), 'RS256');", "RSA"),
        ("a.js", "crypto.subtle.importKey('raw', f(a, b), 'ECDH', true, []);", "ECDH"),
        ("A.java", "class A { void f() { c.unwrap(k(\"(\", g(h(i()))), \"RC4\", Cipher.SECRET_KEY); } }", "RC4"),
    ] {
        let found = scanned(path, call, false).0;
        assert!(found.contains(&format!("1 {want}")), "line rules, {call}: {found:?}");
        if cfg!(feature = "ast") {
            let found = scanned(path, call, true).0;
            assert!(found.contains(&format!("1 {want}")), "syntax, {call}: {found:?}");
        }
    }
    // A version of TLS is a protocol and no algorithm.
    let call = "void f(void) { SSL_CTX_set_min_proto_version(g(a, \"(\"), TLS1_VERSION); }";
    let mut stats = ScanStats::default();
    let found = scan_bytes_with("a.c", call.as_bytes(), time::OffsetDateTime::UNIX_EPOCH, false, &mut stats);
    assert_eq!(found.len(), 1, "{call}: {found:?}");
}

/// V2-2: a call whose arguments cannot be read is still a call.
#[test]
fn a_call_that_cannot_be_read_is_reported_with_what_is_known() {
    let deep = format!("{}x{}", "f(".repeat(40), ")".repeat(40));
    both("a.py", &format!("c = AES.new({deep}, AES.MODE_ECB)\n"), &["1 AES"]);
    both("a.py", "c = AES.new(key, mode)\n", &["1 ?", "1 AES"]);
    both("a.py", "k = ec.generate_private_key(curve())\n", &["1 ECDSA"]);
    both("a.py", "k = ECC.generate(**options)\n", &["1 ECDSA"]);
    both("a.go", "package a\nvar k, _ = ecdsa.GenerateKey(curve, r)\n", &["2 ECDSA"]);
    both("a.go", "package a\nvar k = pbkdf2.Key(p, s, 1, 32, h)\n", &["2 PBKDF2"]);
    both("a.go", "package a\nvar k = hkdf.New(h, s, a, b)\n", &["2 HKDF"]);
    both("a.cs", "class A { object p = new RsaKeyGenerationParameters(e, r, bits, 80); }\n", &["1 RSA"]);
    // Line rules alone read the arguments on the lines that follow too.
    lines_only("a.py", "c = AES.new(\n    key,\n    AES.MODE_ECB)\n", &["1 AES", "1 AES-ECB"]);
    analysed("a.py", "c = AES.new(\n    key,\n    AES.MODE_ECB)\n", &["1 AES-ECB"]);
}

/// V2-2: the size of one call is still not lent to another.
#[test]
fn an_argument_keeps_its_own_size() {
    both("a.py", "k = rsa.generate_private_key(65537, f(key_size=4096), key_size=1024)\n", &["1 RSA-1024"]);
    both("a.py", "k = rsa.generate_private_key(e, f(key_size=4096))\n", &["1 RSA"]);
    both("a.go", "package a\nvar k, _ = rsa.GenerateKey(pick(rand.Reader, 4096), 1024)\n", &["2 RSA-1024"]);
    both("a.go", "package a\nvar k, _ = rsa.GenerateKey(pick(\"(\", 4096), 1024)\n", &["2 RSA-1024"]);
}

/// V2-2: the patterns that read past arguments take linear time.
#[test]
fn arguments_are_read_in_linear_time() {
    let pieces = ["AES.new(", "\"(\"", "a, ", ")", "f(g(", "'", "\n", "MODE_ECB", "rsa.generate_private_key(", "[{", "\\"];
    // With syntax analysis both sizes use up its time budget: one that does
    // and one that does not cannot be compared.
    for (syntax, size) in [(false, 10_000), (true, 20_000)] {
        for step in [1, 2, 3, 5, 9] {
            let make = |n: usize| (0..n).map(|i| pieces[(i * step + i / 89) % pieces.len()]).collect::<String>();
            growth::assert_linear(&format!("arguments, step {step}, syntax {syntax}"), size, make, |src| {
                drop(scanned("a.py", src, syntax))
            });
        }
        let make = |n: usize| "c = AES.new(\"(\", x, ".repeat(n);
        growth::assert_linear("open calls", 2_000, make, |src| drop(scanned("a.py", src, syntax)));
    }
}

/// V2-8. Digests of common libraries, by call and by value.
#[test]
fn common_digest_calls_have_rules() {
    let go = "package a\nfunc f() {\n\tx := @\n}\n";
    for (call, want) in [
        ("crypto.MD5.New()", &["3 MD5"][..]),
        ("crypto.SHA1.New()", &["3 SHA-1"]),
        ("crypto.SHA256.New()", &["3 SHA-256"]),
        ("rsa.SignPKCS1v15(r, k, crypto.SHA1, d)", &["3 RSA", "3 SHA-1"]),
        ("k.Sign(r, d, crypto.MD5)", &["3 MD5"]),
        ("h == crypto.SHA1", &[]),
        ("crypto.SHA256", &[]),
    ] {
        both("a.go", &go.replace('@', call), want);
    }
    both("a.go", "package a\nfunc f(h crypto.Hash) {\n\tswitch h {\n\tcase crypto.MD5, crypto.SHA1:\n\t}\n}\n", &[]);
    both("a.go", "package a\nimport c \"crypto\"\nvar h = c.MD5.New()\n", &["3 MD5"]);
    let java = "class A { Object f() { return @; } }\n";
    for (call, want) in [
        ("DigestUtils.md5Hex(x)", "MD5"),
        ("DigestUtils.md5(x)", "MD5"),
        ("DigestUtils.md5DigestAsHex(x)", "MD5"),
        ("DigestUtils.shaHex(x)", "SHA-1"),
        ("DigestUtils.sha1Hex(x)", "SHA-1"),
        ("DigestUtils.sha256Hex(x)", "SHA-256"),
        ("DigestUtils.sha3_256Hex(x)", "SHA3-256"),
        ("DigestUtils.sha512_256Hex(x)", "SHA-512/256"),
        ("DigestUtils.getMd5Digest()", "MD5"),
        ("DigestUtils.getDigest(\"MD5\")", "MD5"),
        ("new DigestUtils(MessageDigestAlgorithms.MD5)", "MD5"),
        ("new DigestUtils(\"MD5\").digestAsHex(x)", "MD5"),
        ("HmacUtils.hmacMd5Hex(k, x)", "HMAC-MD5"),
        ("new HmacUtils(HmacAlgorithms.HMAC_SHA_1, k)", "HMAC-SHA-1"),
        ("Hashing.md5()", "MD5"),
        ("Hashing.sha1().hashBytes(x)", "SHA-1"),
        ("Hashing.sha256()", "SHA-256"),
        ("Hashing.hmacMd5(k)", "HMAC-MD5"),
    ] {
        both("A.java", &java.replace('@', call), &[&format!("1 {want}")]);
    }
    both("A.java", "import static org.apache.commons.codec.digest.DigestUtils.md5Hex;\nclass A { Object o = md5Hex(x); }\n", &["2 MD5"]);
    both("A.java", "import static com.google.common.hash.Hashing.*;\nclass A { Object o = md5(); }\n", &["2 MD5"]);
    both("A.java", "class A { Object o = md5Hex(x); }\n", &[]);
    both("a.kt", "import org.apache.commons.codec.digest.DigestUtils.md5Hex\nval o = md5Hex(x)\n", &["2 MD5"]);
    both("a.py", "k = hashlib.pbkdf2_hmac('sha1', p, s, 1)\n", &["1 PBKDF2-HMAC-SHA-1"]);
}

/// V2-9. `::` with no name before it is C++'s global namespace.
#[test]
fn a_function_of_the_global_namespace_is_a_function() {
    for call in
        ["::MD5(d, n, o)", "return ::MD5(d, n, o)", "x = a ? ::MD5(d, n, o) : 0", "::MD5_Init(&c)", "g(::MD5(d, n, o))", ":: MD5(d, n, o)"]
    {
        both("a.cpp", &format!("void f() {{\n  {call};\n}}\n"), &["2 MD5"]);
    }
    for call in ["Hasher::MD5(d, n, o)", "return Hasher::MD5(d)", "H<int>::MD5(d)", "void Hasher::MD5(d)"] {
        both("a.cpp", &format!("void f() {{\n  {call};\n}}\n"), &[]);
    }
}

/// V2-10. More ways to choose an algorithm at run time.
#[test]
fn a_selection_is_listed_however_the_module_is_named() {
    for call in [
        "require(\"crypto\").createHash(alg)",
        "require('node:crypto').createHash(process.env.H || \"md5\")",
        "(await import(\"crypto\")).createHash(alg)",
        "require(\"crypto\").createHmac(`sha${n}`, k)",
    ] {
        both("a.js", &format!("h = {call};\n"), &["1 ?"]);
    }
    both("a.js", "h = require(\"crypto\").createHash(\"md5\");\n", &["1 MD5"]);
    both("a.js", "h = require(\"./own\").createHash(alg);\n", &[]);
    for (call, want) in [
        ("AES.new(k, mode)", &["1 ?", "1 AES"][..]),
        ("AES.new(k, mode=pick())", &["1 ?", "1 AES"]),
        ("AES.new(mode=m, key=k)", &["1 ?", "1 AES"]),
        ("AES.new(mode=AES.MODE_GCM, key=k)", &["1 AES-GCM"]),
        ("AES.new(k, MODE_OPENPGP)", &["1 AES"]),
        ("jwt.encode(p, k, algorithm=alg)", &["1 ?"]),
        ("jwt.encode(p, k, alg)", &["1 ?"]),
        ("jwt.encode(p, k, algorithm=\"HS256\")", &["1 HMAC-SHA-256"]),
        ("jwt.encode(p, k)", &[]),
        ("hashlib.pbkdf2_hmac(h, p, s, 1)", &["1 ?"]),
        ("hashlib.new(name=h)", &["1 ?"]),
    ] {
        both("a.py", &format!("x = {call}\n"), want);
    }
}

/// V2-3. Java text that looks like `(bits) = 1` or `--(bits)`.
#[test]
fn java_text_binds_no_constant() {
    let far = "x ".repeat(200);
    let file = |extra: &str| {
        format!(
            "class A {{ static final String ALG = \"DES/ECB/PKCS5Padding\"; static final int BITS = 1024;\n  void f(int n) {{ {}\n    c = Cipher.getInstance(ALG);\n    g.initialize(BITS); }} }}\nclass G {{ KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\"); }}\n",
            extra.replace('\n', " ")
        )
    };
    let far_comment = format!("/* ---- (settings {far}) */");
    let far_string = format!("s = \"--( {far}\";");
    for harmless in [
        "/* ---- (settings) ALG BITS */",
        "/** Key size n(BITS) = 1024. */",
        "s = \"select * from t where lower(ALG) = ?\";",
        "/* (ALG)++ */",
        &far_comment,
        &far_string,
        "while (n > BITS) --n;",
        "if (n > BITS) ++n;",
        "for (;;) { --(n); use(ALG, BITS); }",
        "--(a[n]); h(ALG);",
        "n = 3 - -(BITS);",
    ] {
        let found = scanned("A.java", &file(harmless), true).0;
        if cfg!(feature = "ast") {
            assert!(found.contains(&"3 DES".to_string()), "{harmless}: {found:?}");
        }
    }
    // What does bind it still does.
    for bound in ["(ALG) = x;", "((A.ALG)) = x;", "(ALG) /* ( */ = x;", "(ALG)++;", "--(ALG);", "-- /* c */ (this.ALG);", "++(o.p.ALG);"] {
        let found = scanned("A.java", &file(bound), true).0;
        assert!(!found.contains(&"3 DES".to_string()), "{bound}: {found:?}");
    }
    // The same in the body of a wrapper.
    let wrapper = "class A {\n  byte[] h(String a) { /* ---- (a) */ s = \"(a) = 1\"; return MessageDigest.getInstance(a).digest(); }\n  byte[] g() { return h(\"MD5\"); }\n}\n";
    if cfg!(feature = "ast") {
        assert!(scanned("A.java", wrapper, true).0.contains(&"3 MD5".to_string()));
    }
}

/// V2-4. Each escape is read to its own end only.
#[test]
fn escapes_are_read_in_linear_time() {
    for (path, before, after) in [
        ("a.js", "x = \"", "\";\ncreateHash(\"md5\");\n"),
        ("a.js", "/* ", " */\ncreateHash(\"md5\");\n"),
        ("a.js", "", "\ncreateHash(\"md5\");\n"),
        ("a.ts", "x = `", "`;\ncreateHash(\"md5\");\n"),
        ("A.java", "class A { String x = \"", "\"; }\n"),
        ("a.cs", "class A { string x = \"", "\"; }\n"),
    ] {
        for piece in ["\\u{", "\\u{0", "\\u{x\\", "\\uuu{0000000000"] {
            let make = |n: usize| format!("{before}{}{after}", piece.repeat(n / piece.len()));
            growth::assert_linear(&format!("{piece} after {before:?} in {path}"), 100_000, make, |s: &String| {
                drop(scanned(path, s, true));
            });
        }
    }
    // A name spelled with an escape is still another spelling of one.
    let js = |name: &str| format!("const ALG = \"md5\";\n{name} = f();\nh = crypto.createHash(ALG);\n");
    analysed("a.js", &js("\\u{41}LG"), &["3 ?"]);
    analysed("a.js", &js("\\u{000000000041}LG"), &["3 ?"]);
    analysed("a.js", &js("\\u0041LG"), &["3 ?"]);
    analysed("a.js", &js("B"), &["3 MD5"]);
}

/// V2-11. No name comes from an interface or class without constants.
#[test]
fn a_constant_is_seen_in_a_class_with_a_harmless_base() {
    let java = |head: &str, class: &str| {
        format!("{head}class A {{ static final String ALG = \"MD5\";\n{class} {{ void f() {{\nMessageDigest.getInstance(ALG); }} }}\n}}\n")
    };
    for class in [
        "Object o = new Runnable()",
        "Object o = new Comparator<String>()",
        "Object o = new java.util.concurrent.Callable<byte[]>()",
        "class B implements Runnable, Comparable<B>",
        "class B extends Thread",
        "class B extends C implements AutoCloseable",
        "record B(int i) implements Runnable",
        "interface B extends Runnable",
        "class B",
    ] {
        let class = format!("static class C {{ int i; }} {class}").replace("Object o = new", "Object o = new");
        let src = java("import java.util.*; ", &class).replace("\n}\n", "; }\n");
        analysed("A.java", &src, &["3 MD5"]);
    }
    for (head, class) in [
        ("", "Object o = new Base()"),
        ("", "class B extends other.Runnable"),
        ("import my.Runnable; ", "Object o = new Runnable()"),
        ("interface Runnable extends Constants {} ", "Object o = new Runnable()"),
        ("class C extends Base {} ", "class B extends C"),
        ("class C {} class D { class C extends Base {} } ", "class B extends C"),
        ("class C extends D {} class D extends C {} ", "class B extends C"),
        ("", "class B implements Runnable, Constants"),
    ] {
        let src = java(head, class).replace("\n}\n", "; }\n");
        analysed("A.java", &src, &["3 ?"]);
    }
    // A name of the base with another value has no one value.
    analysed("A.java", &java("class C { static final String ALG = \"SHA-256\"; } ", "class B extends C"), &["1 SHA-256", "3 ?"]);

    let cs = |head: &str, class: &str| {
        format!("{head}class A {{ const int BITS = 1024;\n{class} {{ void F() {{\nvar r = new RSACryptoServiceProvider(BITS); }} }}\n}}\n")
    };
    for class in ["class B : IDisposable", "class B : IEquatable<B>, System.IComparable", "struct B : C", "record B : IDisposable"] {
        analysed("a.cs", &cs("interface C {} ", class), &["3 RSA-1024"]);
    }
    for (head, class) in
        [("", "class B : Base"), ("using IDisposable = My.Base; ", "class B : IDisposable"), ("", "partial class B : IDisposable")]
    {
        analysed("a.cs", &cs(head, class), &["3 RSA"]);
    }
}

/// The decorators of the file that change nothing (review, under "Low").
#[test]
fn a_decorator_that_passes_its_arguments_on_is_followed() {
    let py = |decorator: &str, on: &str| {
        format!("{decorator}\n\nclass A:\n    {on}\n    def h(self, name):\n        return hashlib.new(name)\n    def g(self):\n        return self.h(\"md5\")\n")
    };
    let trace = "def trace(f):\n    \"\"\"Doc.\"\"\"\n    @functools.wraps(f)\n    def inner(*args, **kwargs):\n        log(f.__name__, args, f\"{kwargs}\")\n        return f(*args, **kwargs)\n    return inner\n";
    let call = |src: &str| src.lines().position(|l| l.contains("self.h(")).unwrap() + 1;
    let has_md5 = |src: &str| scanned("a.py", src, true).0.contains(&format!("{} MD5", call(src)));
    if !cfg!(feature = "ast") {
        return;
    }
    assert!(has_md5(&py("", "")), "no decorator");
    assert!(has_md5(&py(trace, "@trace")));
    assert!(has_md5(&py("", "@contextlib.contextmanager")));
    for changed in [
        trace.replace("return f(*args, **kwargs)", "return f(\"sha256\")"),
        trace.replace("return f(*args, **kwargs)", "return f(*args[1:], **kwargs)"),
        trace.replace("return f(*args, **kwargs)", "kwargs[\"name\"] = 1\n        return f(*args, **kwargs)"),
        trace.replace("return f(*args, **kwargs)", "args = ()\n        return f(*args, **kwargs)"),
        trace.replace("return inner", "return other(inner)"),
        trace.replace("(*args, **kwargs):", "(self, *args, **kwargs):"),
        trace.replace("    return inner", "    f = other\n    return inner"),
        format!("{trace}{trace}"),
        format!("{trace}trace = other\n"),
        "from x import trace\n".to_string(),
    ] {
        let src = py(&changed, "@trace");
        assert!(!has_md5(&src), "{src}");
        // Not without a trace.
        assert!(scanned("a.py", &src, true).0.iter().any(|f| f.ends_with(" ?")), "{src}");
    }
    assert!(!has_md5(&py(trace, "@trace(1)")));
}

/// V2-12. The operands of an expression have its type.
#[test]
fn a_target_typed_new_is_read_in_every_place_of_a_value() {
    let one = |body: &str| format!("record A {{\n  {body}\n}}\n");
    for (body, want) in [
        ("RSACryptoServiceProvider r = c ? new(1024) : new(2048);", &["2 RSA-1024", "2 RSA-2048"][..]),
        ("RSACryptoServiceProvider r = c ? key : new(1024);", &["2 RSA-1024"]),
        ("RSACryptoServiceProvider? r = key ?? new(1024);", &["2 RSA-1024"]),
        ("RSACryptoServiceProvider r = (new(1024));", &["2 RSA-1024"]),
        ("RSACryptoServiceProvider G() => c == d ? new(1024) : f(1);", &["2 RSA-1024"]),
        ("RSACryptoServiceProvider G() { return c ? key : new(1024); }", &["2 RSA-1024"]),
        ("RSACryptoServiceProvider K { get; } = new(1024);", &["2 RSA-1024"]),
        ("RC2CryptoServiceProvider G() => new();", &["2 RC2"]),
        ("static RC2CryptoServiceProvider K = new();", &["2 RC2"]),
        ("RSACryptoServiceProvider r = Make(size: new(1024));", &[]),
        ("Point r = c ? new(1024) : new(2048);", &[]),
        ("var r = c ? new(1024) : null;", &[]),
    ] {
        let found = scanned("a.cs", &one(body), true).0;
        if cfg!(feature = "ast") {
            assert_eq!(found, want, "{body}");
        }
        let found = scanned("a.cs", &one(body), false).0;
        // Without the tree a `return` says nothing of its type.
        if !body.contains("return") {
            assert_eq!(found, want, "line rules only, {body}");
        }
    }
    for (body, want) in [
        ("RSACryptoServiceProvider r = n switch { 1 => new(1024), _ => key };", &["2 RSA-1024"][..]),
        ("object r = (RSACryptoServiceProvider)new(1024);", &["2 RSA-1024"]),
        ("RSACryptoServiceProvider[] r = { new(1024), new(2048) };", &["2 RSA-1024", "2 RSA-2048"]),
        ("var r = new RSACryptoServiceProvider[] { new(1024) };", &["2 RSA-1024"]),
        ("RSACryptoServiceProvider[] r = new(1024);", &[]),
        ("System.Func<RSACryptoServiceProvider> r = () => new(1024);", &[]),
    ] {
        analysed("a.cs", &one(body), want);
    }
}

/// V2-13. A macro of the project most likely reads what it is given.
#[test]
fn a_constant_in_an_unknown_macro_does_not_lose_a_weak_size() {
    if !cfg!(feature = "ast") {
        return;
    }
    let of = |head: &str| {
        let mut stats = ScanStats::default();
        let src = format!("{head}\nfn f(r: &mut R) {{ let k = RsaPrivateKey::new(r, BITS); }}\n");
        scan_bytes_with("a.rs", src.as_bytes(), time::OffsetDateTime::UNIX_EPOCH, true, &mut stats)
            .into_iter()
            .map(|f| (f.algorithm.unwrap().name, f.confidence, f.notes))
            .collect::<Vec<_>>()
    };
    let weak = of("const BITS: usize = 1024; fn l() { my_log!(\"{}\", BITS); }");
    assert!(weak.len() == 1 && weak[0].0 == "RSA-1024" && weak[0].1 == aegisq_core::Confidence::Low, "{weak:?}");
    assert!(weak[0].2.iter().any(|n| n.contains("macro")), "{weak:?}");
    // A size that is not weak is not known.
    assert_eq!(of("const BITS: usize = 4096; fn l() { my_log!(\"{}\", BITS); }")[0].0, "RSA");
    // Known macros, and none, leave no doubt.
    for head in ["const BITS: usize = 1024;", "const BITS: usize = 1024; fn l() { println!(\"{}\", BITS); }"] {
        let found = of(head);
        assert!(found[0].0 == "RSA-1024" && found[0].1 == aegisq_core::Confidence::High, "{found:?}");
    }
    // A macro that binds the name.
    for m in [
        "cfg_if! { const BITS: usize = 4096; }",
        "m!(BITS = 4096);",
        "m!(BITS => 4096);",
        "m!(|BITS| 1);",
        "m!(BITS: 4096);",
        "m!(&mut BITS);",
    ] {
        let found = of(&format!("const BITS: usize = 1024; {m}"));
        assert_eq!(found[0].0, "RSA", "{m}: {found:?}");
    }
    // Two definitions are no definition.
    assert_eq!(of("const BITS: usize = 1024; mod m { const BITS: usize = 4096; } my!(BITS);")[0].0, "RSA");
}

/// The lines of the runtime selections in `src`, and whether each algorithm of
/// `found` has a finding.
fn selections(path: &str, src: &str, syntax: bool, found: &[&str]) -> Vec<usize> {
    let mut stats = ScanStats::default();
    let f = scan_bytes_with(path, src.as_bytes(), time::OffsetDateTime::UNIX_EPOCH, syntax, &mut stats);
    for name in found {
        assert!(f.iter().any(|f| f.algorithm.as_ref().is_some_and(|a| a.name == *name)), "{name} in {path}: {src:.200}");
    }
    stats.runtime_selections.iter().map(|r| r.line).collect()
}

/// A call that is resolved says nothing about the others on its line.
#[test]
fn each_call_of_a_line_is_judged_by_itself() {
    let long = "var a=1;".repeat(400);
    let js = "const n=require(\"crypto\");n.createHash(h);n.createHash(\"md5\");n.createHash(g);\n";
    let imported = "import{createHash as q}from\"crypto\";q(\"md5\");q(h);q(g);\n";
    for (path, src, found, want) in [
        ("a.js", js.to_string(), &["MD5"][..], &[1, 1][..]),
        ("a.js", format!("{long}{js}"), &["MD5"], &[1, 1]),
        ("a.js", js.replace(";n.", &format!(";{long}n.")), &["MD5"], &[1, 1]),
        ("a.js", imported.into(), &["MD5"], &[1, 1]),
        ("a.js", imported.replace(";q(", &format!(";{long}q(")), &["MD5"], &[1, 1]),
        ("a.ts", "import {createHash as q} from \"crypto\";\nq(\"md5\");q(h);\n".into(), &["MD5"], &[2]),
        (
            "a.js",
            "require(\"crypto\").createHash(\"md5\");require(\"crypto\").createHash(process.env.H||\"sha1\");\n".into(),
            &["MD5"],
            &[1],
        ),
        ("a.js", "crypto.createHash(crypto.createHash(\"md5\").update(crypto.createHash(x)));\n".into(), &["MD5"], &[1, 1]),
        ("a.py", "hashlib.new(\"md5\"); hashlib.new(h); hashlib.new(name=g)\n".into(), &["MD5"], &[1, 1]),
        ("a.py", "import hashlib as l\nx = [l.new('md5'), l.new(h), l.new(g)]\n".into(), &["MD5"], &[2, 2]),
        ("a.py", "x = AES.new(k, AES.MODE_ECB), AES.new(k, mode)\n".into(), &["AES-ECB"], &[1]),
        (
            "A.java",
            "class A { void f() { MessageDigest.getInstance(\"MD5\"); Cipher.getInstance(a); Mac.getInstance(m); } }\n".into(),
            &["MD5"],
            &[1, 1],
        ),
        (
            "a.c",
            "void f(void) { g(EVP_get_digestbyname(\"MD5\"), EVP_get_digestbyname(n), EVP_MD_fetch(NULL, n, NULL)); }\n".into(),
            &["MD5"],
            &[1, 1],
        ),
        ("a.php", "<?php $x = hash('md5', $d) . hash($a, $d) . openssl_encrypt($d, $m, $k);\n".into(), &["MD5"], &[1, 1]),
        ("a.rb", "x = OpenSSL::Digest.new('MD5'), OpenSSL::Digest.new(a), OpenSSL::Cipher.new(c)\n".into(), &["MD5"], &[1, 1]),
        ("a.cs", "class A { void F() { G(HashAlgorithm.Create(\"MD5\"), HashAlgorithm.Create(n)); } }\n".into(), &["MD5"], &[1]),
    ] {
        for syntax in [false, true] {
            assert_eq!(selections(path, &src, syntax, found), want, "{path}, syntax {syntax}: {src:.300}");
        }
    }
}

/// A line whose calls are all resolved has no record.
#[test]
fn a_line_that_is_resolved_has_no_selection() {
    let long = "var a=1;".repeat(400);
    for (path, src) in [
        ("a.js", "const n=require(\"crypto\");n.createHash(\"sha1\");n.createHash(\"md5\");n.createHmac('sha1',k);\n".to_string()),
        ("a.js", format!("{long}crypto.createHash(\"md5\");{long}crypto.createHash(\"sha1\");\n")),
        ("a.py", "hashlib.new('md5'); hashlib.new(name='sha1'); AES.new(k, AES.MODE_ECB)\n".into()),
        ("a.py", "h = hashlib.new(hashlib.md5().name)\n".into()),
        (
            "A.java",
            "class A { void f() { Mac.getInstance(\"HmacMD5\"); Signature.getInstance(SignatureAlgorithm.RS256.getJcaName()); } }\n".into(),
        ),
        ("A.java", "class A { void f() { MessageDigest.getInstance(MessageDigestAlgorithms.MD5); } }\n".into()),
        ("a.rb", "x = OpenSSL::HMAC.digest(OpenSSL::Digest.new('MD5'), k, d) + OpenSSL::HMAC.new(k, OpenSSL::Digest::SHA1.new)\n".into()),
        ("a.php", "<?php $x = hash('md5', $d) . hash_hmac('sha1', $d, $k);\n".into()),
        ("a.c", "void f(void) { EVP_get_digestbyname(\"MD5\"); EVP_MD_fetch(NULL, \"SHA1\", NULL); }\n".into()),
    ] {
        for syntax in [false, true] {
            assert_eq!(selections(path, &src, syntax, &[]), [0; 0], "{path}, syntax {syntax}: {src:.300}");
        }
    }
    // With the constant of the file, on one line and over several.
    if cfg!(feature = "ast") {
        for (path, src) in [
            ("a.py", "D = 'md5'\nhashlib.new(D); hashlib.new('sha1'); hashlib.new(\n    D)\n"),
            ("a.js", "const D='md5';crypto.createHash(D);crypto.createHash(\"sha1\").update(crypto\n  .createHash(D));\n"),
            ("A.java", "class A { static final String D = \"MD5\"; void f() { MessageDigest.getInstance(D); MessageDigest.getInstance(\"SHA-1\"); } }\n"),
        ] {
            assert_eq!(selections(path, src, true, &["MD5", "SHA-1"]), [0; 0], "{src}");
            assert!(!selections(path, src, false, &["SHA-1"]).is_empty(), "{src}");
        }
    }
    // An expression with an algorithm in it is not one.
    for arg in [
        "hashlib.md5().name if old else alg",
        "x.md5_or(alg)",
        "pick(hashlib.md5)",
        "[hashlib.md5().name, a][i]",
        "'md5' + x",
        "hashlib.md5().name or x",
    ] {
        let src = format!("h = hashlib.new({arg})\n");
        for syntax in [false, true] {
            assert_eq!(selections("a.py", &src, syntax, &[]), [1], "{src}");
        }
    }
}

/// Arguments that are too long to read, or nested without an end, hide no call.
#[test]
fn a_call_with_arguments_too_long_to_read_is_a_selection() {
    let filler = "x+".repeat(3_000);
    for syntax in [false, true] {
        assert_eq!(selections("a.js", &format!("crypto.createHash({filler}y);crypto.createHash(\"md5\");\n"), syntax, &["MD5"]), [1]);
        let n = 20_000;
        let nested = format!("{}{};\n", "crypto.createHash(".repeat(n), ")".repeat(n));
        assert!(selections("a.js", &nested, syntax, &[]).len() >= n - 1);
    }
}

/// One line of 2 MB with thousands of calls, resolved and not.
#[test]
fn the_selections_of_a_line_are_read_in_linear_time() {
    let pieces = [
        "n.createHash(h);",
        "n.createHash(\"md5\");",
        "q(g);",
        "q('sha1');",
        "n.createHash(a.b.c(",
        "q(x.sha256);",
        "'",
        "n\n.createHash(z);",
        "))",
        "\"",
        "q(",
    ];
    for (syntax, size) in [(false, 5_000), (true, 20_000)] {
        for step in [1, 3] {
            // Many lines that syntax analysis reads within its time budget, and
            // more that it does not, cannot be compared.
            for lines in if syntax { &[false][..] } else { &[false, true] } {
                let lines = *lines;
                let make = |n: usize| {
                    let body = (0..n).map(|i| pieces[(i * step + i / 89) % pieces.len()]).collect::<String>();
                    let body = if lines { body } else { body.replace('\n', "") };
                    format!("import*as n from\"crypto\";import{{createHash as q}}from\"crypto\";{body}\n")
                };
                growth::assert_linear(&format!("selections, step {step}, syntax {syntax}, lines {lines}"), size, make, |src| {
                    drop(scanned("a.js", src, syntax));
                });
            }
        }
        // Different arguments, each of which could name an algorithm.
        let make = |n: usize| (0..n).map(|i| format!("crypto.createHash(a.b{i});crypto.createHash(\"md5\");")).collect::<String>();
        growth::assert_linear("different arguments", 2_000, make, |src| drop(scanned("a.js", src, syntax)));
        let make = |n: usize| "crypto.createHash(".repeat(n);
        growth::assert_linear("nested calls", 25_000, make, |src| drop(scanned("a.js", src, syntax)));
    }
}
