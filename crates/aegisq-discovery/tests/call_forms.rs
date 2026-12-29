//! How a call is written must not decide whether it is found, and a value that
//! is not the call's must not be read as its key size: review findings U2b-1,
//! U2b-3, U2b-5 to U2b-11 and C1b-11. Each case is a whole file, scanned with
//! syntax analysis and with line rules alone.

use aegisq_discovery::{scan_bytes_with, ScanStats};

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

/// U2b-1. `@` marks each place of a call where the languages allow a space.
#[test]
fn a_gap_between_the_parts_of_a_call_hides_nothing() {
    // (file, code around the call, the call, what it is)
    let java = ("A.java", "class A { void f() throws Exception {\n", ";\n}}\n");
    let cs = ("A.cs", "class A { void F() {\n", ";\n}}\n");
    let go = ("a.go", "package a\nfunc f() {\n", "\n}\n");
    let rs = ("a.rs", "fn f() {\n", ";\n}\n");
    let c = ("a.c", "void f(void) {\n", ";\n}\n");
    let kt = ("a.kt", "fun f() {\n", "\n}\n");
    let js = ("a.js", "\n", ";\n");
    let py = ("a.py", "\n", "\n");
    let php = ("a.php", "<?php\n", ";\n");
    let rb = ("a.rb", "\n", "\n");
    let cases = [
        (java, "MessageDigest@.@getInstance@(\"MD5\")", "MD5"),
        (java, "MessageDigest@.@getInstance@(name)", "?"),
        (kt, "MessageDigest@.@getInstance@(\"MD5\")", "MD5"),
        (kt, "MessageDigest@.@getInstance@(name)", "?"),
        (cs, "MD5@.@Create@()", "MD5"),
        (cs, "new RSACryptoServiceProvider@(1024)", "RSA-1024"),
        (cs, "new RSACng@(1024)", "RSA-1024"),
        (cs, "new HMACMD5@(key)", "HMAC-MD5"),
        (cs, "HashAlgorithm@.@Create@(name)", "?"),
        (go, "h := md5.@New@()", "MD5"),
        (go, "c, _ := des.@NewCipher@(k)", "DES"),
        (js, "crypto@.@createHash@('md5')", "MD5"),
        (js, "crypto@.@createHash@(name)", "?"),
        (js, "crypto@.@subtle@.@digest@('SHA-1', d)", "SHA-1"),
        (rs, "Rsa@::@generate@(1024)", "RSA-1024"),
        (rs, "MessageDigest@::@md5@()", "MD5"),
        (c, "EVP_md5@()", "MD5"),
        (c, "RSA_generate_key_ex@(r, 1024, e, 0)", "RSA-1024"),
        (c, "EVP_get_digestbyname@(name)", "?"),
        (php, "$h = md5@($a)", "MD5"),
        (php, "$h = hash@($name, $a)", "?"),
        (rb, "k = OpenSSL::PKey::RSA.new@(1024)", "RSA-1024"),
        (py, "h = hashlib@.@new@('md5')", "MD5"),
        (py, "h = hashlib@.@md5@(x)", "MD5"),
        (py, "k = RSA@.@generate@(1024)", "RSA-1024"),
        (py, "h = hashlib@.@new@(name)", "?"),
    ];
    for ((path, before, after), call, want) in cases {
        let line = before.matches('\n').count() + 1;
        let want = format!("{line} {want}");
        for gap in ["", " ", "\t ", " /* why */ "] {
            if gap.contains('*') && matches!(path, "a.py" | "a.rb") {
                continue;
            }
            both(path, &format!("{before}{}{after}", call.replace('@', gap)), &[&want]);
        }
        // A line break before the bracket. In Go, Kotlin and Ruby it ends the
        // statement, and in Python too, outside brackets.
        if matches!(path, "a.go" | "a.kt" | "a.rb" | "a.py") {
            continue;
        }
        let broken = call.replace("@(", "\n  (").replace('@', "");
        both(path, &format!("{before}{broken}{after}"), &[&want]);
        let broken = call.replace("@(", " // (\n  (").replace('@', "");
        both(path, &format!("{before}{broken}{after}"), &[&want]);
    }
    both("a.py", "h = hashlib.new \\\n  ('md5')\n", &["1 MD5"]);
}

/// U2b-1: what is joined is a call, and nothing else.
#[test]
fn a_gap_makes_no_call_of_other_text() {
    both("a.py", "x = 'hashlib . md5 (x)'\n# hashlib . md5 (x)\n", &[]);
    both("a.js", "// createHash ('md5')\nconst s = \"crypto . createHash\"\n('md5')\n", &[]);
    analysed("a.js", "log('crypto.createHash (x)');\n", &[]);
    // PHP's dot joins strings: this is the project's own function.
    both("a.php", "<?php\n$x = $o->md5 ($a);\n", &[]);
}

/// U2b-1, on a line that is read in windows: a comment longer than a window
/// stands between a callee and its bracket.
#[test]
fn a_gap_wider_than_a_window_hides_nothing() {
    let filler = "a();".repeat(600);
    let comment = format!("/*{}*/", " x".repeat(1500));
    both("a.js", &format!("{filler}crypto.createHash {comment} ('md5');{filler}\n"), &["1 MD5"]);
    both("a.js", &format!("{filler}crypto.createHash {comment} (name);{filler}\n"), &["1 ?"]);
    lines_only("a.php", &format!("<?php {filler}$h = md5 {comment} ($a);{filler}\n"), &["1 MD5"]);
}

/// U2b-5: a constant is used only where it is in scope.
#[test]
fn a_constant_of_another_scope_is_not_the_size_of_a_key() {
    let go = "package a\nfunc demo() {\n\tbits := 4096\n\t_ = bits\n}\nfunc f() {\n\trsa.GenerateKey(rand.Reader, bits)\n}\n";
    analysed("a.go", go, &["7 RSA"]);
    analysed("a.go", "package a\nfunc f() {\n\tif b := 4096; b > 1 {\n\t}\n\trsa.GenerateKey(r, b)\n}\n", &["5 RSA"]);
    analysed("a.go", "package a\nfunc f() {\n\trsa.GenerateKey(r, b)\n\tb := 4096\n}\n", &["3 RSA"]);
    let java = "class A extends Base {\n  void d() { int bits = 4096; }\n  void f() { new RSAKeyGenParameterSpec(bits, e); }\n}\n";
    analysed("A.java", java, &["3 RSA"]);
    let java = "class B {\n  static final int BITS = 4096;\n  class I extends Base {\n    void f() { new RSAKeyGenParameterSpec(BITS, e); }\n  }\n}\n";
    analysed("A.java", java, &["4 RSA"]);
    analysed("A.cs", "class C { const int B = 4096; }\nclass A : Base { void F() { RSA.Create(B); } }\n", &["2 RSA"]);
    analysed("A.cs", "partial class A { void F() { RSA.Create(B); } }\nclass C { const int B = 4096; }\n", &["1 RSA"]);
    analysed("a.py", "from settings import *\ndef d():\n    BITS = 4096\ndef f():\n    RSA.generate(BITS)\n", &["5 RSA"]);
    analysed("a.py", "class A:\n    BITS = 4096\n    def f(self):\n        RSA.generate(BITS)\n", &["4 RSA"]);
    analysed("a.rs", "use cfg::*;\nfn d() { const B: u32 = 4096; }\nfn f() { Rsa::generate(B); }\n", &["3 RSA"]);
    analysed("a.rs", "const B: u32 = 4096;\nmod m {\n    fn f() { Rsa::generate(B); }\n}\n", &["3 RSA"]);
    analysed("a.rs", "impl A {\n    const B: u32 = 4096;\n    fn f() { Rsa::generate(B); }\n}\n", &["3 RSA"]);
    let js = "{ const B = 4096; }\nfunction f() { crypto.generateKeyPairSync('rsa', { modulusLength: B }); }\n";
    analysed("a.js", js, &["2 RSA"]);
}

/// U2b-5, the other way round: a constant that is in scope is still read.
#[test]
fn a_constant_in_scope_is_the_size_of_a_key() {
    analysed("a.go", "package a\nfunc f() {\n\trsa.GenerateKey(r, bits)\n}\nconst bits = 1024\n", &["3 RSA-1024"]);
    analysed("a.go", "package a\nfunc f() {\n\tb := 1024\n\tgo func() { rsa.GenerateKey(r, b) }()\n}\n", &["4 RSA-1024"]);
    let java = "class A extends Base {\n  void f() { new RSAKeyGenParameterSpec(B, e); }\n  static final int B = 1024;\n}\n";
    analysed("A.java", java, &["2 RSA-1024"]);
    analysed("A.cs", "class A { const int B = 1024; void F() { RSA.Create(B); } }\n", &["1 RSA-1024"]);
    analysed("a.py", "def f():\n    RSA.generate(BITS)\nBITS = 1024\n", &["2 RSA-1024"]);
    analysed("a.py", "def f():\n    B = 1024\n    def g():\n        return RSA.generate(B)\n", &["4 RSA-1024"]);
    analysed("a.rs", "const B: u32 = 1024;\nmod t {\n    use super::*;\n    fn f() { Rsa::generate(B); }\n}\n", &["4 RSA-1024"]);
    analysed("a.rs", "fn f() {\n    Rsa::generate(B);\n    const B: u32 = 1024;\n}\n", &["2 RSA-1024"]);
    let js = "function f() {\n  if (x) { var B = 1024; }\n  crypto.generateKeyPairSync('rsa', { modulusLength: B });\n}\n";
    analysed("a.js", js, &["3 RSA-1024"]);
}

/// U2b-6: the receiver of a method is no argument, however it is written.
#[test]
fn a_receiver_does_not_shift_the_arguments_of_a_wrapper() {
    let rs = "impl K {\n    fn make(self: Arc<Self>, bits: u32, cache: u32) { Rsa::generate(bits); }\n    fn g(self: Arc<Self>) { self.make(1024, 4096); }\n}\n";
    analysed("a.rs", rs, &["2 RSA", "3 RSA-1024"]);
    let rs =
        "impl K {\n    fn make(&self, a: u32, bits: u32) { Rsa::generate(bits); }\n    fn g(&self) { Self::make(self, 4096, 1024); }\n}\n";
    analysed("a.rs", rs, &["2 RSA", "3 RSA-1024"]);
    let py = "class A:\n    def k(s, bits, e):\n        return RSA.generate(bits, e)\n    def g(self):\n        self.k(1024, 65537)\n";
    analysed("a.py", py, &["3 RSA", "5 RSA-1024"]);
    let py = "class A:\n    @staticmethod\n    def k(bits, e):\n        return RSA.generate(bits, e)\n    def g(self):\n        self.k(1024, 65537)\n";
    analysed("a.py", py, &["4 RSA", "6 RSA-1024"]);
}

/// U2b-7: optional chaining.
#[test]
fn an_optional_call_is_a_call() {
    both("a.js", "crypto.subtle?.digest('SHA-1', d);\n", &["1 SHA-1"]);
    both("a.js", "crypto?.subtle?.digest('SHA-1', d);\n", &["1 SHA-1"]);
    both("a.js", "crypto.subtle.digest?.('SHA-1', d);\n", &["1 SHA-1"]);
    both("a.js", "crypto.subtle\n  ?.digest('SHA-1', d);\n", &["1 SHA-1"]);
    both("a.js", "const m = forge.md.sha1?.create();\n", &["1 SHA-1"]);
    both("a.js", "crypto.subtle?.digest(alg, d);\n", &["1 ?"]);
    both("a.ts", "crypto!.createHash('md5');\n", &["1 MD5"]);
    both("a.php", "<?php\n$k = $o?->hash('md5');\n", &[]);
}

/// U2b-8: C# leaves out the class that the declaration names.
#[test]
fn a_target_typed_new_creates_what_the_declaration_names() {
    both("A.cs", "class A { void F() {\nRSACryptoServiceProvider r = new(1024);\n}}\n", &["2 RSA-1024"]);
    both("A.cs", "class A {\nprivate readonly HMACMD5 h = new(key);\n}\n", &["2 HMAC-MD5"]);
    both("A.cs", "class A {\nMD5CryptoServiceProvider M { get; } = new();\n}\n", &["2 MD5"]);
    both("A.cs", "class A {\nRSACng K => new(1024);\nRSACng G() => new(2048);\n}\n", &["2 RSA-1024", "3 RSA-2048"]);
    analysed("A.cs", "class A {\nRSACng r\n  = new(\n  1024);\n}\n", &["3 RSA-1024"]);
    analysed("A.cs", "class A { RSACng G() {\nreturn new(1024);\n}}\n", &["2 RSA-1024"]);
    // Another class, and one that is not named here.
    both("A.cs", "class A { void F() {\nList<int> l = new(1024);\nvar x = Use(new(1024));\n}}\n", &[]);
}

/// U2b-9: a number that is not the argument is not the size.
#[test]
fn a_number_that_is_not_the_argument_is_not_the_size() {
    both("a.py", "k = rsa.generate_private_key(65537, bits  # TODO key_size=4096\n)\n", &["1 RSA"]);
    both("a.py", "k = rsa.generate_private_key(e=f(key_size=4096), key_size=1024)\n", &["1 RSA-1024"]);
    let js = |options: &str| format!("crypto.generateKeyPairSync('rsa', {{ {options} }});\n");
    let noted = js("modulusLength: process.env.B || 1024, note: 'modulusLength: 4096'");
    analysed("a.js", &noted, &["1 RSA"]);
    // Line rules alone also read strings; the key without a size is there.
    lines_only("a.js", &noted, &["1 RSA", "1 RSA-4096"]);
    both("a.js", &js("modulusLength: 4096, ...options"), &["1 RSA"]);
    both("a.js", &js("modulusLength: 4096 && 1024"), &["1 RSA"]);
    both("a.js", &js("modulusLength: 4096 ? 1024 : 512"), &["1 RSA"]);
    both("a.js", &js("...options, modulusLength: 1024"), &["1 RSA-1024"]);
    both("a.go", "package a\nfunc f() {\n\trsa.GenerateKey(source(a, 4096), 1024)\n}\n", &["3 RSA-1024"]);
    both("a.rs", "fn f() {\n    RsaPrivateKey::new(&mut rng(a, 4096), 1024);\n}\n", &["2 RSA-1024"]);
    // The size is the first argument here, the exponent the second.
    lines_only("a.c", "r = RSA_generate_key(1024, 65537, NULL, NULL);\n", &["1 RSA-1024"]);
}

/// U2b-10: imports that rename, and calls with a call among their arguments.
#[test]
fn an_import_under_another_name_is_followed() {
    both("a.go", "package a\nimport md \"crypto/md5\"\nfunc f() {\n\tmd.New()\n}\n", &["4 MD5"]);
    both("a.go", "package a\nimport (\n\t\"fmt\"\n\t. \"crypto/md5\"\n)\nfunc f() {\n\th := New()\n}\n", &["7 MD5"]);
    both("A.cs", "using H = System.Security.Cryptography.MD5;\nclass A { void F() {\nH.Create();\n}}\n", &["3 MD5"]);
    both("A.cs", "using H = System.Security.Cryptography.HMACMD5;\nclass A { void F() {\nnew H(key);\n}}\n", &["3 HMAC-MD5"]);
    both("A.cs", "using static System.Security.Cryptography.MD5;\nclass A { void F() {\nHashData(x);\n}}\n", &["3 MD5"]);
    both("a.kt", "import java.security.MessageDigest as MD\nval m = MD.getInstance(\"MD5\")\n", &["2 MD5"]);
    both("a.py", "import os as o, hashlib as h\nh.md5(x)\n", &["2 MD5"]);
    both("a.py", "import sys; from hashlib import md5\nmd5(x)\n", &["2 MD5"]);
    both("a.py", "from hashlib import md5; md5(x)\n", &["1 MD5"]);
    both("a.py", "try: from hashlib import md5\nexcept ImportError: pass\nmd5(x)\n", &["3 MD5"]);
    both("a.py", "from hashlib import (md5,  # was sha1)\n    sha1)\nsha1(x)\n", &["3 SHA-1"]);
    both("a.py", "from hashlib import (\n    md5,\n    sha1\n)\nsha1(x)\n", &["5 SHA-1"]);
    both("a.py", "from hashlib import (new,\n    sha1); new(\n 'md5')\n", &["2 MD5"]);
    both("a.js", "const { createHash } = require(\n  'crypto');\ncreateHash('md5');\n", &["3 MD5"]);
    both("a.js", "const c = 1, n = require('crypto');\nn.createHash('md5');\n", &["2 MD5"]);
    // In a call that spans lines too.
    analysed("a.js", "import { createHash as h } from 'crypto';\nh(\n  'md5');\n", &["2 MD5"]);
    analysed("a.js", "import { createHash } from 'crypto';\ncreateHash(\n  name);\n", &["2 ?"]);
    // A name that was not imported stays the project's.
    both("a.go", "package a\nfunc f() {\n\th := New()\n}\n", &[]);
    both("A.cs", "class A { void F() {\nHashData(x);\n}}\n", &[]);
}

/// U2b-10.
#[test]
fn a_call_among_the_arguments_does_not_end_them() {
    both("a.py", "c = AES.new(key.encode('utf-8'), AES.MODE_ECB)\n", &["1 AES-ECB"]);
    both("a.py", "c = AES.new(pad(key.encode('utf-8')), AES.MODE_CBC, iv)\n", &["1 AES-CBC"]);
    both("a.py", "t = hmac.new(key.encode('utf-8'), m.encode(), 'md5')\n", &["1 HMAC-MD5"]);
    both("a.py", "t = jwt.encode(dict(a=1), key(), algorithm='HS256')\n", &["1 HMAC-SHA-256"]);
    both("a.go", "package a\nfunc f() {\n\tm := newMAC(md5.New, key)\n}\n", &["3 MD5"]);
    both("a.go", "package a\nfunc f() {\n\tm := hmac.New(sha1.New, key)\n}\n", &["3 HMAC-SHA-1"]);
    both("a.rs", "fn f() {\n    let h = Md5::default();\n}\n", &["2 MD5"]);
}

/// U2b-11: other spellings of a name, and bindings that are easy to miss.
#[test]
fn a_name_that_is_bound_again_in_another_spelling_has_no_value() {
    let java = |rebind: &str| format!("class A {{ void f() {{\nint bits = 4096;\n{rebind}\nnew RSAKeyGenParameterSpec(bits, e);\n}}}}\n");
    for rebind in ["(bits) = 1024;", "((bits)) >>= 2;", "(bits)--;", "--(bits);", "b\\u0069ts = 1024;", "b\\uu0069ts = 1024;"] {
        analysed("A.java", &java(rebind), &["4 RSA"]);
    }
    analysed("A.java", &java("(a) = 1; b = (bits) == 2; s = \"\\u0069\";"), &["4 RSA-4096"]);
    analysed("A.cs", "class A { void F() {\nint bits = 4096;\n@bits = 1024;\nRSA.Create(bits);\n}}\n", &["4 RSA"]);
    let js = "let bits = 4096;\nb\\u0069ts = 1024;\ncrypto.generateKeyPairSync('rsa', { modulusLength: bits });\n";
    analysed("a.js", js, &["3 RSA"]);
    analysed("a.py", "bits = 4096\n\u{ff42}its = 1024\nRSA.generate(bits)\n", &["3 RSA"]);
    analysed("a.py", "B = 4096\ntry:\n    pass\nexcept E, B:\n    pass\nRSA.generate(B)\n", &["6 RSA"]);
    analysed("a.rs", "const B: u32 = 4096;\nfn f() {\n    rebind!(B);\n    Rsa::generate(B);\n}\n", &["4 RSA"]);
    analysed("a.rs", "const r#B: u32 = 1024;\nfn f() {\n    println!(\"{}\", B);\n    Rsa::generate(B);\n}\n", &["4 RSA-1024"]);
}

/// U2b-11: what a wrapper passes on is known only if nothing changes it.
#[test]
fn a_wrapper_that_can_change_its_arguments_is_not_followed() {
    // Helper following names the algorithm at the call, and also no size.
    let helpers = cfg!(feature = "experimental-helpers");
    analysed(
        "a.py",
        "@swap\ndef k(bits, e):\n    return RSA.generate(bits, e)\nk(4096, 1024)\n",
        if helpers { &["3 RSA", "4 RSA"] } else { &["3 RSA"] },
    );
    analysed(
        "a.py",
        "@functools.lru_cache(maxsize=None)\ndef k(bits):\n    return RSA.generate(bits)\nk(1024)\n",
        &["3 RSA", "4 RSA-1024"],
    );
    let js = "function k(bits, e) {\n  arguments[0] = e;\n  return crypto.generateKeyPairSync('rsa', { modulusLength: bits });\n}\nk(4096, 1024);\n";
    analysed("a.js", js, if helpers { &["3 RSA", "5 RSA"] } else { &["3 RSA"] });
}

/// U2b-11: preprocessor text is not code.
#[test]
fn csharp_directives_are_text() {
    for directive in ["#pragma warning disable MD5.Create()", "#nullable MD5.Create()", "#region MD5.Create()"] {
        both("A.cs", &format!("class A {{\n{directive}\n}}\n"), &[]);
    }
    both("A.cs", "class A { void F() {\n#pragma warning disable CA5351\nMD5.Create();\n}}\n", &["3 MD5"]);
}

/// U2b-11: a long call is still a call.
#[test]
fn a_call_with_long_arguments_is_found() {
    let args = "  'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',\n".repeat(80);
    analysed("a.py", &format!("h = hashlib.new(\n  'md5',\n{args})\n"), &["1 MD5"]);
    let key = "k".repeat(2100);
    analysed("a.js", &format!("const ALG = 'md5';\ncrypto.createHmac(\n  ALG,\n  '{key}');\n"), &["2 HMAC-MD5"]);
    // The literal does not fit and is not shown.
    let mut stats = ScanStats::default();
    let src = format!("const ALG = 'md5';\ncrypto.createHmac(\n  ALG,\n  '{key}');\n");
    let found = scan_bytes_with("a.js", src.as_bytes(), time::OffsetDateTime::UNIX_EPOCH, true, &mut stats);
    assert!(found.iter().all(|f| !f.evidence.contains("kkkk")), "{found:?}");
}

/// C1b-11: calls to broken algorithms that were silent.
#[test]
fn calls_to_broken_algorithms_are_found() {
    let java = |code: &str| format!("class A {{ void f() throws Exception {{\n{code};\n}}}}\n");
    let suite = |name: &str| java(&format!("s.setEnabledCipherSuites(new String[] {{\"{name}\"}})"));
    both("A.java", &suite("SSL_RSA_WITH_RC4_128_SHA"), &["2 HMAC-SHA-1", "2 RC4", "2 RSA"]);
    both("A.java", &suite("SSL_RSA_WITH_3DES_EDE_CBC_SHA"), &["2 3DES", "2 HMAC-SHA-1", "2 RSA"]);
    both("A.java", &suite("SSL_RSA_WITH_DES_CBC_SHA"), &["2 DES", "2 HMAC-SHA-1", "2 RSA"]);
    both("A.java", &suite("SSL_RSA_WITH_RC4_128_MD5"), &["2 HMAC-MD5", "2 RC4", "2 RSA"]);
    both("A.java", &suite("TLS_RSA_WITH_RC4_128_MD5"), &["2 HMAC-MD5", "2 RC4", "2 RSA"]);
    both("A.java", &java("SecretKeyFactory.getInstance(\"PBEWithMD5AndDES\")"), &["2 DES", "2 PBE-MD5"]);
    for (code, want) in [
        ("EVP_des_ede3_ecb()", "3DES"),
        ("EVP_des_ede3()", "3DES"),
        ("EVP_rc2_cbc()", "RC2"),
        ("EVP_md4()", "MD4"),
        ("MD5_Init(&c)", "MD5"),
        ("p = SHA1(d, n, md)", "SHA-1"),
        ("return MD5(d, n, md)", "MD5"),
        ("CC_MD5(d, n, md)", "MD5"),
        ("EVP_get_digestbyname(\"md5\")", "MD5"),
        ("EVP_get_cipherbyname(\"des-ede3-cbc\")", "3DES"),
        ("EVP_MD_fetch(NULL, \"MD5\", NULL)", "MD5"),
        ("RC4_set_key(&k, 16, d)", "RC4"),
        ("DES_set_key(&k, &s)", "DES"),
        ("EVP_get_digestbyname(\"no-such-digest\")", "Unrecognised algorithm name"),
    ] {
        both("a.c", &format!("void f(void) {{\n  {code};\n}}\n"), &[&format!("2 {want}")]);
    }
    both("a.c", "m = EVP_md5_sha1();\n", &["1 MD5", "1 SHA-1"]);
    both("a.c", "SSL_CTX_set_cipher_list(c, \"RC4-SHA:!aNULL\");\n", &["1 HMAC-SHA-1", "1 RC4", "1 RSA"]);
    for (code, want) in [
        ("hash('md5', $a)", "MD5"),
        ("md5(\"a\" . $a)", "MD5"),
        ("'x' . sha1('a')", "SHA-1"),
        ("md5_file($path)", "MD5"),
        ("hash_hmac('md5', $a, $k)", "HMAC-MD5"),
        ("openssl_digest(f($a, 1), 'md5')", "MD5"),
    ] {
        both("a.php", &format!("<?php\n$h = {code};\n"), &[&format!("2 {want}")]);
    }
    both("a.rb", "d = OpenSSL::Digest.new('MD5')\nh = OpenSSL::HMAC.hexdigest('md5', k, d)\n", &["1 MD5", "2 HMAC-MD5"]);
    both("a.py", "h = MD5.new(x)\ng = SHA1.new()\nc = ARC2.new(k)\n", &["1 MD5", "2 SHA-1", "3 RC2"]);
    both("a.py", "t = HMAC.new(k, digestmod=MD5)\n", &["1 HMAC-MD5"]);
    both("a.py", "context.set_ciphers('RC4-SHA')\n", &["1 HMAC-SHA-1", "1 RC4", "1 RSA"]);
    both("a.go", "package a\nvar h = md4.New()\n", &["2 MD4"]);
    both("a.js", "crypto.hash('md5', b);\n", &["1 MD5"]);
    both("a.js", "crypto.hash(name, b);\n", &["1 ?"]);
    both("a.js", "https.createServer({ ciphers: 'RC4-SHA' });\n", &["1 HMAC-SHA-1", "1 RC4", "1 RSA"]);
    both("A.cs", "class A { void F() {\nHashAlgorithm.Create(\"MD5\");\n}}\n", &["2 MD5"]);
    both("A.cs", "class A { void F() {\nCryptoConfig.CreateFromName(\"System.Security.Cryptography.MD5\");\n}}\n", &["2 MD5"]);
}

/// C1b-11: names that look the same and are no call of the algorithm.
#[test]
fn declarations_messages_and_methods_are_no_calls() {
    both("a.c", "int MD5_Init(MD5_CTX *c);\n", &[]);
    both("a.c", "extern unsigned char *SHA1(const unsigned char *d, size_t n, unsigned char *md);\n", &[]);
    both("a.c", "void MD5(uint8_t *d) {\n", &[]);
    both("a.c", "#define MD5(x) md5_impl(x)\n", &[]);
    both("a.c", "printf(\"MD5 (%s) = %s\\n\", name, hex);\nprintf(\"MD5(%s)= %s\\n\", name, hex);\n", &[]);
    both("a.cpp", "class SHA1 {\n  SHA1();\n  ~SHA1();\n};\no->MD5(x);\n", &[]);
    both("a.c", "/* MD5_Init(&c) */\n", &[]);
    both("a.c", "SSL_CTX_set_cipher_list(c, \"HIGH:!RC4-SHA:-DES-CBC3-SHA\");\n", &[]);
    both("a.php", "<?php\nfunction md5(string $x) {}\n$this->hash('md5');\n$o->md5('x');\nX::sha1('x');\nmd5();\n", &[]);
    both("a.php", "<?php\n$h = hash('crc32b', $a);\n$h = $rehash('md5');\n", &["2 Unrecognised algorithm name"]);
    both("a.js", "hash('md5', b);\nobject.hash('md5');\n", &[]);
    both("a.js", "const o = { ciphers: 'none' };\n", &[]);
    both("a.py", "x = MD5.newer(y)\nMyMD5.new(x)\n", &[]);
    both("a.go", "package a\nvar x = cmd5.New\n", &[]);
    both("A.java", "class A {\nString s = \"SSL_CERT_WITH_NAME\";\nString t = \"TLS_CHECK_MD5\";\n}\n", &[]);
}

/// U2b-3. What is matched for one byte of input stays bounded, on one line and
/// on many. The bound is generous, for a slow machine and an unoptimised build;
/// before, each of these took minutes.
#[test]
fn a_hostile_file_does_not_take_long() {
    let size = 400_000;
    let of = |unit: &str| unit.repeat(size / unit.len());
    let cases = [
        ("a.py", of("from a import (\n")),
        ("a.py", of("from a import (")),
        ("a.rs", format!("use {}{{{}}};\n", "a::".repeat(size / 6), "b,".repeat(size / 4))),
        ("a.php", format!("<?php {}", of("hash($a);"))),
        ("a.c", of("EVP_get_digestbyname(a);")),
        ("a.c", of("MD5(")),
        ("a.kt", of("Cipher.getInstance(a);")),
        ("A.cs", of("<\n")),
        ("A.java", of("a /* */ . ")),
        ("a.js", of("modulusLength:4096,...a,")),
    ];
    for (path, src) in cases {
        let started = std::time::Instant::now();
        scanned(path, &src, false);
        let took = started.elapsed();
        assert!(took < std::time::Duration::from_secs(15), "{path} {:?}: {took:?}", &src[..20]);
    }
}

/// U2b-3: a short name for a long one cannot make the text to match grow
/// without end, and the scan says that it stopped.
#[test]
fn imported_names_that_make_a_file_grow_are_a_coverage_failure() {
    let long = "m".repeat(200);
    let src = format!("import {{ x }} from '{long}';\n{}", "x;x;x;x;x;x;x;x;x;x;\n".repeat(20_000));
    let (_, stats) = scanned("a.js", &src, false);
    assert_eq!(stats.skipped_unreadable, 1, "{stats:?}");
    // An ordinary file that names its imports on every line is read in full.
    let src = format!("import {{ createHash }} from 'crypto';\n{}", "const h = createHash('md5').update(data);\n".repeat(5_000));
    let (found, stats) = scanned("a.js", &src, false);
    assert_eq!((found.len(), stats.skipped_unreadable), (5_000, 0));
}

/// SX-2: `<?` in a comment of PHP is text, unless the page before it was no code.
#[test]
fn an_opening_tag_in_a_comment_of_php_hides_no_call() {
    for src in [
        "<?php\nopenssl_sign($d, $s, $k, // see <?php\n  OPENSSL_ALGO_SHA1);\n",
        "<?php\nopenssl_sign($d, $s, $k, # see <?php (\n  OPENSSL_ALGO_SHA1);\n",
    ] {
        assert!(scanned("a.php", src, false).0.iter().any(|f| f.contains("SHA")), "{src}");
    }
    both("a.php", "<?php\nhash( // the <?php tag's\n  'md5', $x);\n", &["2 MD5"]);
    both("a.php", "<?php\nhash(\n  // e.g. \"<?xml\n  'md5', $x);\n", &["2 MD5"]);
    both("a.php", "<b style=\"color:#fff\"><?= md5($x) ?></b>\n", &["1 MD5"]);
    both("a.php", "<b style=color:#fff><?= md5($x) ?></b>\n", &["1 MD5"]);
}

/// SX-3: a bracket in a comment opens no call.
#[test]
fn a_bracket_in_a_comment_opens_no_call() {
    for see in ["https://x.y (old", "x.y (old", "((("] {
        let src = format!("foo(/* see {see}\n */ 1) // done\nval h = MessageDigest.getInstance(/* alg\n */ \"MD5\")\n");
        lines_only("a.kt", &src, &["3 MD5"]);
        let src = format!("foo(/* a\n {see}\n */ 1) // done\nval h = MessageDigest.getInstance(/* alg\n */ \"MD5\")\n");
        lines_only("a.kt", &src, &["4 MD5"]);
    }
}

/// SX-2, SA-3 of the review of `6edadcd`: what looks like a comment in the page
/// before `<?php` is none, however the call after it is written.
#[test]
fn a_page_with_the_sign_of_a_comment_hides_no_call() {
    for page in [
        "<font color=#ff0000>",
        "<h1>C# ",
        "<a href=//x.y>",
        "<td bgcolor=#ffffff>",
        "bgcolor=#fff>",
        "<p>Order # ",
        "Order # ",
        "<!-- # ",
        "# ",
    ] {
        for (call, want) in [
            ("md5 ($x)", "MD5"),
            ("md5/* a */($x)", "MD5"),
            ("sha1 ($x)", "SHA-1"),
            ("hash ('md5', $x)", "MD5"),
            ("hash('md5', $x)", "MD5"),
        ] {
            both("a.php", &format!("{page}<?php echo {call};\n?></font>\n"), &[&format!("1 {want}")]);
        }
        both("a.php", &format!("{page}<?= md5 ($x) ?>\n"), &["1 MD5"]);
    }
    both("a.php", "<p>Order # <?php echo openssl_encrypt($a,\n 'des-ede3-cbc', $k);\n?>\n", &["1 3DES"]);
    // SX-1 of the review of `51814f5`: a page that ends like code.
    for page in [
        "Order&nbsp;#",
        "  Order (#",
        "Ticket (#",
        "Invoice, #",
        "  Total $5, #",
        "Section 1) # ",
        ".a { background:url(//cdn.x/",
        ".a { top: 0 } #",
        "var a = 1; // ",
    ] {
        for call in ["md5 ($x)", "md5($x)", "md5/* a */($x)", "hash ('md5', $x)"] {
            both("a.php", &format!("{page}<?php echo {call}; ?>)\n"), &["1 MD5"]);
            both("a.php", &format!("{page}<?= {call} ?>.png); }}\n"), &["1 MD5"]);
        }
        // With a space after it, `#` can as well be a comment in code.
        if !page.ends_with(' ') {
            both("a.php", &format!("{page}<?php echo openssl_encrypt($a,\n  'des-ede3-cbc', $k); ?>)\n"), &["1 3DES"]);
        }
    }
    // Where a page before the comment is closed, the comment is one of code.
    both("a.php", "<p><?php hash( // as in <?php foo(\n 'md5', $x);\n", &["1 MD5"]);
    both("a.php", "<?php\n$h = hash( # it's <?php foo(\n 'md5', $x);\n", &["2 MD5"]);
    both("a.php", "<?php\n$h = hash( // see <?php foo();\n 'md5', $x);\n", &["2 MD5"]);
}

/// SX-3, SX-5: a call that is read again from a line that starts in a comment.
#[test]
fn a_line_that_starts_in_a_comment_is_read_as_one() {
    both("a.c", "foo(\n  a, /* we\n  don't care */ b);\nx = EVP_get_digestbyname( /* it's\n  old */ \"md5\");\n", &["4 MD5"]);
    lines_only("a.kt", "foo(\n  a, /* we\n  don't care */ b)\nval h = MessageDigest.getInstance( /* it's\n  old */ \"MD5\")\n", &["4 MD5"]);
    both("a.php", "<?php\nfoo(\n  $a, /* we\n  don't care */ $b);\n$x = hash( /* it's\n  old */ 'md5', $x);\n", &["5 MD5"]);
    both("a.js", "foo(/[/*]/);\nconst h = crypto.createHash( /* a\n b */\n 'md5');\n", &["2 MD5"]);
    // SX-3 of the review of `51814f5`: a slash before a list is no regular expression.
    both("a.js", "const u = base + '/x'; const h = [crypto.createHash /* old\n one */ ('md5')];\n", &["1 MD5"]);
    // SA-3: an apostrophe in a comment before the one that goes on.
    lines_only("a.kt", "foo(\n  a, /* we\n  don't care */ b); val h = MessageDigest./* a\n */getInstance(\"MD5\")\n", &["3 MD5"]);
    lines_only("a.kt", "foo(/* don't */); val h = MessageDigest./* a\n */getInstance(\"MD5\")\n", &["1 MD5"]);
    both("a.c", "foo(/* don't */); x = EVP_md5 /* a\n */ ();\n", &["1 MD5"]);
    both("a.php", "<?php\nfoo(/* don't */); $h = md5 /* a\n */ ($x);\n", &["2 MD5"]);
    // SX-4: the line that ends a comment has one of its own.
    both("a.c", "x = EVP_get_digestbyname( /* see\n above */ // weak\n \"md5\");\n", &["1 MD5"]);
    both("a.php", "<?php\n$h = hash( /* see\n above */ // weak\n 'md5', $x);\n", &["2 MD5"]);
    lines_only("a.kt", "val h = MessageDigest.getInstance( /* see\n above */ // weak\n \"MD5\")\n", &["1 MD5"]);
}

/// SX-4: a comment after the dot that a call is wrapped at.
#[test]
fn a_comment_after_the_dot_of_a_wrapped_call_is_left_out() {
    for comment in ["/* see (old */", "/* old */", "/* a */ /* b */", "// old", ""] {
        lines_only("a.kt", &format!("val h = MessageDigest. {comment}\ngetInstance(\"MD5\")\n"), &["1 MD5"]);
        lines_only("A.java", &format!("h = MessageDigest. {comment}\ngetInstance(\"MD5\");\n"), &["1 MD5"]);
    }
}

/// The review of `22909f2`: what a line does not say of itself, the lines before
/// it do. Each input is the one of the review.
#[test]
fn what_is_code_is_known_from_the_start_of_the_file() {
    // X-1: a second sign in the comment that goes on.
    both("a.php", "<?php\n$h = md5 /* as in src/*.php\n */ ($x);\n", &["2 MD5"]);
    both("a.c", "x = EVP_md5 /* see /usr/include/openssl/*.h\n */ ();\n", &["1 MD5"]);
    both("a.c", "x = EVP_md5 /* http://x/*.html\n */ ();\n", &["1 MD5"]);
    both("a.c", "const void *x = EVP_md5 /* see /*\n note */ ();\n", &["1 MD5"]);
    lines_only("A.java", "h = Cipher /* src/*.java\n */ .getInstance(\"DES\");\n", &["1 DES"]);
    lines_only("A.cs", "h = MD5.Create /* as in src/*.cs\n */ ();\n", &["1 MD5"]);
    // X-2: a tag in a comment of code.
    for sign in ["//see <?php foo();", "#<?php foo();", "//not \"<?php echo(1)\""] {
        both("a.php", &format!("<?php\n$h = hash( {sign}\n 'md5', $x);\n"), &["2 MD5"]);
        both("a.php", &format!("<?php\n$h = md5 {sign}\n ($x);\n"), &["2 MD5"]);
        both("a.php", &format!("<?php\n$h = openssl_encrypt($a, {sign}\n 'des-ede3-cbc', $k);\n"), &["2 3DES"]);
    }
    // A-4: a quotation mark, an apostrophe and the sign of a comment in a page.
    for page in ["<a href=\"", "<a href='", "<p>it's ", "<input value=\"", "Accept: text/* ", "  Total $5, # ", "// "] {
        for (call, want) in [
            ("hash(\n 'md5', $x)", "MD5"),
            ("md5(\n $x)", "MD5"),
            ("md5 /* id\n */ ($x)", "MD5"),
            ("md5 /* id */ ($x)", "MD5"),
            ("openssl_encrypt($a,\n 'des-ede3-cbc', $k)", "3DES"),
        ] {
            both("a.php", &format!("{page}<?php echo {call}; ?>\">\n"), &[&format!("1 {want}")]);
        }
        both("a.php", &format!("{page}<?php echo hash($algo, $x); ?>\">\n"), &["1 ?"]);
        both("a.php", &format!("{page}<?php echo hash(\n $algo, $x); ?>\">\n"), &["1 ?"]);
    }
    both("a.php", "Accept: text/* <?php\n// it's weak\n$h = hash( /* algorithm\n */ 'md5', $x);\n", &["3 MD5"]);
    // A-5: a comment of a style sheet, whose code is run.
    for page in ["/* ", "/*", "<style>/* ", " * "] {
        both("a.php", &format!("{page}<?php echo md5($x); ?> */ body{{}}\n"), &["1 MD5"]);
    }
    // A-6: a line of stars after `//` opens no comment.
    let banner = "//**************\n// title\n//**************\n";
    both("a.c", &format!("{banner}void g(const EVP_MD **o){{\n    *o = EVP_md5();\n}}\n"), &["5 MD5"]);
    lines_only("a.go", &format!("{banner}func g(o *hash.Hash) {{\n  *o = md5.New()\n}}\n"), &["5 MD5"]);
    // X-5, X-6: signs in a regular expression.
    both("a.js", "foo( /* a\n */ s.replace(/\\//g, \"_\"), crypto.createHash(\n \"md5\"));\n", &["2 MD5"]);
    both("a.js", "foo(/ [/*]/);\nconst h = crypto.createHash //x\n (\"md5\");\n", &["2 MD5"]);
}

/// Constructs that are easily taken for the start of a comment or a string,
/// before a call that only a reading of the whole file finds.
#[test]
fn what_stands_before_a_call_does_not_hide_it() {
    let calls = [
        ("A.cs", "h = MD5./* \"q\n */Create();", "MD5"),
        ("a.rb", "h = OpenSSL::Digest.new( # \"q\n 'sha1')", "SHA-1"),
        ("a.kt", "val h = MessageDigest./* \"q\n */getInstance(\"MD5\")", "MD5"),
        ("a.c", "x = EVP_md5 /* \"q\n */ ();", "MD5"),
        ("a.js", "h = crypto.createHash /* \"q\n */ (\"md5\");", "MD5"),
    ];
    let before: [(&str, &[&str]); 5] = [
        (
            "A.cs",
            &[
                "#region it's /*\n#endregion",
                "#error /* it's",
                "var r = \"\"\"it's \" /* \"\"\";",
                "var i = $\"{(a ? \"//\" : \"b\")} /*\";",
                "var w = @\"a\n#region /*\";",
            ],
        ),
        (
            "a.rb",
            &[
                "s = %q(it's \" (a) #)",
                "z = %w[' \"]",
                "r = %r{'/\"}",
                "h = <<~EOS\n  it's \" #\nEOS",
                "x = a %b # it's",
                "puts %(it's)",
                "a.gsub(/\"/, '')",
            ],
        ),
        ("a.kt", &["val r = \"\"\"it's \" /* \"\"\"", "val t = \"${if (a) \"//\" else \"b\"} /*\"", "/* a /* b */ c */", "val c = '\"'"]),
        (
            "a.c",
            &[
                "int n = 1'000'000;",
                "const char *r = R\"(/* it's \" )\";",
                "#define Q \"a\\\n b\"",
                "// it's \\\n still ' a comment",
                "#error it's",
            ],
        ),
        ("a.js", &["const r = /[\"'`]/g;", "let t = `a ${b ? \"/*\" : '`'} //`;", "const j = <div>it's</div>;", "x = a++ / 2; y = '/';"]),
    ];
    for ((path, call, name), (_, before)) in calls.iter().zip(before) {
        for text in before {
            let want = format!("{} {name}", text.matches('\n').count() + 2);
            both(path, &format!("{text}\n{call}\n"), &[&want]);
        }
    }
}

/// S-1 to S-4 of the review of `97dccee`, and what of its list B is read now:
/// texts that were taken for comments, and calls in parts that were not joined.
#[test]
fn a_text_with_the_signs_of_a_comment_hides_nothing() {
    let end = "\n  void f() { var h = MD5.Create(); }\n  /* x */\n}\n";
    for before in [
        "class A {\n  #region src/*.cs and lib/*.cs",
        "#define X // see src/*.cs\nclass A {",
        "#undef X // see src/*.cs and */ and src/*.cs\nclass A {",
        "#:package a@/*\nclass A {",
        "class A {\n#if DEBUG // src/*.cs\n#elif B // src/*.cs\n#else // src/*.cs\n#endif // src/*.cs",
        "class A {\n#error a/*b and c/*d\n#pragma warning disable /*\n#line 1 \"src/*.cs\"",
        "class A {\n#region /* Crypto */",
        "class A {\n#endregion /* Crypto */",
        "class A {\n#region src/",
        "class A {\n#error See https://example.com/",
        "class A {\n#warning",
        "class A {\n#warning // TODO",
        "class A {\n#if A // src/",
        "class A {\n#region **/*.cs",
        "class A {\n#nullable enable //*@\"a",
        "class A {\n#region x */*.cs",
        "class A {\n#region a/*/b",
        "class A {\n#region src/*/*.cs",
        "#define X // /*/\nclass A {",
        "class A {\n#region C:\\src\\\n#region src/*.cs",
        "class A {\n#region C:\\src\\",
        "class A {\n#if false\n it's @\"broken\n#endif\n#region src/*.cs",
        "class A {\n#if false\n it's /* broken\n#endif\n#region src/*.cs",
    ] {
        let want = format!("{} MD5", before.matches('\n').count() + 2);
        both("A.cs", &format!("{before}{end}"), &[&want]);
    }
    // A line in a comment that starts like one is none.
    both("A.cs", "h = MD5./* a\n   #1 */Create/* b\n  */();\n", &["1 MD5"]);
    both("A.cs", "h = MD5./* a\n   #region */Create/* b\n  */();\n", &["1 MD5"]);
    let end = "\n  void f() { var h = MessageDigest.getInstance(\"MD5\"); }\n  /* x */\n  String t = \"\"\"\n    a\"\"\";\n}\n";
    for text in ["/*.js", "/* a", "// a", "a\\n /*.js", "a\\101/*", "a\\u002f/*", "a \\{b} /* c", "a\n    /* b", "\\\"\"\"/* a"] {
        let before = format!("class A {{\n  String s = \"\"\"\n    {text}\"\"\";");
        let want = format!("{} MD5", before.matches('\n').count() + 2);
        both("A.java", &format!("{before}{end}"), &[&want]);
    }
    // Java does not nest comments.
    let cron = "class A {\n /* reads src/*.js */\n String s = \"\"\"\n  /*.js\n  \"\"\";\n void f() { var h = MessageDigest.getInstance(\"MD5\"); }\n String cron = \"0 */5 */2 * * *\";\n}\n";
    both("A.java", cron, &["6 MD5"]);
    both("A.java", "class A {\n String s = \"\"\"\n/** ${0 \"\"\";\n Object h = MessageDigest.getInstance(\"MD5\");\n}\n", &["4 MD5"]);
    both("A.cs", "h = MD5\n#region a\n  .Create();\n", &["1 MD5"]);
    // Text in a string that looks like a directive keeps its algorithm.
    both("A.cs", "h = MessageDigest.Create(@\"\n#\"); var a = MD5.Create(); /* a */\n", &["2 MD5"]);
    // A comment in the code of such a file is still one.
    let none: &[&str] = &[];
    both("A.java", "class A {\n  String s = \"\"\"\n    a\"\"\";\n  /* MessageDigest.getInstance(\"MD5\"); */\n}\n", none);
    both("A.cs", "#define X /* a */ // b\nclass A {\n/* MD5.Create(); */ }\n", none);

    both("a.rb", "s = <<~TXT\n  #{Digest::MD5.hexdigest(x)}\nTXT\n", &["2 MD5"]);
    both("a.rb", "s = \"a\n  #{OpenSSL::PKey::RSA.new(1024)}\n\"\n", &["2 RSA-1024"]);
    both("a.rb", "# {Digest::MD5.hexdigest(x)}\n", none);
    // Outside a text, `#{` starts a comment.
    for src in [
        "Digest.new( #{alg}\n  \"MD5\")",
        "Digest.new(\n  #{alg}\n  \"MD5\")",
        "Digest #{x}\n  .new(\"MD5\")",
        "Digest\n  #{(x}\n  .new(\"MD5\")",
    ] {
        both("a.rb", &format!("h = OpenSSL::{src}\n"), &["1 MD5"]);
    }
    lines_only("A.cs", "class A{ void f(){ var s = $@\"\n#error {MD5.Create()}\n\"; } }\n", &["2 MD5"]);
    for crlf in [false, true] {
        for (src, want) in [
            ("const char *t = \"text/html, \\\nimage/*\";\nx = EVP_md5 // the old one\n\n    ();\nchar *a = \"*/*\";\n", "3 MD5"),
            ("const char *u = \"a \\\n src/*.c, it won't\";\nx = EVP_md5(/* don't ( */\n    );\n", "3 MD5"),
            ("x = EVP_md5\n#ifdef OLD\n#else\n#endif\n    ();\n", "1 MD5"),
        ] {
            both("a.c", &if crlf { src.replace('\n', "\r\n") } else { src.to_string() }, &[want]);
        }
    }
    both("a.py", "import hashlib\nh = hashlib.\\\n  new(\n  \"md5\", b\"x\")\n", &["2 MD5"]);
    both("a.py", "import hashlib\nh = hashlib \\\n  .new( \\\n  \"md5\", b\"x\")\n", &["2 MD5"]);
}

/// What the second reading must not take for code.
#[test]
fn a_comment_stays_one_in_both_readings() {
    let none: &[&str] = &[];
    for src in [
        "<?php\n/* a <?php\n * $h = md5($x);\n */\n",
        "<?php\n/* a ?>\n * $h = md5($x);\n */\n",
        "<?php\n// $h = md5(\n// $x);\n",
        "<?php\n$s = 'it\\'s /*';\n/*\n * $h = md5($x);\n */\n",
        "<?php\n$s = <<<EOT\nit's \" /* <?php\n  EOT;\n/*\n * $h = md5($x);\n */\n",
        "<?php\n$s = \"{$a[\"k//\"]} /*\";\n/*\n * $h = md5($x);\n */\n",
        "<p>md5\n<?= $x ?>\n($y)\n",
    ] {
        both("a.php", src, none);
    }
    for src in ["/* it's\n * EVP_md5();\n */\n", "char *s = \"/*\";\n/*\n * EVP_md5();\n */\n", "// \\* EVP_md5()\n"] {
        both("a.c", src, none);
    }
    lines_only("A.cs", "#region MD5.Create() // x\n#endregion\n", none);
}

/// A comment says nothing about the call that it stands in: each of these, at
/// each place between the parts of a call and after each kind of text, leaves
/// the finding as it is.
#[test]
fn no_comment_between_the_parts_of_a_call_changes_what_is_found() {
    let signs = ["src/*.x", "it's", "\"q", "(a", "a)", "http://h/*.x", "// a", "/* b", "#1", "`", "{ [", "\\"];
    let tags = ["<?php foo();", "<?= $x"];
    // (file, what comes before, the parts of the call, what it is)
    type Case<'a> = (&'a str, &'a [&'a str], &'a [&'a str], &'a str);
    let page = [
        "<?php\n",
        "<a href=\"<?= ",
        "<p>it's <?php ",
        "Accept: text/* <?php\n",
        "<?php\n$s = 'it\\'s /*'; ",
        "<?php $s = <<<E\n' /*\nE;\n",
    ];
    let c = ["x = ", "//*****\n*x = ", "char *s = \"/*\"; x = ", "char q = '\"'; x = "];
    let js = ["f(/[/*]/, ", "s.replace(/\\//g, \"_\"); f(", "const u = b / 2, h = "];
    let cases: [Case; 8] = [
        ("a.php", &page, &["md5", "(", "$x", ")"], "MD5"),
        ("a.php", &page, &["hash", "(", "'sha1'", ",", "$x", ")"], "SHA-1"),
        ("a.php", &page, &["openssl_encrypt", "(", "$a", ",", "'des-ede3-cbc'", ",", "$k", ")"], "3DES"),
        ("a.c", &c, &["EVP_get_digestbyname", "(", "\"md5\"", ")"], "MD5"),
        ("a.c", &c, &["EVP_md5", "(", ")"], "MD5"),
        ("a.kt", &["h = ", "val s = \"/*\"; h = "], &["MessageDigest", ".", "getInstance", "(", "\"MD5\"", ")"], "MD5"),
        ("A.cs", &["h = ", "s = @\"a\\\"; h = "], &["MD5", ".", "Create", "(", ")"], "MD5"),
        ("a.js", &js, &["crypto.createHash", "(", "\"md5\"", ")"], "MD5"),
    ];
    let mut wrong = Vec::new();
    for (path, starts, parts, want) in cases {
        let more: &[&str] = if path == "a.php" { &tags } else { &[] };
        let gaps = signs
            .iter()
            .chain(more)
            .flat_map(|s| [format!("/* {s} */"), format!("/* {s}\n */"), format!("/* a\n {s} */"), format!("// {s} b\n")]);
        for gap in gaps.chain(["\n".to_string(), "\n\n".to_string()]) {
            for (start, at) in starts.iter().flat_map(|s| (1..parts.len()).map(move |at| (s, at))) {
                let src = format!("{start}{}{gap}{};\n", parts[..at].concat(), parts[at..].concat());
                let want = [format!("{} {want}", start.matches('\n').count() + 1)];
                let modes: &[bool] = if cfg!(feature = "ast") { &[true, false] } else { &[false] };
                for syntax in modes {
                    let found = scanned(path, &src, *syntax).0;
                    if found != want {
                        wrong.push(format!("{path}, syntax {syntax}: {src:?}: {found:?}, not {want:?}"));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong[..wrong.len().min(30)].join("\n"));
}

/// R-1, R-2 and X-1 of the review of `c2c2a5e`: a directive between the parts of
/// a call, and what a part that is left out leaves open.
#[test]
fn a_part_of_csharp_that_is_left_out_hides_nothing() {
    for (code, want) in [
        ("var h = MD5\n#if NET\n // c\n#endif\n .Create();", &["3 MD5"][..]),
        ("var h = SHA1\n#if NET\n .HashData(d);\n#else\n .Create().ComputeHash(d);\n#endif", &["3 SHA-1"]),
        ("var h = HashAlgorithm.Create(\n#if NET\n\"MD5\"\n#else\n\"SHA1\"\n#endif\n);", &["3 MD5", "3 SHA-1"]),
        (
            "var h = HashAlgorithm\n# if A\n#if B\n .Create(\"MD5\")\n#endif\n#elif C\n#else\n .Create(\"DES\")\n#endif\n;",
            &["3 DES", "3 MD5"],
        ),
        ("var h = HashAlgorithm\n#if A\n#endif\n .Create(name);", &["3 ?"]),
        ("#if false\n p = @\"c:\\old\n#endif\n s = \"src/*.cs\";\n h = MD5.Create();\n /* e */\n t = \"x\";", &["7 MD5"]),
        ("#if false\nsay \"\"\" now\n#endif\nvar g = CryptoConfig.CreateFromName(\n\"MD5\");", &["6 MD5"]),
        ("#if false\nsee src/* and so\n#endif\nvar s = $\"{ MD5.Create() } t\";\nvar g = SHA1\n .Create();", &["6 MD5", "7 SHA-1"]),
        // No `#if` for the first two, and no `#endif` for the last one.
        ("#endif\n#else\nvar h = MD5\n#if A\n#endif\n .Create();\n#if B", &["5 MD5"]),
    ] {
        both("A.cs", &format!("class A {{\nvoid F() {{\n{code}\n}} }}\n"), want);
    }
}

/// What the tree knows better is not said again from the lines, and a text or a
/// comment is still none of the code.
#[test]
fn a_file_of_csharp_with_directives_has_no_more_findings_than_calls() {
    let code = "const string N = \"SHA1\";\nconst int B = 1024;\n#if NET\nint q;\n#endif\nvoid F() {\n\
        a = HashAlgorithm.Create(\n N);\nr = RSA.Create(B);\nr = RSA.Create(\n B);\nlog(\"MD5.Create() failed\");\n\
        // MD5.Create()\n/* x\nMD5.Create()\n*/\nx = @\"y\nMD5.Create();\n\";\ny = \"\"\"\nMD5.Create();\n\"\"\";\n\
        c = new HMACMD5(\n key);\n}";
    analysed("A.cs", &format!("class A {{\n{code}\n}}\n"), &["8 SHA-1", "10 RSA-1024", "11 RSA-1024", "24 HMAC-MD5"]);
}

/// A-2 of the review of `876d2dd`: what is a literal in one part of an `#if` and
/// not in another is chosen at run time. A middle part is read too.
#[test]
fn a_choice_in_one_part_of_csharp_is_a_choice() {
    let create = |parts: &str| format!("class A {{\nvoid F() {{\nvar h = HashAlgorithm.Create(\n{parts}\n);\n}} }}\n");
    for (parts, want) in [
        ("#if A\n\"SHA256\"\n#else\nS.Name\n#endif", &["3 ?", "3 SHA-256"][..]),
        ("#if A\nS.Name\n#else\n\"SHA256\"\n#endif", &["3 ?", "3 SHA-256"]),
        ("#if A\n#else\nS.Name\n#endif", &["3 ?"]),
        ("#if A\nS.Name\n#endif", &["3 ?"]),
        ("#if A\n\"SHA256\"\n#elif B\n\"MD5\"\n#else\n\"SHA512\"\n#endif", &["3 MD5", "3 SHA-256", "3 SHA-512"]),
        ("#if A\n\"SHA256\"\n#elif B\nS.Name\n#endif", &["3 ?", "3 SHA-256"]),
        // Nothing is open here.
        ("#if A\n\"SHA256\"\n#elif B\n#else\n\"SHA512\"\n#endif", &["3 SHA-256", "3 SHA-512"]),
        ("#if A\n\"SHA256\"\n#else\n\"SHA512\"\n#endif", &["3 SHA-256", "3 SHA-512"]),
        ("#if A\n\"SHA256\"\n#elif B\n\"SHA512\"\n#endif", &["3 SHA-256", "3 SHA-512"]),
        ("#if A\n#endif\n\"SHA256\"", &["3 SHA-256"]),
    ] {
        both("A.cs", &create(parts), want);
    }
}

/// B-1 to B-4 of the same review.
#[test]
fn a_part_of_csharp_that_is_alone_is_read_as_taken_and_as_left_out() {
    let f = |code: &str| format!("class A {{\nvoid F() {{\n{code}\n}} }}\n");
    let comments = "// c\n".repeat(60);
    for (code, want) in [
        // One call, said once.
        ("k = new RSACryptoServiceProvider(\n#if A\n#endif\n2048);".to_string(), &["3 RSA-2048"][..]),
        ("var h = HashAlgorithm\n#if TRACE\n.Log(\"x\")\n#endif\n.Create(\"MD5\");".to_string(), &["3 MD5"]),
        // With a choice of two parts elsewhere in the file.
        ("#if A\nint q;\n#else\n#endif\nvar h = HashAlgorithm\n#if T\n.Log(1)\n#endif\n.Create(\"MD5\");".to_string(), &["7 MD5"]),
        ("var h = MD5\n#if A\n.Other()\n#endif\n.Create();".to_string(), &["3 MD5"]),
        (format!("var h = HashAlgorithm\n#if A\n{comments}#endif\n.Create(\"MD5\");"), &["3 MD5"]),
        ("h = new\n#if A\n#endif\n HMACMD5(k);".to_string(), &["3 HMAC-MD5"]),
        ("h = new\n HMACMD5(k);".to_string(), &["3 HMAC-MD5"]),
    ] {
        both("A.cs", &f(&code), want);
    }
}

/// B-8: the readings of a file do not use up what one of them may read.
#[test]
fn a_literal_in_a_file_with_directives_is_no_choice() {
    let nested = format!("x = {}n{};\n", "HashAlgorithm.Create(".repeat(20), ")".repeat(20));
    let code = format!(
        "class A {{\n#if A\n#else\n#endif\nvoid F() {{\n{}{}}} }}\n",
        nested.repeat(400),
        "h = HashAlgorithm.Create(\"SHA256\");\n".repeat(3)
    );
    for syntax in [true, false] {
        assert_eq!(scanned("A.cs", &code, syntax).1.runtime_selections.len(), 8000, "syntax {syntax}");
    }
}

/// A-3: the evidence of what one part of an `#if` holds shows no value that has
/// its name before the `#if`.
#[test]
fn a_secret_of_one_part_of_csharp_is_masked() {
    for (code, names) in [
        ("var password =\n#if DEBUG\n\"swordfish42\"; var h = SHA1\n#else\n\"hunter2xyzzy\"; var h = SHA1\n#endif\n.Create();", 2),
        ("Login(password:\n#if DEBUG\n\"swordfish42\", MD5.Create());\n#else\n\"hunter2xyzzy\", MD5.Create());\n#endif", 2),
        ("Login(password:\n#if DEBUG\n\"swordfish42\", HashAlgorithm.Create(n));\n#else\n\"hunter2xyzzy\", HashAlgorithm.Create(n));\n#endif", 2),
    ] {
        for syntax in [true, false] {
            let mut stats = ScanStats::default();
            let code = format!("class A {{\nvoid F() {{\n{code}\n}} }}\n");
            let found = scan_bytes_with("A.cs", code.as_bytes(), time::OffsetDateTime::UNIX_EPOCH, syntax, &mut stats);
            let shown: Vec<&String> = found.iter().map(|f| &f.evidence).chain(stats.runtime_selections.iter().map(|r| &r.evidence)).collect();
            assert_eq!(shown.len(), names, "syntax {syntax}: {code}: {shown:?}");
            assert!(!shown.iter().any(|e| e.contains("swordfish") || e.contains("hunter2")), "syntax {syntax}: {code}: {shown:?}");
        }
    }
}

/// A-5, B-11, B-16 and B-20 of the AI review of `a05e150`: `#if` in `#if`, many
/// of them in one call, and one without `#else`.
#[test]
fn groups_of_directives_in_a_call_of_csharp_are_read() {
    let f = |code: &str| format!("class A {{\nvoid F() {{\n{code}\n}} }}\n");
    let empty = "#if A\n#endif\n".repeat(60);
    for (code, want) in [
        // A choice at run time in a part that neither the first nor the last is.
        ("var h = HashAlgorithm.Create(\n#if A\n#if B\n\"SHA256\"\n#else\nname\n#endif\n#else\n\"SHA512\"\n#endif\n);".to_string(), &["3 ?", "3 SHA-256", "3 SHA-512"][..]),
        ("var h = HashAlgorithm.Create(\n#if A\n\"SHA256\"\n#elif B\n#if C\nS.Name\n#else\n\"MD5\"\n#endif\n#else\n\"SHA512\"\n#endif\n);".to_string(), &["3 ?", "3 MD5", "3 SHA-256", "3 SHA-512"]),
        // A part between without code is no choice.
        ("var h = HashAlgorithm.Create(\n#if A\n\"SHA256\"\n#elif B\n// nothing\n#pragma warning disable\n#else\n\"SHA512\"\n#endif\n);".to_string(), &["3 SHA-256", "3 SHA-512"]),
        (format!("var r = new RSACryptoServiceProvider(\n{empty}1024\n);"), &["3 RSA-1024"]),
        ("var h = HashAlgorithm\n#if TRACE\n.Log(1)\n#elif DEBUG\n.Log(2)\n#endif\n.Create(\"MD5\");".to_string(), &["3 MD5"]),
        // Two findings of one reading are of two things.
        ("#if X\n#endif\na = new AesManaged(); b = \"TLS_RSA_WITH_AES_128_CBC_SHA\";".to_string(), &["5 AES", "5 AES-128-CBC", "5 HMAC-SHA-1", "5 RSA"]),
    ] {
        both("A.cs", &f(&code), want);
    }
}

/// B-22: `new` at the end of a line of a text is a word of it.
#[test]
fn new_at_the_end_of_a_line_of_a_text_is_no_call() {
    both("A.cs", "class A { void F() {\nvar t = @\"Creates a brand new\nHMACMD5(key) object\";\n} }\n", &[]);
    lines_only("a.js", "const t = `brand new\nNodeRSA({b: 512})`;\n", &[]);
    both("A.cs", "class A { void F() {\nvar t = new\nHMACMD5(key);\n} }\n", &["2 HMAC-MD5"]);
}

/// A-6 of the AI review of `540d041`: an `#if` alone that is left out in a part of
/// another without `#else`.
#[test]
fn a_part_of_csharp_is_read_with_and_without_what_is_in_it() {
    let f = |code: &str| format!("class A {{\nvoid F() {{\n{code}\n}} }}\n");
    let many: String = (0..12).map(|n| format!("#elif B{n}\n\"MD5\"\n")).collect();
    for (code, want) in [
        (
            "#if NET6_0\nvar x = 1;\n#elif NET48\nvar h = HashAlgorithm\n#if TRACE\n.Log(1)\n#endif\n.Create(\"MD5\");\n#endif".to_string(),
            &["6 MD5"][..],
        ),
        (
            "#if NET6_0\nvar x = 1;\n#elif NET48\nvar h = HashAlgorithm\n#if TRACE\n.Log(1)\n#endif\n.Create(name);\n#endif".to_string(),
            &["6 ?"],
        ),
        (
            "#if NET6_0\n#elif NET48\nr = new RSACryptoServiceProvider(\n#if BIG\n4096 +\n#endif\n1024);\n#endif".to_string(),
            &["5 RSA-1024", "5 RSA-5120"],
        ),
        ("#if NET48\nvar h = HashAlgorithm\n#if TRACE\n.Log(1)\n#endif\n.Create(\"MD5\");\n#endif".to_string(), &["4 MD5"]),
        (
            "var h = HashAlgorithm\n#if TRACE\n.Log(1)\n#endif\n.Create(\n#if NET8\n\"MD5\"\n#elif NET48\n\"SHA256\"\n#endif\n);"
                .to_string(),
            &["3 MD5", "3 SHA-256"],
        ),
        // What no reading has room for is a choice.
        (format!("var h = HashAlgorithm.Create(\n#if A\n\"SHA256\"\n{many}#endif\n);"), &["3 ?", "3 MD5", "3 SHA-256"]),
    ] {
        both("A.cs", &f(&code), want);
    }
}

/// B-24 of the same review: a string that ends in a backslash, and one over two
/// lines, before the `new` at the end of a line.
#[test]
fn new_after_a_string_is_a_call() {
    both("A.cs", "class A { void F() {\nvar p = @\"c:\\\"; var c = new\n#if X\n// a\n#endif\nHMACMD5(key);\n} }\n", &["2 HMAC-MD5"]);
    both("A.cs", "class A { void F() {\nvar p = @\"first\nsecond\"; var c = new\n#if X\n#endif\nHMACMD5(key);\n} }\n", &["3 HMAC-MD5"]);
    lines_only("A.cs", "class A { void F() {\nvar p = @\"c:\\\"; var c = new\nHMACMD5(key);\n} }\n", &["2 HMAC-MD5"]);
    lines_only("a.js", "x = `first\nsecond` + new\nNodeRSA({b: 512})\n", &["2 RSA-512"]);
    both("A.cs", "class A { void F() {\nvar t = \"\"\"\n a \"brand\" new\nHMACMD5(key) \"\"\";\n} }\n", &[]);
}

/// B-29 of the same review: the parts of two `#if` in one statement are read in
/// each combination.
#[test]
fn two_groups_of_directives_in_a_call_of_csharp_are_read_together() {
    let f = |code: &str| format!("class A {{\nvoid F() {{\n{code}\n}} }}\n");
    for (code, want) in [
        // Nine combinations, and one more than are read.
        (
            "var h = HashAlgorithm\n#if A\n.Log(1)\n#elif B\n.Log(2)\n#endif\n.Create(\n#if N\n\"SHA256\"\n#elif M\n\"SHA1\"\n#endif\n);",
            &["3 ?", "3 SHA-1", "3 SHA-256"][..],
        ),
        (
            "var h = HashAlgorithm\n#if A\n.Log(1)\n#elif B\n.Log(2)\n#endif\n.Create(\n#if N\n\"SHA256\"\n#else\n\"SHA1\"\n#endif\n);",
            &["3 SHA-1", "3 SHA-256"],
        ),
        (
            "var h = HashAlgorithm\n#if A\n.Log(1)\n#else\n#endif\n.Create(\n#if N\n\"SHA256\"\n#else\n\"SHA1\"\n#endif\n);",
            &["3 SHA-1", "3 SHA-256"],
        ),
        (
            "var h =\n#if N\nHashAlgorithm\n#else\nMyHash\n#endif\n.Create(\n#if A\n\"MD5\"\n#else\n\"SHA1\"\n#endif\n);",
            &["5 MD5", "5 SHA-1"],
        ),
        ("var h =\n#if N\nMyHash\n#else\nHashAlgorithm\n#endif\n.Create(\n#if A\n\"MD5\"\n#else\nname\n#endif\n);", &["7 ?", "7 MD5"]),
        ("var r =\n#if N\nRSA\n#else\nDSA\n#endif\n.Create(\n#if A\n2048\n#else\n1024\n#endif\n);", &["5 RSA-1024", "5 RSA-2048", "7 DSA"]),
        // An `#if` without code takes no reading, at any depth.
        (
            "var h = HashAlgorithm\n#if A\nx,\n#endif\n.Create(\n#if B\n#if C\n#if D\n#elif E\n// c\n#endif\n#endif\n#endif\n#if F\n\"SHA1\"\n#endif\n);",
            &["3 SHA-1"],
        ),
        (
            "var r = new\n#if A\nx,\n#elif B\ny,\n#elif C\nz,\n#else\n#if D\n// c\n#endif\n#endif\nRSACryptoServiceProvider(\n#if E\n4096 +\n#elif F\n.Log(1)\n#endif\n1024\n);",
            &["3 RSA-1024"],
        ),
    ] {
        both("A.cs", &f(code), want);
    }
}

/// A-10 of the review of `ace308a`: where the readings do not have each
/// combination of the parts of a call, its algorithm counts as chosen at run
/// time, and where they do it does not.
#[test]
fn a_call_of_csharp_with_more_combinations_than_are_read_is_a_choice() {
    let f = |code: &str| format!("class A {{\nvoid F() {{\n{code}\n}} }}\n");
    let three = "\n.Create(\n#if S0\n\"SHA1\"\n#elif S1\n\"MD5\"\n#else\n\"SHA256\"\n#endif\n);";
    for last in ["#else", "#elif S2"] {
        let text = f(&format!("var h =\n#if S0\nFoo0\n#elif S1\nFoo1\n{last}\nHashAlgorithm\n#endif{three}"));
        for syntax in [true, false] {
            let has = scanned("A.cs", &text, syntax).0;
            assert!(has.contains(&"9 ?".to_string()), "{syntax} {has:?} {text}");
        }
    }
    // Parts of the `#if` around the call, and what is in them, are no part of it.
    let around = "#if X\nh = HashAlgorithm.Create(\n#if A\n\"MD5\"\n#else\n\"SHA1\"\n#endif\n);\n#elif Y\n#if B\nx(1);\n#elif C\nx(2);\n#elif D\nx(3);\n#endif\n#else\nx(4);\n#endif";
    both("A.cs", &f(around), &["4 MD5", "4 SHA-1"]);
    let around = "#if X\nh = HashAlgorithm\n#elif Y\n#if B\nh = MyHash\n#elif C\nh = OwnHash\n#endif\n#else\nh = Hash\n#endif\n.Create(\n#if A\n\"MD5\"\n#else\n\"SHA1\"\n#endif\n);";
    for syntax in [true, false] {
        let has = scanned("A.cs", &f(around), syntax).0;
        assert!(has.contains(&"4 ?".to_string()) || has == ["4 MD5", "4 SHA-1"], "{syntax} {has:?}");
    }
}

/// A-12 of the review of `c259816`: also where all readings say so, and another
/// one of the whole file has a fixed name.
#[test]
fn a_long_chain_of_parts_of_csharp_that_each_end_the_call_is_a_choice() {
    let names = ["SHA256", "SHA384", "SHA512", "SHA256", "SHA384", "SHA512", "SHA256", "SHA1", "MD5", "SHA384", "SHA512"];
    for (start, before) in [("h = HashAlgorithm.Create(", ""), ("h = HashAlgorithm", ".Create(")] {
        let part = |(n, name): (usize, &&str)| format!("#{} S{n}\n{before}\"{name}\");\n", if n == 0 { "if" } else { "elif" });
        let parts: String = names.iter().enumerate().map(part).collect();
        let text = format!("class A {{ void F(string name) {{\n{start}\n{parts}#endif\n}} }}\n");
        for syntax in [true, false] {
            let has = scanned("A.cs", &text, syntax).0;
            assert!(has.contains(&"2 ?".to_string()), "{syntax} {has:?} {text}");
        }
    }
}

/// A-13 of the review of `f087e3f`: the same through a name of `using`, for one
/// call and for a name with two meanings; a call whose parts are all read
/// is no choice.
#[test]
fn a_long_chain_in_a_call_through_a_using_alias_is_a_choice() {
    let names = ["SHA256", "SHA384", "SHA512", "SHA256", "SHA384", "SHA512", "SHA256", "MD5", "SHA384", "SHA512", "SHA256"];
    let class = "using HA = System.Security.Cryptography.HashAlgorithm;";
    let config = "using HA = System.Security.Cryptography.CryptoConfig;";
    let two = "using HA = System.Security.Cryptography.MD5;\nusing HA = System.Security.Cryptography.HashAlgorithm;";
    let space = "using HA = System.Security.Cryptography;";
    let starts = [
        (class, "h = HA.Create(", ""),
        (class, "h = HA", ".Create("),
        (class, "h = (Own)HA . Create (", ""),
        (config, "h = HA.CreateFromName(", ""),
        (two, "h = HA.Create(", ""),
        (space, "h = HA.HashAlgorithm.Create(", ""),
    ];
    for (using, start, before) in starts {
        for (each, after) in [(");", ""), ("", ");")] {
            let text = |names: &[&str]| {
                let part = |(n, name): (usize, &&str)| format!("#{} S{n}\n{before}\"{name}\"{each}\n", if n == 0 { "if" } else { "elif" });
                let parts: String = names.iter().enumerate().map(part).collect();
                format!("{using}\nclass A {{ void F(string name) {{\n{start}\n{parts}#endif\n{after}\n}} }}\n")
            };
            let line = using.lines().count() + 2;
            for syntax in [true, false] {
                let has = scanned("A.cs", &text(&names), syntax).0;
                assert!(has.contains(&format!("{line} ?")), "{syntax} {has:?} {}", text(&names));
                let has = scanned("A.cs", &text(&["SHA1", "MD5"]), syntax).0;
                assert_eq!(has, [format!("{line} MD5"), format!("{line} SHA-1")], "{syntax} {}", text(&["SHA1", "MD5"]));
            }
        }
    }
}

/// A-8 of the review of `ace308a`: many parts without code are read in linear time.
#[test]
fn parts_of_csharp_without_code_are_read_in_linear_time() {
    let (some, none) = ("#elif\nx\n".repeat(100_000), "#elif\n".repeat(100_000));
    let time = |parts: [&str; 2]| {
        let text = format!("class A {{\n#if A\nx\n{}#else\n#endif\n}}\n", parts.concat());
        let start = std::time::Instant::now();
        assert!(scanned("A.cs", &text, false).0.is_empty());
        start.elapsed()
    };
    // The same parts in the other order: there the first one is without code.
    let (first, last) = (time([&none, &some]), time([&some, &none]));
    assert!(last < first * 4 + std::time::Duration::from_secs(1), "{last:?} against {first:?}");
}
