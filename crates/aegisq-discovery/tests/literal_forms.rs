//! Forms of a call that used to leave no trace, or the wrong algorithm:
//! review findings U2-F2 to U2-F14. Each case is a whole file, scanned with
//! syntax analysis and with line rules alone, since `--no-syntax` and a file
//! that falls back have only the latter.

use aegisq_discovery::{scan_bytes_with, ScanStats};

/// (1-based line, algorithm) of every finding, and the lines of the
/// runtime-selection records, prefixed `?`.
fn seen(path: &str, src: &str, syntax: bool) -> Vec<String> {
    let mut stats = ScanStats::default();
    let found = scan_bytes_with(path, src.as_bytes(), time::OffsetDateTime::UNIX_EPOCH, syntax, &mut stats);
    if syntax && cfg!(feature = "ast") && !path.ends_with(".c") && !path.ends_with(".php") && !path.ends_with(".rb") {
        assert_eq!((stats.syntax_analysed, stats.syntax_fallbacks), (1, 0), "{path}: {src}");
    }
    let mut out: Vec<(usize, String)> = found.into_iter().filter_map(|f| Some((f.location.line?, f.algorithm?.name))).collect();
    out.extend(stats.runtime_selections.iter().map(|r| (r.line, "?".to_string())));
    out.sort();
    out.into_iter().map(|(l, n)| format!("{l} {n}")).collect()
}

/// [`seen`], whether the file was read with syntax analysis or not.
fn seen_any(path: &str, src: &str, syntax: bool) -> Vec<String> {
    if path.ends_with(".scala") {
        seen(path, src, false)
    } else {
        seen(path, src, syntax)
    }
}

/// What syntax analysis finds; the `ast` feature may be off.
#[track_caller]
fn analysed(path: &str, src: &str, want: &[&str]) {
    if cfg!(feature = "ast") {
        assert_eq!(seen(path, src, true), want, "with syntax analysis, {path}: {src}");
    }
}

#[track_caller]
fn lines_only(path: &str, src: &str, want: &[&str]) {
    assert_eq!(seen(path, src, false), want, "line rules only, {path}: {src}");
}

#[track_caller]
fn both(path: &str, src: &str, want: &[&str]) {
    analysed(path, src, want);
    lines_only(path, src, want);
}

#[test]
fn f2_code_after_a_comment_on_its_line_is_scanned() {
    both("a.js", "/* istanbul ignore next */ const h = crypto.createHash('md5');\n", &["1 MD5"]);
    both("a.js", "/* istanbul ignore next */ const h = crypto.createHash(alg);\n", &["1 ?"]);
    both("A.java", "class A { void f() throws Exception {\n/* x */ MessageDigest.getInstance(\"MD5\");\n}}\n", &["2 MD5"]);
    both("a.go", "package a\nfunc f() {\n/* x */ /* y */ h := md5.New()\n}\n", &["3 MD5"]);
    both("a.rs", "fn f() {\n/* keep */ let h = Md5::new();\n}\n", &["2 MD5"]);
    both("A.cs", "class A { void F() {\n/* x */ MD5.Create();\n}}\n", &["2 MD5"]);
    both("a.c", "/* x */ EVP_MD *m = EVP_md5();\n", &["1 MD5"]);
    both("a.php", "/* x */ $h = md5($a);\n", &["1 MD5"]);
    // The end of a block comment that began earlier.
    both("a.js", "/*\n * createHash('sha1')\n * x */ crypto.createHash('md5');\n", &["3 MD5"]);
    // A product, and the text of a string, that look like a comment.
    both("a.js", "const n = 2\n* f(crypto.createHash('md5'));\n", &["2 MD5"]);
    analysed("a.py", "x = f('''\n# ''', hashlib.md5(b'x'))\n", &["2 MD5"]);
    // Comments stay comments.
    both("a.js", "// createHash('md5')\n/* createHash('md5') */\n/*\n * createHash('md5')\n */\n", &[]);
    both("a.py", "# hashlib.md5(x)\n  # hashlib.new(x)\n", &[]);
}

#[test]
fn f3_a_call_wrapped_at_the_dot_is_found() {
    both("A.java", "class A { void f() throws Exception {\nMessageDigest\n    .getInstance(\"MD5\");\n}}\n", &["2 MD5"]);
    both("A.java", "class A { void f() throws Exception {\nMessageDigest\n    .getInstance(name);\n}}\n", &["2 ?"]);
    both("a.js", "crypto.subtle\n  .digest('SHA-1', data)\n  .then(h);\n", &["1 SHA-1"]);
    both("a.js", "crypto.subtle\n  .digest(ALG, data)\n  .then(h);\n", &["1 ?"]);
    both("a.js", "crypto.subtle // why\n  // and more\n  .digest('SHA-1', data);\n", &["1 SHA-1"]);
    both("A.cs", "class A { void F() {\nvar r = RSA\n  .Create(1024);\n}}\n", &["2 RSA-1024"]);
    analysed("A.cs", "class A { void F() {\nvar r = RSA\n  .Create(\n  1024);\n}}\n", &["2 RSA-1024"]);
    both("a.py", "h = (hashlib\n  .md5(b'x'))\n", &["1 MD5"]);
    both("a.py", "h = hashlib.\\\n  md5(b'x')\n", &["1 MD5"]);
    analysed("a.py", "k = (rsa\n  .generate_private_key(public_exponent=65537,\n key_size=1024))\n", &["1 RSA-1024"]);
    both("a.go", "package a\nfunc f() {\nh := md5.\n\t\tNew()\n}\n", &["3 MD5"]);
    both("a.go", "package a\nfunc f() {\nk, _ := rsa.\n\t\tGenerateKey(rand.Reader, 1024)\n}\n", &["3 RSA-1024"]);
    analysed("a.rs", "fn f() {\nlet k = Rsa\n  ::generate(\n  1024);\n}\n", &["2 RSA-1024"]);
    // Not a call, so no logical line.
    both("a.py", "h = (hashes\n  .SHA1)\n", &["1 SHA-1"]);
    // In a comment or string it stays text.
    analysed("a.js", "/* crypto.subtle\n  .digest('SHA-1', data) */\n", &[]);
}

/// XA-2, XA-5, XA-1: a comment inside a wrapped call, of either kind and
/// whatever is in it, and the line ends of Windows.
#[test]
fn a_comment_inside_a_wrapped_call_hides_nothing() {
    let cases = [
        ("a.php", "<?php\nopenssl_sign(\n  $d, # data\n  $s, # sig :(\n  $k,\n  OPENSSL_ALGO_MD5);\n", "2 MD5"),
        ("a.php", "<?php\n$e = openssl_encrypt(\n  $data,\n  # the cipher's name\n  'des-ecb',\n  $key\n);\n", "2 DES"),
        ("a.php", "<?php\n$h = hash(\n  # legacy\n  \"md5\",\n  $x);\n", "2 MD5"),
        ("a.php", "<?php\n$h = hash( # it's old\n  \"md5\", $x);\n", "2 MD5"),
        ("a.php", "<b style=color:#fff><?= md5($x) ?></b>\n", "1 MD5"),
        ("A.scala", "val s = Signature.getInstance(\n  /* https://x.y */\n  \"SHA1withRSA\")\n", "1 RSA"),
        ("a.c", "md = EVP_MD_fetch(NULL, /* don't, see https://x.y/z */\n  \"MD5\", NULL);\n", "1 MD5"),
        ("a.py", "from hashlib import sha256, \\\n    md5\nx = md5(y).hexdigest()\n", "3 MD5"),
        ("a.py", "import os, \\\n    hashlib as h\nx = h.md5(y).hexdigest()\n", "3 MD5"),
    ];
    for (path, src, want) in cases {
        for src in [src.to_string(), src.replace('\n', "\r\n")] {
            for syntax in [false, true] {
                let seen = seen_any(path, &src, syntax);
                assert!(seen.iter().any(|s| s.starts_with(want)) && !seen.iter().any(|s| s.contains('?')), "{path} {src:?}: {seen:?}");
            }
        }
    }
}

#[test]
fn f4_code_in_an_f_string_is_code() {
    both("a.py", "print(f'{hashlib.md5(b\"x\").hexdigest()}')\n", &["1 MD5"]);
    both("a.py", "x = f'''\n{hashlib.sha1(b).hexdigest()}\n'''\n", &["2 SHA-1"]);
    both("a.py", "x = f'{hashlib.new(name)}'\n", &["1 ?"]);
    analysed("a.py", "BITS = 1024\nx = f'{RSA.generate(BITS)}'\n", &["2 RSA-1024"]);
    // Its text is not.
    analysed("a.py", "x = f'hashlib.md5( {y} hashlib.sha1('\n", &[]);
    analysed("a.py", "x = f'hashlib.md5(b)'\n", &[]);
    analysed("a.py", "def f():\n    \"\"\"hashlib.md5(b)\"\"\"\n", &[]);
}

#[test]
fn f5_a_name_bound_again_in_any_way_is_not_resolved() {
    let python = [
        "x = [hashlib.new(ALG, d) for ALG in ('md5', 'sha1')]",
        "x = {hashlib.new(ALG, d) for ALG in algs}",
        "x = {a: hashlib.new(ALG, d) for a, ALG in algs}",
        "x = list(hashlib.new(ALG, d) for ALG in algs)",
        "(ALG := pick()); hashlib.new(ALG, d)",
        "with pick() as ALG: hashlib.new(ALG, d)",
        "with pick() as (a, ALG): hashlib.new(ALG, d)",
        "from cfg import ALG; hashlib.new(ALG, d)",
        "from cfg import X as ALG; hashlib.new(ALG, d)",
        "import cfg as ALG; hashlib.new(ALG, d)",
        "from cfg import *; hashlib.new(ALG, d)",
        "x = lambda ALG: hashlib.new(ALG, d)",
        "x = lambda *ALG: hashlib.new(ALG, d)",
        "x = lambda a=1, ALG=2: hashlib.new(ALG, d)",
        "del ALG; hashlib.new(ALG, d)",
        "ALG += x; hashlib.new(ALG, d)",
    ];
    for form in python {
        analysed("a.py", &format!("ALG = 'sha256'\n{form}\n"), &["2 ?"]);
    }
    for form in ["case {'alg': ALG}", "case [ALG, _]", "case ALG", "case P(ALG)", "case {**ALG}", "case [*ALG]", "case int() as ALG"] {
        analysed("a.py", &format!("ALG = 'sha256'\nmatch x:\n    {form}:\n        hashlib.new(ALG, d)\n"), &["4 ?"]);
    }
    analysed("a.py", "ALG = 'sha256'\ntry:\n    f()\nexcept E as ALG:\n    hashlib.new(ALG, d)\n", &["5 ?"]);
    analysed("a.py", "ALG = 'sha256'\ndef ALG(): pass\nhashlib.new(ALG, d)\n", &["3 ?"]);

    let java = [
        "l.forEach(alg -> { MessageDigest.getInstance(alg); });",
        "l.forEach((alg) -> { MessageDigest.getInstance(alg); });",
        "l.forEach((alg, q) -> { MessageDigest.getInstance(alg); });",
        "l.forEach((String alg) -> { MessageDigest.getInstance(alg); });",
        "if (o instanceof String alg) { MessageDigest.getInstance(alg); }",
        "if (o instanceof P(String alg, var q)) { MessageDigest.getInstance(alg); }",
        "switch (o) { case String alg -> { MessageDigest.getInstance(alg); } default -> {} }",
        "for (String alg : l) { MessageDigest.getInstance(alg); }",
        "try (R alg = r()) { MessageDigest.getInstance(alg); }",
        "this.alg = pick(); MessageDigest.getInstance(alg);",
        "g(new String[0]); class B { void g(String... alg) throws Exception { MessageDigest.getInstance(alg); } }",
    ];
    for form in java {
        analysed("A.java", &format!("class A {{ static String alg = \"SHA-256\"; void f() throws Exception {{\n{form}\n}}}}\n"), &["2 ?"]);
    }
    for form in ["bits++;", "--bits;", "bits *= 2;"] {
        let src = format!("class A {{ void f() throws Exception {{ int bits = 1024; {form}\nnew RSAKeyGenParameterSpec(bits, F4);\n}}}}\n");
        assert!(seen("A.java", &src, true).iter().all(|s| !s.contains("1024")), "{src}");
    }

    let go = [
        "select { case bits := <-ch: rsa.GenerateKey(rand.Reader, bits) }",
        "select { case bits = <-ch: rsa.GenerateKey(rand.Reader, bits) }",
        "switch bits := x.(type) { case int: rsa.GenerateKey(rand.Reader, bits) }",
        "for bits := range xs { rsa.GenerateKey(rand.Reader, bits) }",
        "for _, bits := range xs { rsa.GenerateKey(rand.Reader, bits) }",
        "flag.IntVar(&bits, \"b\", 2048, \"x\"); rsa.GenerateKey(rand.Reader, bits)",
        "bits++; rsa.GenerateKey(rand.Reader, bits)",
        "g := func(bits int) { rsa.GenerateKey(rand.Reader, bits) }; g(1)",
        "a, bits := two(); rsa.GenerateKey(rand.Reader, bits); _ = a",
    ];
    for form in go {
        analysed("a.go", &format!("package a\nvar bits = 4096\nfunc f() {{\n{form}\n}}\n"), &["4 RSA"]);
    }

    let cs = [
        "if (c.KeySize is { } bits) { RSA.Create(bits); }",
        "if (c is Foo { X: 1 } bits) { RSA.Create(bits); }",
        "if (c is [1, ..] bits) { RSA.Create(bits); }",
        "if (c is int bits) { RSA.Create(bits); }",
        "ref int r = ref bits; r = 512; RSA.Create(bits);",
        "G(ref bits); RSA.Create(bits);",
        "G(out int bits); RSA.Create(bits);",
        "int* p = &bits; RSA.Create(bits);",
        "void L(params int[] bits) { RSA.Create(bits); }",
        "foreach (var bits in l) { RSA.Create(bits); }",
        "l.ForEach(bits => { RSA.Create(bits); });",
    ];
    for form in cs {
        analysed("A.cs", &format!("class A {{ static int bits = 4096; void F() {{\n{form}\n}}}}\n"), &["2 RSA"]);
    }

    for form in [
        "for (const alg of l) createHash(alg);",
        "l.map((alg) => createHash(alg));",
        "l.map(alg => createHash(alg));",
        "l.map(({ alg }) => createHash(alg));",
        "l.map(([, alg = 1]) => createHash(alg));",
        "try {} catch (alg) { createHash(alg) }",
        "alg += x; createHash(alg);",
    ] {
        analysed("a.js", &format!("let alg = 'sha256';\n{form}\n"), &[]);
    }
}

/// U2-adv-7: a name that is only read keeps its value.
#[test]
fn f5_reading_a_constant_does_not_unbind_it() {
    let py = "BITS = 1024\nseen[BITS] = True\nx.f(BITS).y = 1\ndef show(b=BITS): pass\ndef g(b: BITS): pass\nRSA.generate(BITS)\n";
    analysed("a.py", py, &["6 RSA-1024"]);
    analysed("a.go", "package a\nconst Bits = 1024\nfunc f() {\nm[Bits] = 2\nrsa.GenerateKey(rand.Reader, Bits)\n}\n", &["5 RSA-1024"]);
    analysed("a.go", "package a\nconst A, Bits = 1, 1024\nfunc f() {\nrsa.GenerateKey(rand.Reader, Bits)\n}\n", &["4 RSA-1024"]);
    analysed("A.cs", "class A { const int B = 1024; void F() {\nm[B] = 1;\nRSA.Create(B);\n}}\n", &["3 RSA-1024"]);
    analysed("a.js", "const E = 'md5';\nseen[E] = 1;\nfunction f({ a = E }) {}\ncreateHash(E);\n", &["4 MD5"]);
    analysed("a.rs", "const B: u32 = 1024;\nfn f() {\nm[B] = 1;\nRsa::generate(B);\n}\n", &["4 RSA-1024"]);
}

#[test]
fn f7_every_size_and_curve_on_a_line_or_in_a_call_is_reported() {
    let nested =
        "crypto.generateKeyPairSync('rsa', {\n  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },\n  modulusLength: 1024,\n});\n";
    analysed("a.js", nested, &["1 RSA-1024"]);
    // Line rules alone read the call and each of its lines.
    lines_only("a.js", nested, &["1 RSA", "1 RSA-1024", "3 RSA-1024"]);
    both("a.js", "generateKeyPairSync('rsa', { privateKeyEncoding: { cipher: { a: 1 } }, modulusLength: 1024 });\n", &["1 RSA-1024"]);
    both("a.js", "generateKeyPairSync('ec', { publicKeyEncoding: { type: 'spki' }, namedCurve: 'P-256' });\n", &["1 ECDSA-P256"]);
    let two = "makePair(\n  { name: 'RSA-OAEP', modulusLength: 4096, hash: 'SHA-256' },\n  { name: 'RSA-PSS', modulusLength: 1024, hash: 'SHA-256' },\n);\n";
    for syntax in [true, false] {
        let got = seen("a.js", two, syntax);
        assert!(got.iter().any(|s| s.ends_with("RSA-1024")) && got.iter().any(|s| s.ends_with("RSA-4096")), "{syntax}: {got:?}");
    }
    analysed("a.py", "BIG = 4096\nk = pick(RSA.generate(BIG), RSA.generate(1024))\n", &["2 RSA-1024", "2 RSA-4096"]);
    lines_only("a.py", "k = pick(RSA.generate(4096), RSA.generate(1024))\n", &["1 RSA-1024", "1 RSA-4096"]);
    // What says no more than another finding of its line is still left out.
    both("a.py", "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n", &["1 RSA-2048"]);
}

#[test]
fn f8_a_template_without_a_substitution_is_a_string() {
    both("a.js", "crypto.createHash(`md5`);\n", &["1 MD5"]);
    analysed("a.ts", "const ALG = `md5`;\ncrypto.createHash(ALG);\n", &["2 MD5"]);
    both("a.js", "const o = { algorithm: `RS256` };\n", &["1 RSA"]);
    // One with a substitution is chosen at run time, and code in it is code.
    both("a.js", "crypto.createHash(`sha${n}`);\n", &["1 ?"]);
    both("a.js", "x = `${crypto.createHash('md5')}`;\n", &["1 MD5"]);
    analysed("a.js", "x = `\\createHash('md5')`;\n", &[]);
    // A literal that is only part of the argument decides nothing.
    both("a.js", "crypto.createHash('sha' + n);\n", &["1 ?"]);
    both("a.py", "hashlib.new('sha' + n)\n", &["1 ?"]);
    both("a.py", "hashlib.new(u'md5')\nhashlib.new('''md5''')\n", &["1 MD5", "2 MD5"]);
}

#[test]
fn f9_text_the_grammar_misreads_is_not_taken_for_text() {
    let flow = "// @flow\nconst id = <T>(x: T): T => { return x; };\nconst d = crypto.createHash('md5');\n";
    both("a.js", flow, &["3 MD5"]);
    analysed("a.js", "const a = <p>\nconst d = crypto.createHash('md5');\n", &["2 MD5"]);
    analysed("a.jsx", "const a = <p>createHash('md5')</p>;\nconst b = <>createHash('md5')</>;\n", &[]);
    for (open, close) in [("/*", "*/"), ("x = @\"", "\";"), ("x = \"\"\"", "\"\"\";")] {
        let src = format!("class A {{\n#if false\n{open}\n#endif\n object a = MD5.Create();\n object b = RSA.Create(1024);\n#if false\n{close}\n#endif\n}}\n");
        both("A.cs", &src, &["5 MD5", "6 RSA-1024"]);
    }
    analysed("A.cs", "class A {\n/* MD5.Create()\n#if x */\n}\n", &[]);
}

#[test]
fn f10_numbers_and_strings_in_every_spelling() {
    for bits in ["1024", "1_024", "0x400", "0b100_0000_0000", "0o2000", "4096 // 4", "512 * 2", "1 << 10", "2 ** 10"] {
        both("a.py", &format!("k = RSA.generate({bits})\n"), &["1 RSA-1024"]);
        analysed("a.py", &format!("B = {bits}\nk = RSA.generate(B)\n"), if bits.contains(' ') { &["2 RSA"] } else { &["2 RSA-1024"] });
    }
    for bits in ["1024", "1_024", "0x400", "02000", "4096/4", "1<<10", "512*2"] {
        both("a.go", &format!("package a\nvar k, e = rsa.GenerateKey(rand.Reader, {bits})\n"), &["2 RSA-1024"]);
    }
    for bits in ["1024", "1024u32", "1_024", "1024_u32", "0x400", "4096 / 4"] {
        both("a.rs", &format!("fn f() {{ RsaPrivateKey::new(&mut r, {bits}); }}\n"), &["1 RSA-1024"]);
        both("a.rs", &format!("fn f() {{ Rsa::generate({bits}); }}\n"), &["1 RSA-1024"]);
    }
    analysed("a.rs", "const B: u32 = 1024u32;\nfn f() { Rsa::generate(B); }\n", &["2 RSA-1024"]);
    for bits in ["1024", "1_024", "0x400", "4096 / 4"] {
        both("A.cs", &format!("class A {{ object a = RSA.Create({bits}); }}\n"), &["1 RSA-1024"]);
        both("a.js", &format!("generateKeyPairSync('rsa', {{ modulusLength: {bits} }});\n"), &["1 RSA-1024"]);
        both("A.java", &format!("class A {{ Object a = new RSAKeyGenParameterSpec({bits}, F4); }}\n"), &["1 RSA-1024"]);
    }
    lines_only("a.c", "RSA_generate_key_ex(r, 0x400, e, NULL);\nRSA_generate_key_ex(r, 1024UL, e, NULL);\n", &["1 RSA-1024", "2 RSA-1024"]);
    // Part of an expression: the size is not known, and not the number seen.
    for bits in ["4096 / n", "4096 - x", "4096 if a else 1024"] {
        both("a.py", &format!("k = RSA.generate({bits})\n"), &["1 RSA"]);
    }
    both("A.cs", "class A { object a = GetCipher(@\"DES\"); object b = CipherUtilities.GetCipher(@\"DES\"); }\n", &["1 DES"]);
    analysed("A.cs", "class A { const string N = @\"DES\"; object b = CipherUtilities.GetCipher(N); }\n", &["1 DES"]);
}

/// An unresolved size gives RSA of unknown size, not nothing (U2-adv-8).
#[test]
fn f10_a_size_that_is_not_known_is_still_rsa() {
    both("a.go", "package a\nfunc f(n int) { rsa.GenerateKey(rand.Reader, n) }\n", &["2 RSA"]);
    both("a.py", "k = RSA.generate(n)\n", &["1 RSA"]);
    both("a.js", "forge.pki.rsa.generateKeyPair({ bits: n });\n", &["1 RSA"]);
    lines_only("a.c", "RSA_generate_key_ex(r, n, e, NULL);\n", &["1 RSA"]);
    lines_only("a.rb", "k = OpenSSL::PKey::RSA.generate(n)\n", &["1 RSA"]);
}

#[test]
fn f11_line_ends_and_escapes_the_grammars_do_not_know() {
    both("a.py", "x = 1  # note\rh = hashlib.md5(b'x')\r", &["2 MD5"]);
    both("A.java", "class A { void f() throws Exception { // note\r MessageDigest.getInstance(\"MD5\");\r}}\r", &["2 MD5"]);
    both("A.java", "class A { void f() throws Exception {\n// note \\u000a MessageDigest.getInstance(\"MD5\");\n}}\n", &["2 MD5"]);
    analysed(
        "A.java",
        "class A { void f() throws Exception {\nString s = \"a\\u0022; MessageDigest.getInstance(\"MD5\"); String t = \\u0022b\";\n}}\n",
        &["2 MD5"],
    );
    // Lines keep their numbers.
    analysed(
        "A.java",
        "class A { // \\u000a \\u000a\n static final int B = 1024;\n Object a = new RSAKeyGenParameterSpec(\n B, F4);\n}\n",
        &["3 RSA-1024"],
    );
    let mut stats = ScanStats::default();
    let src = b"class A { // \\u000a\n static final int B = 1024;\n Object a = new RSAKeyGenParameterSpec(B, F4);\n}\n";
    let f = scan_bytes_with("A.java", src, time::OffsetDateTime::UNIX_EPOCH, true, &mut stats);
    if cfg!(feature = "ast") {
        assert!(f[0].notes.iter().any(|n| n.contains("line 2")), "{:?}", f[0].notes);
    }
}

#[test]
fn f11_a_nul_byte_does_not_make_source_a_binary() {
    for syntax in [true, false] {
        let mut stats = ScanStats::default();
        let src = b"// \0\nconst h = crypto.createHash('md5');\n";
        let f = scan_bytes_with("a.js", src, time::OffsetDateTime::UNIX_EPOCH, syntax, &mut stats);
        assert_eq!(f.len(), 1);
        assert_eq!((stats.skipped_binary, stats.skipped_unreadable, stats.syntax_analysed), (0, 1, 0));
    }
    // Text in an encoding that is not read, and a video.
    let utf16: Vec<u8> = "crypto.createHash('md5')".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut stats = ScanStats::default();
    assert!(scan_bytes_with("a.ts", &utf16, time::OffsetDateTime::UNIX_EPOCH, true, &mut stats).is_empty());
    assert_eq!((stats.skipped_binary, stats.skipped_unreadable), (0, 1));
    let mut video = vec![0u8; 376];
    (video[0], video[188]) = (0x47, 0x47);
    let mut stats = ScanStats::default();
    assert!(scan_bytes_with("a.ts", &video, time::OffsetDateTime::UNIX_EPOCH, true, &mut stats).is_empty());
    assert_eq!((stats.skipped_binary, stats.skipped_unreadable), (1, 0));
}

#[test]
fn f12_a_call_of_a_parameter_or_local_is_not_followed() {
    let quiet = |path: &str, src: &str| {
        if cfg!(feature = "ast") {
            assert!(seen(path, src, true).iter().all(|s| !s.contains("1024")), "{path}: {src}: {:?}", seen(path, src, true));
        }
    };
    let py = "def make(bits):\n    return RSA.generate(bits)\n";
    quiet("a.py", &format!("{py}def run(make):\n    return make(1024)\n"));
    quiet("a.py", &format!("{py}def run():\n    from x import make\n    return make(1024)\n"));
    quiet(
        "a.js",
        "function make(bits) { return generateKeyPairSync('rsa', { modulusLength: bits }); }\nfunction run(make) { make(1024); }\n",
    );
    quiet("a.js", "function make(bits) { return generateKeyPairSync('rsa', { modulusLength: bits }); }\nfunction run() { const make = other; make(1024); }\n");
    quiet("a.go", "package a\nfunc mk(b int) { rsa.GenerateKey(rand.Reader, b) }\nfunc run(mk func(int)) { mk(1024) }\n");
    quiet("A.cs", "class A { object Mk(int b) { return RSA.Create(b); }\n void R(System.Func<int, object> Mk) { Mk(1024); } }\n");
    quiet("a.rs", "fn mk(b: u32) { Rsa::generate(b); }\nfn run(mk: fn(u32)) { mk(1024); }\n");
    let java = "class A { void gen(int b) throws Exception { new RSAKeyGenParameterSpec(b, F4); }\n Object o = new B() { void f() { this.gen(1024); } };\n}\n";
    quiet("A.java", java);
    // The same calls where the name does mean the function.
    analysed("a.py", &format!("{py}def run(x):\n    return make(1024)\ndef other(make): pass\n"), &["2 RSA", "4 RSA-1024"]);
    analysed(
        "a.js",
        "const make = (bits) => generateKeyPairSync('rsa', { modulusLength: bits });\nmake(1024);\n",
        &["1 RSA", "2 RSA-1024"],
    );
    analysed(
        "a.js",
        "const make = (bits) => generateKeyPairSync('rsa', { modulusLength: bits });\nfunction f() { const make2 = make(1024); }\n",
        &["1 RSA", "2 RSA-1024"],
    );
    let class = "class A:\n    def k(self, bits):\n        return RSA.generate(bits)\nclass B(A):\n    def f(self):\n        return self.k(1024)\nclass C:\n    def f(self):\n        return self.k(512)\n";
    analysed("a.py", class, &["3 RSA", "6 RSA-1024"]);
}

#[test]
fn f14_labels_are_text_and_a_chain_counts_once() {
    for label in ["#region MD5.Create()", "#endregion MD5.Create()", "#error MD5.Create()", "#warning MD5.Create() RSA.Create(1024)"] {
        both("A.cs", &format!("class A {{\n{label}\nobject a = SHA1.Create();\n}}\n"), &["3 SHA-1"]);
    }
    both("a.js", "const h = crypto\n  .createHash('md5')\n  .update('a')\n  .digest('hex');\n", &["2 MD5"]);
    analysed("a.js", "const h = crypto\n  .createHash(\n    'md5',\n  )\n  .update('a')\n  .digest('hex');\n", &["2 MD5"]);
}

/// A property that the chain around its call holds as well.
#[test]
fn f14_an_option_bag_in_a_chain_counts_once() {
    let src = "x = subtle.generateKey({\n  name: 'RSASSA-PKCS1-v1_5',\n  modulusLength: 2048,\n  hash: { name: 'SHA-256' }\n}, true, ['sign'])\n  .then(f)\n  .then(g);\n";
    analysed("a.js", src, &["1 RSA-2048", "1 SHA-256"]);
}

/// C1-F8: a call of a cryptographic API whose algorithm name AegisQ does not
/// know uses an unknown algorithm; it is not a call that uses none.
#[test]
fn c1_f8_a_name_that_is_not_known_is_unknown_not_silent() {
    let unknown: &[&str] = &["1 Unrecognised algorithm name"];
    for (path, src) in [
        ("a.py", "h = hashlib.new('frobnicate')\n"),
        ("a.py", "t = jwt.encode(p, k, algorithm='XX99')\n"),
        ("a.py", "k = oqs.KeyEncapsulation('Frobnicate-5')\n"),
        ("a.py", "k = oqs.Signature('Frobnicate-' + n)\n"),
        ("A.java", "class A { Object o = Cipher.getInstance(\"Frobnicate/X\"); }\n"),
        ("A.java", "class A { Object o = java.security.Signature.getInstance(\"Frobnicate\"); }\n"),
        ("A.java", "class A { Object o = KeyPairGenerator.getInstance(\"Frobnicate\"); }\n"),
        ("A.java", "class A { Object o = MessageDigest.getInstance(\"Frobnicate\"); }\n"),
        ("a.js", "crypto.createHash('frobnicate');\n"),
        ("a.js", "require('crypto').createCipheriv('frobnicate', k, i);\n"),
        ("a.c", "c = EVP_PKEY_CTX_new_from_name(NULL, \"frobnicate\", NULL);\n"),
        ("a.c", "k = EVP_PKEY_Q_keygen(NULL, \"provider=x\", \"RSA\", 1024);\n"),
        ("a.c", "SSL_CTX_set1_groups_list(ctx, \"frobnicate\");\n"),
        ("A.cs", "class A { object o = CipherUtilities.GetCipher(\"Frobnicate\"); }\n"),
        ("a.rb", "c = OpenSSL::Cipher.new('frobnicate')\n"),
        ("a.php", "<?php $c = openssl_encrypt($d, 'frobnicate', $k);\n"),
    ] {
        both(path, src, unknown);
    }
    both("a.js", "import { createHash } from 'crypto';\ncreateHash('frobnicate');\n", &["2 Unrecognised algorithm name"]);
    both("a.js", "import * as nc from 'node:crypto';\nnc.createHash('frobnicate');\n", &["2 Unrecognised algorithm name"]);
    both("a.js", "import * as nc from 'node:crypto';\nnc.createHash('md5');\n", &["2 MD5"]);
    // Not certainly a cryptographic API: a function of the project, a type
    // whose name only ends like one, and names in text.
    both("a.js", "createHash('hello world');\ncache.createHash('hello');\n", &[]);
    both("A.java", "class A { Object o = MyCipher.getInstance(\"hello\"); }\n", &[]);
    analysed("a.js", "log(\"crypto.createHash('frobnicate')\");\n", &[]);
    // The start of a name is no name: chosen at run time.
    both("a.js", "crypto.createHash('sha' + n);\ncrypto.createHash('frob' + n);\n", &["1 ?", "2 ?"]);
    both("A.java", "class A { Object o = MessageDigest.getInstance(\"SHA\" + n); }\n", &["1 ?"]);
    both("A.java", "class A { Object o = MessageDigest.getInstance(\"SHA\"); }\n", &["1 SHA-1"]);
}
