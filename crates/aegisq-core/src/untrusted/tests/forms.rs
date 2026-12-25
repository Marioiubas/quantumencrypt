//! Values that a name, a call or a command marks as secret, in the forms that
//! the ninth review found shown, each with its neighbours; and what stands in
//! the same places and is no secret.

use super::*;

/// What stands for `%` in a line below. Nothing but its place marks it.
const VALUES: &[&str] = &["tigerlily", "tiger-lily", "Wombat9lily", "hunter2x"];

/// Every line of `lines` with each of [`VALUES`], alone and after code that
/// has quotes of its own.
fn masked(lines: &[&str]) {
    let mut shown = Vec::new();
    for line in lines {
        for value in VALUES {
            let line = line.replace('%', value);
            for text in [line.clone(), format!("x = md5(\"a\"); {line}"), format!("{line}\nmd5(x)")] {
                for out in [redact(&text), mask_secrets(&text).into_owned()] {
                    if out.contains(value) {
                        shown.push(out);
                    }
                }
            }
        }
    }
    assert!(shown.is_empty(), "{shown:#?}");
}

fn stays(lines: &[&str]) {
    // An excerpt is one line.
    let changed: Vec<_> = lines.iter().map(|l| (l.replace('\n', " "), redact(l))).filter(|(l, out)| l != out).collect();
    assert!(changed.is_empty(), "{changed:#?}");
}

/// U1B-1: white space of several bytes before an address, for which the text
/// was cut in the middle of the character.
#[test]
fn an_address_may_follow_white_space_of_several_bytes() {
    for space in [' ', '\t', '\u{85}', '\u{a0}', '\u{1680}', '\u{2003}', '\u{2028}', '\u{202f}', '\u{3000}'] {
        for address in ["root:tigerlily@tcp(127.0.0.1:3306)/db", "root:tigerlily@unix(/run/s)/db", "a:tigerlily@udp(h)/", "a:tigerlily@/db"]
        {
            for text in [format!("{space}{address}"), format!("x \"{space}{address}\""), format!("//{space}{space}{address}{space}")] {
                let out = redact(&text);
                assert!(!out.contains("tigerlily") && out.contains(REDACTED), "{text:?}: {out}");
            }
        }
    }
}

/// U1B-4: the short form of the Go driver, and an address without a scheme.
#[test]
fn the_password_of_a_short_address_is_masked() {
    masked(&[r#"dsn := "root:%@/d""#, r#"sql.Open("mysql", "root:%@/d?tls=skip")"#, r#"x = "//u:%@h/a""#, "url='//u:%@h.example:80/a'"]);
    stays(&["mail u:v @ /x", r#"x = "//cdn.example/a@2/b.js""#, "import a from \"@scope/x\"; md5(x)", "// see a:b, c@/d"]);
}

/// U1A-2: a token's key in the calls of the libraries by their own names.
#[test]
fn the_key_of_a_token_is_masked_whatever_the_call_is_named() {
    masked(&[
        r#"jsonwebtoken.sign({ id: 1 }, "%", { algorithm: "HS256" });"#,
        r#"jsonwebtoken.verify(t, "%", { algorithms: ["HS256"] });"#,
        r#"await new SignJWT(p).setProtectedHeader({ alg: 'HS256' }).sign(new TextEncoder().encode('%'));"#,
        r#"sign(p, "%", { algorithm: "HS256" })"#,
        r#"sign(p, "%")"#,
        r#"const c = verify(t, '%');"#,
        r#"tok.sign(p, "%", { algorithm: "HS384" })"#,
        r#"encode(p, "%", algorithm="HS256")"#,
        r#"lib.decode(t, `%`, { algorithms: ['HS512'] })"#,
    ]);
    stays(&[
        r#"sign("sha256WithRSAEncryption", x)"#,
        r#"verify(&key, b"hello, world", tag)"#,
        r#"sign(&key, b"hello, world")"#,
        r#"def verify(self, chunk=b"IEND"):"#,
        r#"x.sign("sha1", "base64")"#,
    ]);
}

/// U1B-2: a value in quotes, in a list or in a chain of calls after an option.
#[test]
fn the_value_of_an_option_is_masked_in_quotes_and_in_a_list() {
    masked(&[
        r#"os.system("gpg --passphrase '%' -c f")"#,
        r#"os.system("keytool -storepass '%'")"#,
        r#"execSync(`gpg --passphrase "%" -c f`)"#,
        r#"os.system("openssl enc -des3 -k '%' -in a")"#,
        r#"os.system('openssl dgst -md5 -hmac "%" f')"#,
        r#"os.system("openssl enc -des3 -pass 'pass:two % words' -in a")"#,
        r#"subprocess.run("curl -u 'admin:%' https://h/a", shell=True)"#,
        r#"["openssl", "enc", "-k", "%"]"#,
        "[\n  'openssl', 'enc',\n  '-k',\n  '%',\n]",
        r#"["curl", "-u", "admin:%"]"#,
        r#"exec.Command("openssl", "enc", "-k", "%")"#,
        "mysql -uroot -p% db",
        r#"os.system("mysqldump -u root -p'%' db")"#,
        "sshpass -p % ssh h",
        "sshpass -p '%' ssh h",
        "f(--password %)",
        "[--password %]x",
    ]);
    masked(&[
        r#""ALTER USER a PASSWORD '%'""#,
        r#""ALTER ROLE a WITH ENCRYPTED PASSWORD '%'""#,
        r#""SET PASSWORD FOR a = PASSWORD('%')""#,
        r#""CREATE USER a IDENTIFIED BY '%'""#,
        r#""CREATE USER a IDENTIFIED WITH mysql_native_password BY '%'""#,
        r#""CREATE USER a IDENTIFIED WITH x AS '%'""#,
        r#"ssl_ciphers RC4-MD5; proxy_set_header X-Api-Key %;"#,
        r#"ssl_ciphers RC4-MD5; proxy_set_header Authorization "Custom %";"#,
        r#"fastcgi_param DB_PASSWORD '%';"#,
    ]);
    stays(&[
        r#"run("--password " + pw + " -v")"#,
        r#"os.system("gpg --passphrase " + pw + " -c")"#,
        "proxy_set_header Host $host; proxy_set_header Authorization $http_authorization;",
        "add_header X-Frame-Options DENY;",
        "mysql -h db -port 3306",
        "usage: x [--password PASSWORD] [--seed N] OUT",
        "parser.add_argument('-p', '--private-key', help='x')",
        "sort by 'name' and as 'x'",
        r#"["--cipher", "des", "--key-size", "56"]"#,
    ]);
}

/// U1B-3 and U1X-3: declarations between whose name and value more stands.
#[test]
fn a_declaration_with_a_type_accessors_or_a_comment_gives_its_value() {
    masked(&[
        r#"public string Password { get; set; } = "%";"#,
        r#"public string ApiKey { get; private set; } = "%"; MD5.Create();"#,
        "public string Password\n{\n    get;\n    init;\n} = \"%\";",
        r#"public byte[] SecretKey { get; } = MD5.HashData(Encoding.UTF8.GetBytes("%"));"#,
        r#"string Password => "%";"#,
        r#"const PASSWORD: [u8; 10] = *b"%"; Md5::new()"#,
        r#"static API_KEY: &[u8; 10] = b"%"; Md5::new()"#,
        r#"password: Annotated[str, Field(min_length=1)] = "%""#,
        r#"const password /* dev */ = "%""#,
        r#"const password = /* dev */ "%""#,
        r#"{"password" /* dev */: "%"}"#,
        r#"mapOf("password" to "%", "h" to MessageDigest.getInstance("MD5"))"#,
        r#"Map("password" -> "%", "h" -> MessageDigest.getInstance("MD5"))"#,
        r#"curl_easy_setopt(c, CURLOPT_PASSWORD, "%"); MD5(x)"#,
        r#"curl_easy_setopt(c, CURLOPT_KEYPASSWD, "%"); MD5(x)"#,
        r#"curl_setopt($ch, CURLOPT_USERPWD, "%"); md5($x)"#,
        r#"const [user, password] = ["a", "%"]"#,
        r#"(user, password) = ("a", "%")"#,
    ]);
    stays(&[
        r#"const TOKEN_KINDS: &[(&str, bool)] = &[("aes", false)];"#,
        r#"const [token, setTok] = useState("initial value")"#,
        r#"setopt(c, CURLOPT_URL, "https://h/a"); MD5(x)"#,
        r#"public string Name { get; set; } = "plainword";"#,
        r#"assert_eq!(err, ERR_BAD_PASSWORD, "the text")"#,
        r#"p[SIZE - 1] = '\0';"#,
    ]);
}

/// U1B-3: what a function gives, when its name says that it is a secret.
#[test]
fn what_a_function_with_a_secret_name_gives_is_masked() {
    masked(&[
        r#"String getPassword() { return "%"; }"#,
        "char* get_password(void)\n{\n    return \"%\";\n}",
        r#"String getPassword() { if (x) { return "%"; } return y; }"#,
        r#"const getPassword = () => "%""#,
        r#"const getPassword = async (a, b) => { return "%"; }"#,
        r#"function getApiKey() { return '%'; }"#,
        r#"fun getPassword() = "%""#,
        r#"fun getPassword(): String = "%""#,
        r#"fn password() -> &'static str { "%" }"#,
        r#"string GetPassword() => "%";"#,
        r#"func dbPassword() string { return "%" }"#,
    ]);
    stays(&[
        r#"String checkPassword(String p) { return "wrong"; }"#,
        r#"function normalizeKey(key) { return "[object Object]"; }"#,
        "p := getPassword()\nif ok { return \"not found\" }",
        r#"const cacheKey = (a) => "prefix";"#,
        r#"String getName() { return "plainword"; }"#,
    ]);
}

/// U1A-3: the literal can stand first, and the other side can be a member.
#[test]
fn what_is_compared_with_a_secret_or_copied_to_it_is_masked() {
    masked(&[
        r#"if ("%".equals(password)) MessageDigest.getInstance("MD5")"#,
        r#"if ("%".equalsIgnoreCase(user.getPassword())) {}"#,
        r#"if ("%".getBytes().equals(password)) {}"#,
        r#"Objects.equals("%", password); md5()"#,
        r#"if (strcmp("%", password) == 0) MD5(x);"#,
        r#"strcmp(password, "%")"#,
        r#"MessageDigest.isEqual("%".getBytes(), password.getBytes())"#,
        r#"subtle.ConstantTimeCompare([]byte(password), []byte("%"))"#,
        r#"subtle.ConstantTimeCompare([]byte("%"), []byte(password))"#,
        r#"hmac.compare_digest("%", request.password)"#,
        r#"if ("%" === req.body.password) md5()"#,
        r#"if ('%' == $_POST['password']) md5()"#,
        r#"strcpy(password, "%"); EVP_md5()"#,
        r#"strncpy(password, "%", 9); EVP_md5()"#,
        r#"memcpy(cfg->password, "%", 9); EVP_md5()"#,
        r#"strcpy_s(password, sizeof(password), "%");"#,
    ]);
    stays(&[
        r#"if ("md5".equals(name) && password != null) {}"#,
        r#"if ("plainword".equals(label)) { md5(x); }"#,
        r#"if ("plainword" == kind) md5(password)"#,
        r#"strcpy(label, "plainword"); check(password);"#,
    ]);
}

/// U1A-4: names of a key that end in its form, and `psk`.
#[test]
fn a_name_that_ends_in_the_form_of_a_key_is_one() {
    masked(&[
        r#"psk = "%""#,
        "WIFI_PSK=%",
        r#"keyBytes = "%""#,
        r#"key_material = "%""#,
        r#"aesKeyHex = "%""#,
        r#"SECRET_B64 = "%""#,
        r#"key_b64 = "%""#,
        r#"process.env.PSK || "%""#,
        r#"process.env.ENCRYPTION_KEY_HEX || "%""#,
    ]);
    stays(&[
        "KEY_BYTES=32",
        "KEY_BYTES = 32",
        "const KEY_BYTES: usize = 32;",
        r#"psk_ke_modes = "psk_dhe_ke""#,
        r#"alertUnknownPSKIdentity: "unknown PSK identity","#,
        r#"publicKeyHex = "plainword""#,
        r#"hex = "plainword""#,
    ]);
}

/// U1B-5: a name that says how a secret was hashed keeps the algorithm, and
/// nothing else.
#[test]
fn the_algorithm_of_a_hash_stays_beside_a_secret_name() {
    stays(&[
        r#"password_hash = "md5""#,
        r#"secret_hash = "sha1""#,
        "auth_token_digest = 'md5'",
        r#"CryptContext(schemes=["des_crypt", "md5_crypt"])"#,
        r#"PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]"#,
        r#"key = f("1.2.840.113549.1.1.11")"#,
        r#"XMLCipher.getInstance("http://www.w3.org/2001/04/xmlenc#tripledes-cbc")"#,
        r#"XMLCipher.getInstance("http://www.w3.org/2009/xmlenc11#aes128-gcm")"#,
    ]);
    masked(&[r#"password_hash = "%""#, r#"PASSWORD_HASHERS = ["%"]"#, r#"token_digest = ["%"]"#]);
    // Words that name algorithms can be a password.
    assert!(!redact("password = \"tiger\"; md5(x)").contains("tiger"));
}

/// U1A-6: an address in pieces, of which the name ends one.
#[test]
fn the_value_and_not_the_joint_of_an_address_is_masked() {
    masked(&[r#"u = 'https://h/' + '?token=' + '%'"#, r#"u = "https://h/?token=" . "%""#, r#"u = "?api_key=" + "%"; md5(u)"#]);
    assert_eq!(redact("u = 'h?token=' + 'tigerlily'"), "u = 'h?token=' + '[REDACTED]'");
    assert_eq!(redact("u = 'h?token=' + x + 'b'"), "u = 'h?token=' + x + 'b'");
}

/// U1X-2: rule 5 holds for a literal in backticks or in three quotes as well.
#[test]
fn random_text_is_masked_in_every_kind_of_literal() {
    let random = "Vq7$kT!2mX#9pLw&Z4rB^c8N";
    for (open, close) in [("\"", "\""), ("'", "'"), ("`", "`"), ("\"\"\"", "\"\"\""), ("'''", "'''"), ("r#\"", "\"#")] {
        // Only the last four go over more than one line.
        for space in ["", " ", "\n"].into_iter().take(if open.len() == 1 && open != "`" { 2 } else { 3 }) {
            let line = format!("h.update(login({open}{space}{random}{space}{close})); md5(x)");
            for part in ["Vq7", "9pLw", "Z4rB"] {
                assert!(!mask_secrets(&line).contains(part), "{line}: {}", mask_secrets(&line));
            }
        }
    }
    stays(&["the call `pbkdf2Sync(p,s,1,32,'md5')` is weak", "f(`a sentence of words, with md5 in it`)"]);
}

/// U1B-6: a value was read again for every name in it.
#[test]
fn a_value_that_is_full_of_names_is_read_in_linear_time() {
    let run = |text: &String| {
        std::hint::black_box(mask_secrets(text));
    };
    for (piece, end) in [("pin=", "("), ("pin=", ""), ("pin:", "["), ("authorization=", "("), ("pin=a.", "::"), ("pin:\u{e9}", "(")] {
        crate::growth::assert_linear(&format!("{piece:?} then {end:?}"), 32 << 10, |n| piece.repeat(n / piece.len()) + end, run);
    }
    let pieces = [
        "-k \"",
        "openssl -k '",
        "identified by '",
        "equals(\"x\",",
        "\"HS256\",",
        "getPassword() ",
        "password/*",
        "password {get;",
        "@tcp(",
    ];
    for first in pieces {
        for second in ["password", ")", "\"", " ", "{"] {
            let make = |n: usize| format!("{first}{second}").repeat(n / (first.len() + second.len()));
            crate::growth::assert_linear(&format!("{first:?} with {second:?}"), 1 << 10, make, run);
        }
    }
}

/// Lines of real programs that an earlier form of these rules masked.
#[test]
fn ordinary_code_beside_a_secret_name_stays() {
    for text in [
        "env = append(env, \"PWD=\"+dir)",
        "print(\"shlex: token=\" + repr(raw))",
        "\"origin\" -> custom origin url.",
        "return new SecretKey() { String name() { return \"AES\"; } }",
        "d[len(token)] = '\\n'",
        "wrapped_key = univ.ObjectIdentifier('1.2.840.113549.1.9.16.2.39')",
        "run('cp -pr /var/lib/mysql/* %s/' % path)",
    ] {
        assert_eq!(redact(text), text);
    }
    for text in [
        "x('//registry/:_password=' + encode('tigerlily'))",
        "url = '?token=' + 'tigerlily'",
        "getPassword() { return \"tigerlily\"; }",
        "mapOf(\"password\" to \"tigerlily\")",
        "run('mysql -ptigerlily')",
    ] {
        assert!(!redact(text).contains("tigerlily"), "{text}: {}", redact(text));
    }
}

/// The accessor of Kotlin has the name `get`, and the property the secret's.
#[test]
fn what_the_getter_of_a_secret_property_gives_is_masked() {
    for text in [
        "val password: String get() = \"tigerlily\"",
        "val password: String\n    get() = \"tigerlily\"",
        "val apiKey get() = \"tigerlily\"",
        "class A {\n  val password: String\n    get() {\n      return \"tigerlily\"",
        "class A { override val dbPassword: Map<K, V>? get() { return \"tigerlily\" } }",
    ] {
        assert!(!redact(text).contains("tigerlily"), "{text}: {}", redact(text));
        let at = text.rfind('\n').map_or(0, |n| n + 1);
        let shown = Context::new(text).redact(&text[at..], at, 0);
        assert!(!shown.contains("tigerlily"), "{text}: {shown}");
    }
    for text in ["val name: String get() = \"lily\"", "\u{3000}val\u{3000}get() = \"lily\""] {
        assert_eq!(redact(text).matches("lily").count(), 1, "{}", redact(text));
    }
}

/// A call of a lexer or of a test over more than one line: what `Context`
/// writes in front of the line must not make a password's setter of it.
#[test]
fn the_literals_of_a_call_about_tokens_stay_on_the_next_line() {
    for text in [
        "assert_tokens(\n    Token::Str(\"array\"),",
        "fragment: _ => token.immediate(prec(1, /[^\"]+/)),\n    seq(\"array\"),",
        "Seed::new(\n    \"array\",",
        "Err(Error::not_one_pass(\n    \"array\",",
        "const (\n    AFTINTRPWD\n    AFTINTRPVF",
    ] {
        let at = text.rfind('\n').map_or(0, |n| n + 1);
        assert_eq!(Context::new(text).redact(&text[at..], at, 0), text[at..].trim(), "{text}");
    }
    let text = "setPassword(\n    \"tigerlily\",";
    assert!(!Context::new(text).redact(&text[13..], 13, 0).contains("tigerlily"));
}

/// An excerpt that starts at the line of the value, whose option or command is
/// on a line before.
#[test]
fn the_value_of_an_option_is_masked_on_a_line_of_its_own() {
    let lines = [
        "run([\n    \"openssl\", \"enc\",\n    \"-k\",\n    \"%\",\n])",
        "run([\n    \"openssl\",\n    \"enc\", \"-k\", \"%\",\n])",
        "run([\n    'gpg',\n    '--passphrase',\n    '%',\n])",
        "x = C(\"gpg\")\n    .arg(\"--passphrase\")\n    .arg(\"%\");",
        "x = C(\"openssl\")\n    .arg(\"enc\")\n    .arg(\"-k\")\n    .arg(\"%\");",
        "x = C(\"openssl\")\n    .arg(\"enc\")\n    .arg(\"-k\").arg(\"%\");",
        "openssl enc -des3 \\\n  -k % -in a",
        "openssl enc \\\n  -des3 \\\n  -k '%'",
        "curl \\\n  -u admin:% \\\n  https://h",
        "mysqldump -u root \\\n  -p% db",
        "sshpass \\\r\n  -p % ssh h",
    ];
    for text in lines {
        for value in VALUES {
            let text = text.replace('%', value);
            let at = text[..text.find(value).unwrap_or_default()].rfind('\n').map_or(0, |n| n + 1);
            let line = text[at..].lines().next().unwrap_or_default();
            let out = Context::new(&text).redact(line, at, 0);
            assert!(!out.contains(value) && out.contains(REDACTED), "{text}: {out}");
        }
    }
    // Another command, and one that ended.
    for text in [
        "openssl version\nsort -k 2 -u a:b f",
        "run(\"openssl\", x)\ngrep(\"-k\", \"word\")",
        "x.arg(\"--cipher\")\n  .arg(\"des\")",
        "\"--formatter\",\nr\"rustfmt\",",
        "\"-0000000123456-1-2\",\n\"-123456 - 1 - 2\",",
        "a(\"-\"),\nb(\"word\")",
    ] {
        let at = text.find('\n').map_or(0, |n| n + 1);
        assert_eq!(Context::new(text).redact(&text[at..], at, 0), text[at..].trim(), "{text}");
    }
}
