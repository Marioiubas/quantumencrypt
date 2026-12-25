//! The value that a setting has when it is not set: `getenv("DB_PASSWORD",
//! "x")`, `process.env.DB_PASSWORD || "x"`. Each secret name is put in each
//! form, on one line and with a line break where the form allows one, and the
//! algorithm on the line must stay readable.

use super::*;

/// Names that say that the value is a secret, in the spelling of a variable of
/// the environment.
const NAMES: &[&str] = &[
    "DB_PASSWORD",
    "DB_PASS",
    "PASSWORD",
    "PASSPHRASE",
    "SECRET",
    "SECRET_KEY",
    "CLIENT_SECRET",
    "TOKEN",
    "AUTH_TOKEN",
    "API_TOKEN",
    "API_KEY",
    "AES_KEY",
    "ENCRYPTION_KEY",
    "SIGNING_KEY",
    "HMAC_KEY",
    "PRIVATE_KEY",
    "ACCESS_KEY",
    "ADMIN_PASSWD",
    "PGPASSWORD",
];

/// Values that are planted. Some read like ordinary words, and each word of the
/// last but one names an algorithm too.
const VALUES: &[&str] = &["lk316-sunflower", "sunflower", "Tr0ub4dor", "secret-tiger-key", "s3cr3t#1!"];

/// `NAME` and `VALUE` are replaced, `LOWER` is the name in lower case and
/// `FLAG` the same with hyphens. `~` is a place for a line break. The second
/// field is what must stay.
const FORMS: &[(&str, &[&str])] = &[
    // Python.
    ("x = os.getenv(\"NAME\", \"VALUE\"); hashlib.md5(x)", &["md5", "NAME"]),
    ("hashlib.new('md5', os.getenv('NAME',~'VALUE'))", &["'md5'", "NAME"]),
    ("x = os.environ.get(\"NAME\") or \"VALUE\"; hashlib.new(\"md5\", x)", &["\"md5\"", "NAME"]),
    ("x = (os.environ.get(\"NAME\")~or \"VALUE\").encode(); hashlib.new(\"md5\", x)", &["\"md5\""]),
    ("x = os.environ[\"NAME\"] if \"NAME\" in os.environ else \"VALUE\"; hashlib.new(\"sha1\")", &["\"sha1\""]),
    ("h = hmac.new(os.environ.get(\"NAME\", \"VALUE\").encode(), m, \"md5\")", &["\"md5\""]),
    ("x = config(\"NAME\", cast=str,~default=\"VALUE\"); hashlib.new(\"md5\")", &["\"md5\""]),
    ("x = cfg.get(\"db\", \"LOWER\", fallback=\"VALUE\"); hashlib.new(\"md5\")", &["\"md5\"", "\"db\""]),
    ("p.add_argument(\"--FLAG\", default=\"VALUE\"); hashlib.new(\"md5\")", &["\"md5\"", "--FLAG"]),
    ("p.add_argument(\"-p\", \"--FLAG\", type=str,~help=\"used for DES\", default=\"VALUE\")", &["DES", "--FLAG"]),
    ("p.add_argument(default=\"VALUE\", dest=\"LOWER\"); hashlib.new(\"md5\")", &["\"md5\""]),
    ("@click.option(\"--FLAG\", prompt=True, default=\"VALUE\") # md5", &["md5", "--FLAG"]),
    ("LOWER += \"VALUE\"; hashlib.new(\"md5\", LOWER)", &["\"md5\""]),
    ("NAME: Final = \"VALUE\"; hashlib.new(\"md5\")", &["\"md5\""]),
    // JavaScript and TypeScript.
    ("const h = crypto.createHash(\"md5\").update(process.env.NAME || \"VALUE\")", &["\"md5\"", "NAME"]),
    ("const h = crypto.createHash(\"md5\").update(process.env.NAME ||~\"VALUE\")", &["\"md5\"", "NAME"]),
    ("const x = process.env[\"NAME\"] ?? 'VALUE'; crypto.createHash(\"md5\")", &["\"md5\""]),
    ("const x = process.env.NAME ? process.env.NAME : 'VALUE'; crypto.createHash('md5')", &["'md5'"]),
    ("process.env.NAME ||= \"VALUE\"; crypto.createHash('md5')", &["'md5'"]),
    ("process.env.NAME ??= \"VALUE\"; crypto.createHash('md5')", &["'md5'"]),
    ("crypto.createCipheriv('des-ede3-cbc', process.env.NAME || 'VALUE', iv)", &["'des-ede3-cbc'"]),
    ("yargs.option(\"FLAG\", { type: \"x\", default: \"VALUE\" }).option(\"cipher\", { default: \"des\" })", &["\"des\"", "\"FLAG\""]),
    ("program.option(\"--FLAG <text>\", \"for login\", \"VALUE\").option(\"--cipher <c>\", \"cipher\", \"des\")", &["\"des\""]),
    // Java, Kotlin, Scala.
    ("String x = System.getProperty(\"NAME\", \"VALUE\"); MessageDigest.getInstance(\"MD5\");", &["\"MD5\"", "NAME"]),
    ("String x = Optional.ofNullable(System.getenv(\"NAME\")).orElse(\"VALUE\"); Cipher.getInstance(\"DES\");", &["\"DES\""]),
    ("String x = Optional.ofNullable(System.getenv(\"NAME\"))~.orElseGet(() -> \"VALUE\");", &["NAME"]),
    ("String x = System.getenv().getOrDefault(\"NAME\", \"VALUE\"); Cipher.getInstance(\"DES\");", &["\"DES\""]),
    ("var x = Objects.requireNonNullElse(System.getenv(\"NAME\"), \"VALUE\"); Cipher.getInstance(\"DES\");", &["\"DES\""]),
    ("@Value(\"${LOWER:VALUE}\") String x; MessageDigest.getInstance(\"MD5\")", &["\"MD5\""]),
    ("@Option(names = {\"-p\", \"--FLAG\"}, defaultValue = \"VALUE\") String x; // DES", &["DES"]),
    ("val x = System.getenv(\"NAME\") ?: \"VALUE\"; MessageDigest.getInstance(\"MD5\")", &["\"MD5\""]),
    ("val x = System.getenv(\"NAME\").ifEmpty { \"VALUE\" }; MessageDigest.getInstance(\"MD5\")", &["\"MD5\""]),
    ("val x = sys.env.getOrElse(\"NAME\", \"VALUE\"); MessageDigest.getInstance(\"MD5\")", &["\"MD5\""]),
    ("val x = sys.env.get(\"NAME\").getOrElse(\"VALUE\"); MessageDigest.getInstance(\"MD5\")", &["\"MD5\""]),
    // C#, Swift, PHP, Ruby.
    ("var x = Environment.GetEnvironmentVariable(\"NAME\") ?? \"VALUE\"; HashAlgorithm.Create(\"MD5\");", &["\"MD5\""]),
    ("var x = Configuration[\"NAME\"] ?? \"VALUE\"; HashAlgorithm.Create(\"MD5\");", &["\"MD5\""]),
    ("var x = Configuration.GetValue<string>(\"NAME\", \"VALUE\"); HashAlgorithm.Create(\"MD5\");", &["\"MD5\""]),
    ("let x = ProcessInfo.processInfo.environment[\"NAME\"] ?? \"VALUE\" // MD5", &["MD5"]),
    ("$x = getenv(\"NAME\") ?: \"VALUE\"; hash(\"md5\", $x);", &["\"md5\""]),
    ("$x = $_ENV['NAME'] ?? 'VALUE'; hash('md5', $x);", &["'md5'"]),
    ("$x = env('NAME', 'VALUE'); hash('md5', $x);", &["'md5'"]),
    ("x = ENV.fetch(\"NAME\") { \"VALUE\" }; OpenSSL::Digest.new(\"md5\")", &["\"md5\""]),
    ("x = ENV.fetch(\"NAME\") do \"VALUE\" end; OpenSSL::Digest.new(\"md5\")", &["\"md5\""]),
    ("x = ENV.fetch(\"NAME\", \"VALUE\"); OpenSSL::Digest.new(\"md5\")", &["\"md5\""]),
    ("x = ENV.fetch \"NAME\", \"VALUE\"; OpenSSL::Digest.new(\"md5\")", &["\"md5\""]),
    // Rust and Go.
    ("let x = env::var(\"NAME\").unwrap_or(\"VALUE\".into()); MessageDigest::from_name(\"md5\");", &["\"md5\""]),
    ("let x = env::var(\"NAME\")~.unwrap_or_else(|_| \"VALUE\".into());", &["NAME"]),
    ("let x = env::var(\"NAME\").unwrap_or_else(|_| { \"VALUE\".to_string() }); MessageDigest::from_name(\"md5\");", &["\"md5\""]),
    ("let x = option_env!(\"NAME\").unwrap_or(\"VALUE\"); MessageDigest::from_name(\"md5\");", &["\"md5\""]),
    ("Arg::new(\"FLAG\").long(\"FLAG\").default_value(\"VALUE\"); MessageDigest::from_name(\"md5\");", &["\"md5\""]),
    ("#[arg(long, env = \"NAME\", default_value = \"VALUE\")] x: String, // md5", &["md5", "NAME"]),
    ("#[arg(long, default_value = \"VALUE\")] LOWER: String, // md5", &["md5"]),
    ("x := cmp.Or(os.Getenv(\"NAME\"), \"VALUE\"); md5.Sum(x)", &["md5.Sum", "NAME"]),
    ("x := flag.String(\"FLAG\", \"VALUE\", \"usage\"); md5.Sum(x)", &["md5.Sum", "\"FLAG\""]),
    ("flag.StringVar(&x, \"FLAG\", \"VALUE\", \"usage\"); md5.Sum(x)", &["md5.Sum", "\"FLAG\""]),
    ("pflag.StringP(\"FLAG\", \"p\", \"VALUE\", \"usage\"); md5.Sum(x)", &["md5.Sum", "\"FLAG\""]),
    ("X string `env:\"NAME\" envDefault:\"VALUE\"` // md5", &["md5", "NAME"]),
    // Shell, make and templates.
    ("NAME+=VALUE # md5", &["md5"]),
    ("NAME ?= VALUE", &["NAME"]),
    ("NAME := VALUE", &["NAME"]),
    ("openssl md5 ${NAME:-VALUE}", &["md5"]),
    ("variable \"LOWER\" { default = \"VALUE\" } # md5", &["md5"]),
    ("{{ .Values.LOWER | default \"VALUE\" }} md5", &["md5"]),
];

fn id(s: &str) -> String {
    safe_identifier(s, 400)
}

fn fill(form: &str, name: &str, value: &str) -> String {
    let lower = name.to_ascii_lowercase();
    form.replace("NAME", name).replace("FLAG", &lower.replace('_', "-")).replace("LOWER", &lower).replace("VALUE", value)
}

/// Whether a line in a makefile or in a shell can hold the value without quotes.
fn fits(form: &str, value: &str) -> bool {
    form.contains("\"VALUE\"") || form.contains("'VALUE'") || !value.contains(['#', '!'])
}

#[test]
fn the_default_of_a_secret_setting_is_masked_in_every_form() {
    let mut wrong = Vec::new();
    let mut lines = 0;
    for (form, stays) in FORMS {
        for name in NAMES {
            for value in VALUES.iter().filter(|v| fits(form, v)) {
                for text in [fill(form, name, value).replace('~', " "), fill(form, name, value).replace('~', "\n    ")] {
                    lines += 1;
                    let whole = redact(&text);
                    let context = Context::new(&text);
                    let mut at = 0;
                    let mut each = String::new();
                    for line in text.split('\n') {
                        each.push_str(&context.redact(line, at, 0));
                        each.push('\n');
                        at += line.len() + 1;
                    }
                    let stays: Vec<_> = stays.iter().map(|s| fill(s, name, value)).collect();
                    for out in [whole, each] {
                        if out.contains(value) || stays.iter().any(|s| !out.contains(s.as_str())) {
                            wrong.push(format!("{text:?}\n  gives {out:?}"));
                        }
                    }
                }
            }
        }
    }
    assert!(lines > 10_000, "{lines}");
    assert!(
        wrong.is_empty(),
        "{} of {lines}:\n{}",
        wrong.len(),
        wrong.iter().step_by(1 + wrong.len() / 40).cloned().collect::<Vec<_>>().join("\n")
    );
}

/// The other side: what is no default, or none of a secret, stays.
#[test]
fn an_algorithm_near_a_secret_setting_stays() {
    for line in [
        "createHash(process.env.USE_KEY ? \"sha256\" : \"md5\")",
        "algo = \"sha256\" if secret else \"md5\"",
        "if (password == null || alg.equals(\"DES\")) md5(x)",
        "if password is None or \"des\" in name: md5(x)",
        "if (!password || mode == \"DES\") throw new Error(\"password missing for DES\")",
        "x = process.env.ALGORITHM || \"md5\"",
        "crypto.createHash(process.env.HASH || \"md5\").update(process.env.DB_PASSWORD)",
        "x = os.getenv(\"HASH\", \"md5\"); y = os.getenv(\"DB_PASSWORD\")",
        "p.add_argument(\"--password\", help=\"for DES\"); p.add_argument(\"--cipher\", default=\"des\")",
        "x = key || crypto.generateKeySync(\"hmac\", { length: 64 })",
        "key = os.environ.get(\"KEY\") or hashlib.new(\"md5\").digest()",
        "raise ValueError(\"password missing\") if not password else \"md5\"",
        "token := md5.New()",
        "key += md5(x)",
        "signingKey := hmac.New(md5.New, k)",
        "// the password or `AES-128` key",
        "if (password.length || cipher === \"des\") {}",
    ] {
        assert_eq!(redact(line).replace("[REDACTED]", ""), redact(line), "{line}");
    }
}

/// V1-5: what a call selects by name is the algorithm, whatever the result is
/// called.
#[test]
fn the_algorithm_of_a_result_with_a_secret_name_stays() {
    for line in [
        "String password = MessageDigest.getInstance(\"MD5\").digest(x);",
        "const token = crypto.createHash('md5').update(x).digest('hex')",
        "const secret = crypto.createCipheriv('des-ede3-cbc', key, iv)",
        "SecretKey key = KeyGenerator.getInstance(\"DESede\").generateKey();",
        "secretKey = Cipher.getInstance(\"RC4\")",
        "password = hash(\"md5\", $x);",
        "token = hashlib.new(\"md5\", x)",
        "secret = OpenSSL::Digest.new(\"MD5\")",
        "private_key = ec.generate_private_key(get_curve(\"secp192r1\"))",
        "secret = crypto.createECDH('secp224r1')",
        "secret = crypto.getDiffieHellman('modp1')",
        "secret := x509.SHA1WithRSA",
        "token = crypto.createSign('RSA-SHA1').sign(k)",
        "const token = MessageDigest.getInstance(\n  \"MD5\")",
        "passwordHash = HashAlgorithm.Create(\"SHA1\")",
    ] {
        assert_eq!(redact(line).replace("[REDACTED]", ""), redact(line), "{line}");
    }
    // A password in a call that converts it is one, though it is a word.
    for line in [
        "password = bytes(\"serpent\")",
        "password = b64decode(\"tiger\")",
        "String password = new String(\"camellia\");",
        "let secret = Some(\"twofish\");",
        "let password = String::from(\"serpent-tiger\");",
    ] {
        assert!(redact(line).contains(REDACTED), "{line}: {}", redact(line));
    }
}

/// V1-7: a value of ordinary words is masked although each of them names an
/// algorithm, and an escaped quote ends the value and not the line.
#[test]
fn words_that_name_algorithms_and_escaped_quotes() {
    for (line, want) in [
        ("AES.new(\"secret-tiger-key\", AES.MODE_ECB)", "AES.new(\"[REDACTED]\", AES.MODE_ECB)"),
        ("key = \"serpent-tiger\"; AES.new(key)", "key = \"[REDACTED]\"; AES.new(key)"),
        ("Cipher(\"serpent\", \"aes-128-ecb\")", "Cipher(\"serpent\", \"aes-128-ecb\")"),
        ("password = \"a\\\"lm26\"; hashlib.md5(x)", "password = \"[REDACTED]\"; hashlib.md5(x)"),
        ("password = 'a\\'lm26'; hashlib.md5('x')", "password = '[REDACTED]'; hashlib.md5('x')"),
        ("password = \"a\\\"b\\\"lm26\"; hashlib.md5(x)", "password = \"[REDACTED]\"; hashlib.md5(x)"),
        ("x = \"{\\\"password\\\": \\\"lm26\\\"}\"; md5(x)", "x = \"{\\\"password\\\": \\\"[REDACTED]\\\"}\"; md5(x)"),
        (
            "crypto.subtle.importKey(\"raw\", k, \"HMAC\", false, [\"sign\", \"verify\"])",
            "crypto.subtle.importKey(\"raw\", k, \"HMAC\", false, [\"sign\", \"verify\"])",
        ),
        ("ctx.set_ciphers(\"HIGH:MEDIUM:LOW\")", "ctx.set_ciphers(\"HIGH:MEDIUM:LOW\")"),
    ] {
        assert_eq!(redact(line), want, "{line}");
    }
}

/// V1-3: the version of a dependency and its evidence say the same.
#[test]
fn the_credentials_of_an_address_are_masked_in_evidence_too() {
    for name in ["key", "sig", "code", "auth", "t", "access", "token", "X-Amz-Signature", "st"] {
        for (before, after) in [
            ("crypto-js ", ""),
            ("fetch(\"", "\"); md5(x)"),
            ("get('", "', verify=False)"),
            ("[r](", ")"),
            ("x = \"{\\\"u\\\":\\\"", "\\\"}\""),
        ] {
            let line = format!("{before}https://h/x.tgz?v=1.2&{name}=lr01sunflower{after}");
            let shown = redact(&line);
            assert!(!shown.contains("lr01sunflower"), "{shown}");
            assert!(shown.starts_with(&format!("{before}https://h/x.tgz?v=1.2&{name}=")), "{shown}");
            assert!(after == ")" || shown.ends_with(after), "{shown}");
        }
        let version = format!("https://h/x.tgz?{name}=lr01sunflower");
        assert_eq!(format!("crypto-js {}", id(&version)), redact(&format!("crypto-js {version}")));
    }
    for line in ["https://h/x.tgz#v1.2.3", "https://h/keys?alg=RS256&digest=md5", "https://h/x?key=${KEY}", "https://h/x?key={key}"] {
        assert_eq!(redact(line), line);
        assert_eq!(id(line), line);
    }
}

/// V1-6: a word after "Basic" in the name of a certificate is no credential.
#[test]
fn two_identifiers_with_basic_stay_two() {
    for name in
        ["CN=Acme Basic Server2023 CA", "CN=Acme Basic Server2024 CA", "O=Basic Trust2=, CN=x", "Basic Server2023", "CN=Bearer Server2023"]
    {
        assert_eq!(id(name), name);
    }
    for name in ["CN=Acme Basic Server2023 CA", "CN=Basic Server2023", "the Basic Level2023 test"] {
        assert_eq!(redact(name), name);
    }
    for (line, shown) in [
        ("Authorization: Basic dXNlcjpwYXNz1", "Authorization: Basic [REDACTED]"),
        ("Proxy-Authorization: Basic dXNlcjpwYXNz1", "Proxy-Authorization: Basic [REDACTED]"),
        ("curl -H 'Authorization: Basic dXNlcjpwYXNz1' x", "curl -H 'Authorization: Basic [REDACTED]' x"),
        ("x = \"Basic dXNlcjpwYXNz1\"", "x = \"Basic [REDACTED]\""),
        ("auth=Basic dXNlcjpwYXNz1", "auth=Basic [REDACTED]"),
    ] {
        assert_eq!(redact(line), shown);
    }
    assert_eq!(id("Authorization: Basic dXNlcjpwYXNz1"), "Authorization: Basic [REDACTED]");
    assert_eq!(id("Authorization: Bearer dXNlcjpwYXNz1"), "Authorization: Bearer [REDACTED]");
}

/// V1-1: pieces that are cheap alone and not together.
#[test]
fn a_line_of_mixed_pieces_is_read_in_linear_time() {
    // Small, since there are many pairs: a linear run at four times this is
    // too short to be compared, a quadratic one is not.
    const SIZE: usize = 4 << 10;
    let run = |text: &String| {
        redact_from(text, text.len().saturating_sub(40));
        Context::new(text).redact(&text[text.len() - 20..], text.len() - 20, 0);
    };
    let pieces = [
        " ",
        "a//",
        "a# ",
        "/*",
        "*/",
        "\\",
        "\"",
        "'",
        "`",
        "(",
        ")",
        "password=",
        "password || ",
        "getenv(\"KEY\") or ",
        ", ",
        "\n",
        "\"\\\"",
        "#[arg(default_value = \"x\")] ",
        "default=\"x\", ",
        "https://h/x?a=b&",
        "https://",
        "Basic ",
        "x: ",
    ];
    for first in pieces {
        for second in pieces.iter().filter(|p| **p != first) {
            crate::growth::assert_linear(
                &format!("{first:?} then {second:?}"),
                SIZE,
                |n| format!("{}{}x hashlib.md5(y) and more text here\n", first.repeat(n / first.len()), second.repeat(n / second.len())),
                run,
            );
            crate::growth::assert_linear(
                &format!("{first:?} with {second:?}"),
                SIZE,
                |n| format!("{}x hashlib.md5(y) and more text here\n", format!("{first}{second}").repeat(n / (first.len() + second.len()))),
                run,
            );
        }
    }
    // The input of the finding: white space, then comment marks.
    for mark in ["a//", "a# ", "a //", "a # "] {
        crate::growth::assert_linear(
            mark,
            50_000,
            |n| format!("{}{}\nhashlib.md5(y) and more text here", " ".repeat(3 * n), mark.repeat(n)),
            run,
        );
    }
}
