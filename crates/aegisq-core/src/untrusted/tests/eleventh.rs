//! Lines made from parts: a host language with its way to write a quotation mark
//! in a literal, a command or a name that marks a secret, the blank between the
//! words, and the shape of the secret. And what stands in the same places and is
//! no secret.

use super::tenth::{masked, masked_with, stays};
use super::*;

/// The shapes of a value: words, a number, symbols of a shell, and what a word
/// of a shell or a list could end at. Every value is made up.
const SHAPES: &[&str] = &["tigerlily", "tiger-lily", "20240101", "Wombat9!lily", "tiger/lily+x=", "@tiger.lily", "{tiger}lily"];

/// A literal of a language around a command: its start, its end, and what a `"`
/// and a `'` are in it.
const HOSTS: &[(&str, &str, &str, &str)] = &[
    ("", " # md5", "\"", "'"),
    ("os.system(\"", "\"); hashlib.md5(x)", "\\\"", "'"),
    ("os.system('", "'); hashlib.md5(x)", "\"", "\\'"),
    ("x := exec(`", "`); md5.Sum(x)", "\"", "'"),
    ("sh(r#\"", "\"#); Md5::digest(x)", "\"", "'"),
    ("Process.Start(@\"", "\"); MD5.Create();", "\"\"", "'"),
    ("Shell('", "') ; MD5", "\"", "''"),
    ("Invoke-Expression \"", "\"; $md5", "`\"", "'"),
    ("{\"alg\": \"md5\", \"run\": \"", "\"}", "\\\"", "'"),
    ("{\"alg\": \"md5\", \"run\": \"", "\"}", "\\u0022", "\\u0027"),
    ("<exec alg=\"md5\" run=\"", "\"/>", "&quot;", "&apos;"),
    ("<exec alg='md5' run='", "'/>", "&#34;", "&#39;"),
    ("os.system(\"bash -c \\\"", "\\\"\"); hashlib.md5(x)", "\\\\\\\"", "'"),
    ("x = \"{\\\"run\\\": \\\"bash -c \\\\\\\"", "\\\\\\\"\\\"}\"; md5(x)", "\\\\\\\\\\\\\\\"", "'"),
    ("\"bash \" + \"", "\" + md5(x)", "\\\"", "'"),
];

/// Commands with a word that is a secret at `%`.
const COMMANDS: &[&str] = &[
    "openssl enc -des3 -k % -in a",
    "openssl enc --k % -in a",
    "openssl enc -des3 -k% -in a",
    "openssl dgst -hmac % f",
    "openssl kdf -kdfopt key:% HKDF",
    "openssl enc -pass pass:% -in a",
    "openssl passwd -1 -salt ab %",
    "$OPENSSL enc -k % -in a",
    "curl -u bob:% h",
    "curl -su bob:% h",
    "curl --user=bob:% h",
    "curl -u :% h",
    "curl -u $USER:% h",
    "curl -u ${USER}:% h",
    "curl -u $(id -un):% h",
    "curl -u %USER%:% h",
    "curl --oauth2-bearer % h",
    "curl -E c.pem:% h",
    "mysql -uroot -p% db",
    "mysql -NBp% db",
    "mysqladmin -u root password %",
    "sshpass -p % ssh h",
    "sshpass -vp% ssh h",
    "tool --password % -v",
    "tool --password=% -v",
    "MYSQL_PWD=% mysql",
];

#[test]
fn the_secret_of_a_command_is_masked_in_every_literal() {
    let (mut lines, mut shown) = (0, Vec::new());
    for (open, close, double, single) in HOSTS {
        for command in COMMANDS {
            let (before, after) = command.rsplit_once('%').unwrap_or_default();
            for value in SHAPES {
                for quote in ["", "\"", "'"] {
                    // Not a word of a shell, and digits alone are a port there.
                    let port = command.contains("sshpass") && !command.contains("-p ") && value.starts_with('2');
                    if quote.is_empty() && value.contains('!') || port && !command.starts_with("sshpass -v") {
                        continue;
                    }
                    let command = format!("{before}{quote}{value}{quote}{after}").replace('"', "\u{1}").replace('\'', "\u{2}");
                    let command = command.replace('\u{1}', double).replace('\u{2}', single);
                    let line = format!("{open}{command}{close}");
                    lines += 1;
                    if mask_secrets(&line).contains(value) || redact(&line).contains(value) {
                        shown.push(line);
                    }
                }
            }
        }
    }
    assert!(lines > 7000, "{lines}");
    assert!(shown.is_empty(), "{} of {lines}: {:#?}", shown.len(), &shown[..shown.len().min(20)]);
}

#[test]
fn a_literal_in_parts_and_a_word_in_parts_are_read_to_their_end() {
    masked(&[
        r#"x = "openssl enc -k " + "%" + " -in a""#,
        r#"x = "openssl enc -k " . "%""#,
        r#"x = "curl -u " + user + ":% h""#,
        r#"x = ["mysql", "-p%, two"]"#,
        "openssl enc -k a'%'",
        "openssl passwd \\ %",
        "openssl enc -k a,%",
        "openssl enc -k $'%'",
        "openssl enc -k ${K:-%}",
        "curl -u bob:a,% h",
        "curl -u bob:a\"%\" h",
        "curl '-u' 'bob:%' h",
        "curl -b \"session=%\" h",
        "curl -H \"X-Auth-Token: % b\" h",
        "tool --password a,%",
        "openssl enc -des3 -k \\\n  % \\\n  -in a",
        "curl \\\n  -u \\\n  bob:% h",
        "gpg \\\n  --passphrase \\\n  %",
    ]);
}

#[test]
fn a_user_of_curl_that_is_a_variable_stays_with_its_password() {
    stays(&[
        "docker run -u 1000:1000 x; curl -s h | openssl md5",
        "curl -u $USER:$PASS h | openssl md5",
        "curl -u \"${USER}:${PASS}\" h | openssl md5",
        "curl -u $(id -u):$(id -g) h | openssl md5",
        "curl -u %USER%:%PASS% h | openssl md5",
        "f\"curl -u {user}:{password} h | openssl md5\"",
        "cmd = \"openssl enc -k \" + key + \" -md md5\"",
        "cmd = \"openssl enc -aes-256-cbc -k $KEY -md md5\"",
        "EXPECT_TRUE(OPENSSL_gmtime_adj(&copy, 0, -kValidTimeRange));",
    ]);
}

/// Every blank that ends no line, wherever a rule looks for one.
#[test]
fn any_blank_between_two_words_is_a_space() {
    let forms = [
        "char^password[]^=^\"%\";",
        "char^password[]^=^{^\"%\"^};",
        "char^*passwords[2]^=^{^\"a\",^\"%\"^};",
        "var^password^string^=^\"%\"",
        "let^password:^&str^=^\"%\";",
        "password:^string^=^'%'",
        "byte[]^secret^=^\"%\".getBytes();",
        "proxy_set_header^X-Api-Key^%;",
        "CREATE USER a^IDENTIFIED^BY^'%';",
        "openssl^enc^-k^%^-in^a",
        "curl^-u^bob:%^h",
        "sshpass^-p^%^ssh",
        "tool^--password^%",
        "FROM a\nENV^DB_PASSWORD^%",
        "<property^name=\"password\">%</property>",
        ".withPassword(^\"%\"^)",
    ];
    for blank in [" ", "\t", "  ", "\t\t", " \t ", "\u{b}", "\u{c}", "\u{a0}", "\u{3000}"] {
        let lines: Vec<String> = forms.iter().map(|f| f.replace('^', blank)).collect();
        masked(&lines.iter().map(String::as_str).collect::<Vec<_>>());
    }
}

#[test]
fn an_invisible_character_on_an_earlier_line_hides_nothing() {
    masked(&["pass\u{200b}word =\n  \"%\"; md5(x)", "x = \"\u{200b}\"; password\t=\n  \"%\"; md5(x)", "open\u{200b}ssl enc -k \\\n  %"]);
}

#[test]
fn what_a_call_sets_is_masked() {
    masked(&[
        r#"b.withPassword("%").build(MessageDigest.getInstance("MD5"))"#,
        r#"b.WithPassword("%")"#,
        r#"b.with_password("%")"#,
        r#"b.withToken("%")"#,
        r#"b.withAccessToken("%")"#,
        r#"b.withSecret("%")"#,
        r#"b.withClientSecret("%")"#,
        r#"b.withApiKey("%")"#,
        r#"option.WithAPIKey("%")"#,
        r#"b.withPassphrase('%')"#,
        r#"b.withPin("%")"#,
        r#"b.withSeed("%")"#,
        r#"b.withCredentials("bob", "%")"#,
        r#"b.usingToken("%")"#,
        r#"b.withSigningKey("%")"#,
        r#"b.setAccessKey("%")"#,
        r#"a.loginWithToken("%")"#,
        r#"a.connectWithPassword("%")"#,
        r#"[[A alloc] initWithPassword:@"%"]"#,
        r#"login(withPassword: "%")"#,
        r#"signInWithEmailAndPassword(auth, "a", "%")"#,
        r#"password.append("%")"#,
        r#"password.push_str("%")"#,
        r#"login({ withPassword: "%" })"#,
    ]);
    stays(&[
        "let suite = \"TLS_RSA_WITH_SEED_CBC_SHA\";",
        "TLS_PSK_WITH_AES_128_CBC_SHA => \"TLS_PSK_WITH_AES_128_CBC_SHA\",",
        "pub const FVE_E_NO_TPM_WITH_PASSPHRASE: HRESULT = -2144272212i32;",
        "MovedAttribute(\"HTTPPasswordMgrWithDefaultRealm\", \"urllib2\", \"urllib.request\")",
        "command_with_no_credentials = \"git fetch\"",
        "type SignInWithPasswordCredentials = { alg: 'ES256' | 'Google', provider: 'google' }",
        "this.#withCredentials = init?.withCredentials ?? false",
        "return applyTokens(tokenize(text, 'md5', 'pandoc'))",
        "b.withSignatureAlgorithm(\"MD5withRSA\")",
        "b.withPasswordHash(\"md5\")",
    ]);
}

#[test]
fn a_password_at_a_known_place_of_a_call_is_masked() {
    masked(&[
        r#"requests.get(u, auth=("bob", "%")); hashlib.md5(x)"#,
        r#"HTTPBasicAuth("bob", "%")"#,
        r#"new NetworkCredential("bob", "%")"#,
        r#"DriverManager.getConnection(u, "root", "%")"#,
        r#"new PDO($d, "root", "%")"#,
        r#"mysqli_connect('h', 'u', '%')"#,
        "mysqli_connect(\n  'h',\n  'u',\n  '%',\n  md5($x));",
        r#"smtp.login("bob", "%")"#,
        r#"req.SetBasicAuth("bob", "%")"#,
    ]);
    stays(&["smtp.login(\"bob\", x, \"md5\")", "mysqli_connect('db.internal', 'root', $x, 'md5')"]);
}

#[test]
fn other_forms_with_a_secret_name_are_read() {
    masked(&[
        r#"char password[] = {"%"};"#,
        "char *passwords[] =\n{\n  \"admin\",\n  \"%\"\n};",
        r#"{"password", /* a */ "%", EVP_md5()}"#,
        "{\"password\", // a\n  \"%\"}",
        "foo({ password:\n\n  \"%\", h: md5(\"a\") })",
        r#"function getPasswordAsync() { return crypto.createHash("md5").update("%").digest(); }"#,
        r#"const getPassword = x => crypto.createHash("md5").update("%")"#,
        r#"const getPassword = ({ a }) => md5("%")"#,
        r#"const getPassword = (a = {}) => md5("%")"#,
        r#"in_array($password, ["%"])"#,
        r#"EXPECT_STREQ("%", password);"#,
        r#"expect(password).toMatch("%")"#,
        r#"when(cfg.getPassword()).thenReturn("%")"#,
        r#"memcpy(aes_key, "%", 9);"#,
        "FROM a\nENV DB_PASSWORD %",
        "md5 a\nsetenv DB_PASSWORD %",
        r#"<entry key="password">%</entry>"#,
        "<password><![CDATA[%]]></password>",
        r#"ConvertTo-SecureString "%" -AsPlainText -Force"#,
        "CONNECT TO a IDENTIFIED BY % USING 'y'",
        "tool --password %\\ strcmp(",
    ]);
    let braces = ["P@ss.w0rd1", "P@ss(w0rd1", "tiger}}lily", "tiger[1]lily", "tiger{lily"];
    masked_with(&braces, &[r#"c = "Driver={x};UID=sa;PWD={%};DES""#, r#"c = "UID=sa; PWD = {%};DES""#]);
    stays(&[
        "f\"UID=sa;PWD={password};DES\"",
        "f\"UID=sa;PWD={cfg.pin};DES\"",
        "f\"UID=sa;PWD={read(x)};DES\"",
        "rust!(out, \"type Token = {t};\", t = x);",
        "uint8_t kSeed[SEED_LEN] = {0};",
        "x.credentials[i] = { ...c, type: c.type || 'public-key', h: 'md5' };",
        "<property name=\"key\">value</property>",
    ]);
}

/// One `=` at the end of a value is padding, and not the start of another one.
#[test]
fn a_value_that_ends_in_padding_is_masked() {
    masked(&["password: %=", "password:\t%=", "x = \"password: %=\"", "password: str=\"%\"", "password: &str =\n  \"%\";"]);
    stays(&["def f(password: str=\"\", h: str=\"md5\")", "a = { password: String= \"\", h: \"md5\" }"]);
}

/// The name of a hash says how a password is kept.
#[test]
fn the_algorithm_beside_the_name_of_a_hash_stays() {
    stays(&[
        "assert_eq!(password_hash, \"md5\");",
        "{ \"password_hash\", \"md5\" }",
        "matches!(password_hash, \"md5\" | \"sha1\")",
        "password_hash = \"md5\"",
    ]);
    masked(&[r#"assert_eq!(password_hash, "%");"#, r#"{ "password_hash", "%" }"#]);
}

/// What the comment of the module says is not read. A form that is read one day
/// comes off that list.
#[test]
fn the_forms_that_the_comment_names_as_shown_are() {
    let forms = [
        "match password { \"%\" => 1 }",
        "switch (password) { case \"%\": x; }",
        "[\"%\"].includes(password)",
        "Set.of(\"%\").contains(password)",
        "expect(password).to eq \"%\"",
        "assert_equal \"%\", password",
        "password << \"%\"",
        "val password by lazy { \"%\" }",
        "password = lambda: \"%\"",
        "func getPassword() []byte { h := md5.Sum([]byte(\"%\")); return h[:] }",
        "char signing_key[] = {\"%\"};",
        "withKey(\"%\")",
        "loginWithToken = \"%\"",
        "{\"password\", \"%\", \"b\"}",
        "HMAC (md, \"%\")",
        "\"password\"to\"%\"",
        "my $password = q{%};",
        "#define PASSWORD %",
        "- name: DB_PASSWORD\n  value: %",
        "password: >-\n  %",
        "<add value=\"%\" key=\"Password\"/>",
        "INSERT INTO users (password) VALUES ('%')",
        "function getSecretKeySpec() { return md5(\"%\"); }",
        "# password:\n#\n# %",
        "zip -P % a",
        "define('AUTH_SALT', '%')",
        "connect(\"bob\", \"%\")",
    ];
    let hidden: Vec<_> = forms.iter().map(|f| f.replace('%', "tiger-lily")).filter(|f| !mask_secrets(f).contains("tiger-lily")).collect();
    assert!(hidden.is_empty(), "{hidden:#?}");
    masked(&["wget --http-passwd %"]);
}

/// A text of many marks that open something takes time in proportion to its size.
#[test]
fn literals_in_literals_are_read_in_linear_time() {
    let run = |s: &String| {
        std::hint::black_box(mask_secrets(s));
    };
    for unit in [
        "openssl enc -k \\\"a\\\" ",
        "\\\\\\\"",
        "\"\"",
        "\"\"x\"\" ",
        "`\"",
        "&quot;",
        "\" + \"",
        "\" + x + \"",
        "curl -u ${",
        "curl -u \"a\":",
        "curl a'b'a\"c\"",
        "password[] = {\"a\", ",
        "\t",
        ";PWD={a}}",
        "openssl passwd 'a'\"b\"",
        "\"password\", /* a */",
        "mysqli_connect(\"a\", ",
        "PASSWORD=a,",
    ] {
        // Long enough that a busy machine slows both sizes alike.
        crate::growth::assert_linear(&format!("{unit:?}"), 64 << 10, |n| unit.repeat(n / unit.len()), run);
    }
}
