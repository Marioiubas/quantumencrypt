//! Forms that the tenth review found shown, each with its neighbours: what a
//! function with a secret name computes and gives, the options of the commands
//! that the module names, and what is compared or paired with a secret. And what
//! stands in the same places and is no secret.

use super::*;

/// What stands for `%` in a text below. Nothing but its place marks it.
const VALUES: &[&str] = &["tigerlily", "tiger-lily", "Wombat9lily", "hunter2x"];

/// Each text with each of `values`: as one text if it is one line, and each of
/// its lines as the excerpt of a finding there.
pub(super) fn masked_with(values: &[&str], texts: &[&str]) {
    let mut shown = Vec::new();
    for text in texts {
        for value in values {
            let text = text.replace('%', value);
            let mut outs = Vec::new();
            if !text.contains('\n') {
                outs.extend([redact(&text), mask_secrets(&text).into_owned(), redact(&format!("x = md5(\"a\"); {text}"))]);
            }
            let context = Context::new(&text);
            let mut at = 0;
            for line in text.split_inclusive('\n') {
                outs.push(context.redact(line.trim_end(), at, 0));
                at += line.len();
            }
            shown.extend(outs.into_iter().filter(|o| o.contains(value)));
        }
    }
    assert!(shown.is_empty(), "{shown:#?}");
}

pub(super) fn masked(texts: &[&str]) {
    masked_with(VALUES, texts);
}

pub(super) fn stays(texts: &[&str]) {
    let mut changed = Vec::new();
    for text in texts {
        let context = Context::new(text);
        let mut at = 0;
        for line in text.split_inclusive('\n') {
            let out = context.redact(line.trim_end(), at, 0);
            if out != line.trim() {
                changed.push((line, out));
            }
            at += line.len();
        }
    }
    assert!(changed.is_empty(), "{changed:#?}");
}

/// U1A-1, U1A-2, U1B-2 and X1-2: only a literal right after `return` counted.
#[test]
fn what_a_function_with_a_secret_name_computes_is_masked() {
    masked(&[
        r#"byte[] getSecretKey() { return MessageDigest.getInstance("MD5").digest("%".getBytes()); }"#,
        "byte[] getSecretKey() {\n  if (x) {\n    log(y);\n  }\n  return MessageDigest.getInstance(\"MD5\")\n    .digest(\"%\".getBytes());\n}",
        r#"String getPassword(){ return new String("%"); }"#,
        r#"String getPassword() throws A, B { return "%"; }"#,
        r#"fun getPassword(): String { return if (x) "%" else "b" }"#,
        r#"fun getPassword(): String = String("%".toByteArray())"#,
        r#"public byte[] GetSecretKey() { return MD5.HashData(Encoding.UTF8.GetBytes("%")); }"#,
        "public byte[] GetSecretKey()\n{\n  return MD5.HashData(\n    Encoding.UTF8.GetBytes(\"%\"));\n}",
        "public byte[] GetSecretKey() =>\n    MD5.HashData(Encoding.UTF8.GetBytes(\"%\"));",
        "public byte[] SecretKey =>\n    MD5.HashData(Encoding.UTF8.GetBytes(\"%\"));",
        r#"public byte[] SecretKey { get { return MD5.HashData(Encoding.UTF8.GetBytes("%")); } }"#,
        r#"public byte[] SecretKey { get => MD5.HashData(Encoding.UTF8.GetBytes("%")); }"#,
        "public byte[] SecretKey\n{\n  get\n  {\n    return MD5.HashData(Encoding.UTF8.GetBytes(\"%\"));\n  }\n}",
        "public byte[] SecretKey\n{\n  get => MD5.HashData(Encoding.UTF8.GetBytes(\"%\"));\n}",
        r#"public string Password { get { return "%"; } } object h = MD5.Create();"#,
        r#"public string Password { get => "%"; } object h = MD5.Create();"#,
        r#"function getSecretKey() { return crypto.createHash("md5").update("%").digest(); }"#,
        "function getSecretKey() {\n  return crypto\n    .createHash(\"md5\")\n    .update(\"%\")\n    .digest();\n}",
        r#"const getSecretKey = () => crypto.createHash("md5").update("%").digest();"#,
        "const getSecretKey = async (a) => {\n  return crypto.createHash(\"md5\").update(\"%\").digest();\n};",
        r#"const getApiKey = () => (process.env.X ? "%" : "b"); crypto.createHash("md5")"#,
        r#"const getPassword = function() { return '%' }; crypto.createHash("md5")"#,
        r#"const getPassword = async function named(a) { return '%' }"#,
        r#"x = { getPassword: function() { return "%"; } }; crypto.createHash("md5");"#,
        r#"function getPassword() { return ('%') } crypto.createHash("md5")"#,
        r#"func getPassword() (string, error) { return "%", nil }; var h = md5.New()"#,
        "func getPassword() (\n  string, error) {\n  return \"%\", nil\n}",
        r#"func (s *S) secretKey(c Context) (h [16]byte, err error) { return md5.Sum([]byte("%")), nil }"#,
        r#"func secretKey() [16]byte { return md5.Sum([]byte("%")) }"#,
        r#"func apiKey() []byte { return []byte("%") }; var h = md5.New()"#,
        r#"fn secret_key() -> Vec<u8> { Md5::digest(b"%").to_vec() }"#,
        r#"fn secret_key() -> Vec<u8> { return Md5::digest(b"%").to_vec(); }"#,
        "fn secret_key() -> Result<Vec<u8>, E> {\n    let salt = 5;\n    // it's \"a\"\n    Ok(Md5::digest(b\"%\").to_vec())\n}",
        r#"fn get_password() -> Result<String, E> { Ok("%".into()) } fn h() { Md5::new(); }"#,
        r#"fn get_password() -> Option<(String, u8)> { Some(("%".into(), 1)) }"#,
        r#"function getApiKey (a) { return md5("%"); }"#,
        "class A {\n  function getApiKey ()\n  { return md5(\"%\"); }\n}",
        "public byte[] SecretKey\n{ get { return MD5.HashData(Encoding.UTF8.GetBytes(\"%\")); } }",
    ]);
    stays(&[
        // The name is that of what is asked, not of the function.
        r#"if (getPassword().isEmpty()) { return "tigerlily"; }"#,
        r#"if getPassword().isEmpty() { return "tigerlily" }"#,
        r#"if (x == getPassword()) { return "tigerlily"; }"#,
        r#"if (a, getPassword(), b) { return "tigerlily"; }"#,
        r#"foo(getPassword(), function() { return "tigerlily"; })"#,
        "x = getPassword()\nif (ready) { return \"tigerlily\"; }",
        r#"class Password { string Name { get { return "tigerlily"; } } }"#,
        r#"class Password { get name() { return "tigerlily"; } }"#,
        // Neither an algorithm, a setting nor a message is the secret.
        r#"byte[] getSecretKey() { return MessageDigest.getInstance("MD5").digest(x); }"#,
        r#"String getPassword() { return props.getProperty("db.password"); }"#,
        r#"String getPassword() { log.info("reading the file"); throw new IllegalStateException("tigerlily"); }"#,
        r#"func getPassword() (string, error) { return "", errors.New("no tigerlily") }"#,
        r#"fn get_password() -> Result<String, E> { std::env::var("DB_PASSWORD") }"#,
        r#"fn get_password() -> Result<String, E> { let kind = "tigerlily"; Ok(kind) }"#,
        "fn secret_key() -> Key {\n    let a = b;\n    // the \"tigerlily\" of `this`\n    if a {\n        self.key\n    } else {\n        a\n    }\n}",
    ]);
}

/// X1-1, U1A-3 and U1B-1: options were read only as `-u x`.
#[test]
fn every_form_of_an_option_of_the_named_commands_is_masked() {
    masked(&[
        r#"os.system("curl -su admin:% https://h")"#,
        r#"os.system("curl -sSfu a:% https://h")"#,
        r#"os.system("curl -uadmin:% h")"#,
        r#"os.system("curl -suadmin:% h")"#,
        r#"os.system("curl --user=a:% h")"#,
        r#"os.system("curl --proxy-user=a:% h")"#,
        r#"os.system("curl --user='a:%' h")"#,
        r#"os.system("curl -u a:'%' h")"#,
        r#"os.system("curl -H 'X-Api-Key: %' https://h")"#,
        r#"os.system("curl --header='X-Api-Key: %' https://h")"#,
        r#"os.system("curl -sH 'Authorization: Bearer %' https://h")"#,
        r#"os.system("curl -H'X-Auth-Token: %' https://h")"#,
        r#"subprocess.run(["curl", "-H", "X-Api-Key: %"])"#,
        r#"subprocess.run(["curl", "-su", "a:%"])"#,
        r#"subprocess.run(["curl", "-ua:%"])"#,
        r#"subprocess.run(["curl", "--user=a:%"])"#,
        r#"Cmd::new("curl").arg("-su").arg("a:%");"#,
        "subprocess.run([\"curl\",\n  \"-su\",\n  \"a:%\"])",
        "x = C(\"curl\")\n  .arg(\"--header\")\n  .arg(\"X-Api-Key: %\");",
        r#"os.system("sshpass -p% ssh h")"#,
        r#"os.system("sshpass -v -p'%' ssh h")"#,
        r#"subprocess.run(["sshpass", "-p%", "ssh"])"#,
        r#"os.system("/usr/bin/mysql -p% d")"#,
        r#"os.system('mysql -u root -p"%" d')"#,
        r#"subprocess.run(["/usr/bin/mysqldump", "-p%", "d"])"#,
        r#"os.system("mysqladmin -u root password %")"#,
        r#"os.system("mysqladmin -u root password '%'")"#,
        r#"os.system("openssl passwd %")"#,
        r#"os.system("openssl passwd -1 -salt xy %")"#,
        r#"os.system("openssl passwd -6 '%' b")"#,
        r#"subprocess.run(["openssl", "passwd", "-1", "%"])"#,
        r#"os.system("openssl enc -des3 -k% -in a")"#,
        r#"os.system("openssl enc -des3 -k=% -in a")"#,
        r#"os.system("openssl enc -des3 -pass=pass:% -in a")"#,
        r#"os.system("openssl dgst -md5 -hmac=% a")"#,
        r"openssl enc -des3 -k tiger\ % -in a",
    ]);
    stays(&[
        r#"os.system("docker run -u 1000:1000 image")"#,
        r#"os.system("curl -sk https://h -o out:tigerlily")"#,
        r#"os.system("curl -ou:tigerlily h")"#,
        r#"os.system("curl -H 'Accept: tigerlily' h")"#,
        r#"os.system("curl -H 'Authorization: $TOKEN' h")"#,
        r#"os.system("gcc -L/usr/lib/mysql -pthread x.c")"#,
        r#"os.system("sshpass -e ssh -p22 h")"#,
        r#"os.system("openssl passwd -1 -in tigerlily")"#,
        r#"os.system("openssl req -keyout tigerlily -kdf argon")"#,
        r#"os.system("openssl passwd -1 $1", shell=True, name="tigerlily")"#,
        r#"os.system("mysqladmin status tigerlily")"#,
        r#"os.system("mysqladmin -u root password %s" % x)"#,
    ]);
}

/// X1-5: a comment between the lines of a command hid the option before it, and
/// a word in quotes in a comment was taken for what a name is compared with.
#[test]
fn a_comment_between_the_lines_ends_nothing() {
    masked(&[
        "r([\"openssl\", \"enc\",\n  # the key\n  \"-k\",\n  \"%\", hashlib.md5(x)])",
        "r([\"openssl\", \"enc\",\n  \"-k\",\n  # it's the key\n  \"%\", hashlib.md5(x)])",
        "r([\"openssl\", \"enc\",\n  \"-k\", # the key\n  \"%\", hashlib.md5(x)])",
        "r([\"openssl\", // the tool\n  \"enc\",\n  \"-k\",\n  // the key\n  /* a */\n  \"%\", md5(x)])",
        "r([\"gpg\",\n  \"--passphrase\",\n  # the key\n  \"%\"])",
        "x = C(\"openssl\")\n  .arg(\"enc\")\n  // the key\n  .arg(\"-k\")\n  .arg(\"%\");",
        "# openssl enc -des3 \\\n#   -k % \\\n#   -in a",
        "f(password ==\n # it's \"a\"\n \"%\", c)",
    ]);
    stays(&[
        "openssl(x)\n# the key\nsort(\"-k\", \"tigerlily\")",
        "# openssl req -passout stdin -batch \\\n# -x509 -keyout a.key \\\n# -out tigerlily",
    ]);
}

/// X1-3.
#[test]
fn what_a_test_or_a_table_puts_beside_a_secret_name_is_masked() {
    masked(&[
        r#"assert_eq!(password, "%"); Md5::new();"#,
        r#"assert_eq!("%", password); Md5::new();"#,
        r#"assert_ne!(cfg.password(), "%", "same"); Md5::new();"#,
        r#"assert_eq!(url.password(), Some("%"));"#,
        r#"assert!(matches!(password, "%")); Md5::new();"#,
        r#"if r.FormValue("password") == "%" { md5.New() }"#,
        r#"if "%" == params[:password] then Digest::MD5.new end"#,
        r#"if params[:password] == "%" then Digest::MD5.new end"#,
        r#"password in ("%",) and hashlib.md5(x)"#,
        r#"if password not in ["b", "%"]: hashlib.md5(x)"#,
        r#"snprintf(password, n, "%"); MD5_Init(&c);"#,
        r#"expect(password).toBe("%"); crypto.createHash("md5")"#,
        r#"expect(user.password).to.equal("%"); crypto.createHash("md5")"#,
        r#"assertThat(password).isEqualTo("%"); MessageDigest.getInstance("MD5");"#,
        r#"new Dictionary<string,string> { { "password", "%" } }; MD5.Create();"#,
        r#"HashMap::from([("password", "%")]); Md5::new();"#,
        r#"new Map([["password", "%"]]); crypto.createHash("md5")"#,
        r#"m := [][2]string{{"password", "%"}}; md5.New()"#,
    ]);
    stays(&[
        r#"assert_eq!(kind(x), "tigerlily"); Md5::new();"#,
        r#"assert_eq!(tokens.to_string(), "tigerlily");"#,
        r#"assert_eq!(password, x, "tigerlily");"#,
        r#"for password in ("tigerlily", "b"): hashlib.md5(x)"#,
        r#"for token in ("tigerlily", "b"): hashlib.md5(x)"#,
        r#"snprintf(buf, n, "tigerlily", password);"#,
        r#"expect(name).toBe("tigerlily"); crypto.createHash("md5")"#,
        r#"filter_parameters = ["password", "token"]"#,
        r#"[["password", "string"], ["name", "tigerlily"]]"#,
        r#"for file in ["/etc/passwd", "/dev/null"]:"#,
        r#"assert d.getlist("cookie") == ["foo", "bar"]"#,
        "x({ a: firstToken, f: y =>\n  y.insert(o, \"tigerlily\") })",
    ]);
}

/// X1-4 and the doubled quotation mark of U1B-1.
#[test]
fn a_password_in_a_statement_or_a_connection_string_is_masked() {
    masked(&[
        r#"c = "Driver=x;UID=sa;PWD={%};"; hashlib.md5(x)"#,
        r#"c = "Driver=x;PWD={%}"; hashlib.md5(x)"#,
        r#"q("SET PASSWORD FOR 'a'@'h' = '%'")"#,
        r#"q("SET PASSWORD FOR 'a'@'h' = PASSWORD('%')")"#,
        r#"q("CREATE USER a IDENTIFIED BY 'tiger''%'")"#,
    ]);
    masked_with(
        &["tigerlily", "Wombat9lily", "hunter2x"],
        &[
            r#"q("CREATE USER a IDENTIFIED BY %")"#,
            r#"q("alter user a identified by % replace b")"#,
            r#"q("GRANT x TO a IDENTIFIED BY %")"#,
        ],
    );
    stays(&[
        r#"c = f"UID=sa;PWD={db_password};""#,
        "uint8_t kSeed[SEED_LEN] = {0};",
        "the user should know that it is identified by the parent",
        r#"q("CREATE USER a IDENTIFIED BY PASSWORD ?")"#,
        r#"q("SET PASSWORD FOR 'a'@'h' = ?"); f("tigerlily")"#,
    ]);
}

/// White space of several bytes, which C# and JavaScript allow between any two
/// words, was read as part of a word.
#[test]
fn white_space_of_several_bytes_is_white_space() {
    for text in [
        r#"function~getApiKey()~{~return~"%";~}"#,
        r#"const getApiKey~=~()~=>~md5("%");"#,
        r#"string~GetPassword()~=>~"%";"#,
        r#"string~Password~{~get~{~return~"%";~}~}"#,
        r#"string~Password~{~get~=>~"%";~}"#,
        "string Password~\n{~\n~get~\n~{~\n~return~\"%\";\n}\n}",
        r#"new Map([["password"~,~"%"]])"#,
        r#"if (password~===~"%") {}"#,
        r#"f(["openssl",~"enc",~"-k",~"%"])"#,
        "f([\"openssl\",~\n~\"-k\",~\n~\"%\"])",
        r#"os.system("curl~-u~a:%~h")"#,
    ] {
        for space in ['\u{a0}', '\u{3000}', '\u{85}', '\u{2003}'] {
            masked(&[&text.replace('~', &space.to_string())]);
        }
    }
    let text = "a\u{3000}=\u{a0}f(\"b\u{3000}c\");\u{3000}password\u{3000}\u{3000}";
    assert_eq!(mask_secrets(text), text);
}

/// Each new construct, repeated alone and in turns with others.
#[test]
fn the_new_forms_are_read_in_linear_time() {
    let pieces = [
        "getPassword() (",
        "getPassword() (a, [",
        "getPassword() ->",
        "getPassword = function(",
        "return ",
        "Password { get {",
        "Password{",
        "get =>\n",
        "password in (",
        "expect(password).toBe(",
        "assert_eq!(password, ",
        "(\"password\",\"x\")",
        "(\"password\", ",
        "snprintf(password,",
        "curl -su",
        "curl -u a:'",
        "curl -H 'token: ",
        "openssl passwd ",
        "openssl \"passwd\" ",
        "\"openssl\",\"passwd\",\"a\",",
        "sshpass -p",
        "mysqladmin password ",
        "/bin/mysql -p\"",
        "set password for ",
        "create user a identified by ",
        "identified by ''''",
        "PWD={",
        "\\ ",
        "\u{e9}",
        "\u{3000}",
        "\n",
        "# \"-k\",\n",
        "\"openssl\", // a\n",
        "\"-k\", # a\n",
    ];
    let run = |text: &String| {
        std::hint::black_box(mask_secrets(text));
        let context = Context::new(text);
        for i in 0..16 {
            let at = boundary(text, i * (text.len() / 16));
            std::hint::black_box(context.redact(&text[at..], at, 0));
        }
    };
    for (i, first) in pieces.iter().enumerate() {
        // Every other piece with a few, and not each with all: it is about 200.
        for second in ["", ")", "\"", " {", pieces[(i + 7) % pieces.len()], pieces[(i + 16) % pieces.len()]] {
            let unit = format!("{first}{second}");
            crate::growth::assert_linear(&format!("{unit:?}"), 16 << 10, |n| unit.repeat(n / unit.len()), run);
        }
    }
}
