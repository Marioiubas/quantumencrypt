//! What the AI review of `6edadcd` (2026-12-27) found: values that an earlier
//! version hid and a fix showed again. Every value is made up.

use super::tenth::{masked, masked_with, stays};
use super::*;

/// MA-1, MA-2: `-p…` after `mysql` is a password or the option of another
/// command, whose value is the next word.
#[test]
fn an_option_after_mysql_is_read_in_both_ways() {
    masked(&[
        "cd /tmp;mysql -u root db; tool -passphrase % md5",
        "mysql -u root db; tool -password % md5",
        "X=$(mysql -N -e \"select 1\"); java -jar x.jar -password % md5",
        "./mysql_dump.sh && signtool sign -password % md5.exe",
        "C:\\bin\\mysql -u root db & tool -password % md5",
        "mysql -px; openssl s_client -srppass % md5",
        "mysql x; sudo openssl s_client -srppass % md5",
        "mysql x; /usr/bin/openssl s_client -pkeyopt key:% md5",
    ]);
    masked_with(
        &["tigerlily", "tiger-lily"],
        &[
            "true;mysqladmin status; sudo openssl s_client -psk % md5",
            "mysql -u root; openssl version; $DB -p% md5",
            "mysql -e \"select 1\"; openssl version; docker exec db /opt/mysql -p% md5",
            "mysql -u a -h b; openssl rand 4; $DB -p% md5",
            "echo mysql; openssl x |./mysql -p% md5",
            "mysql -u root ; openssl md5 ; -p%",
            "mysql -p% db; openssl md5 x",
        ],
    );
    stays(&[
        "./mysql_dump.sh; sudo openssl s_client -cipher DES-CBC3-SHA",
        "mysql x; openssl s_client -ciphersuites TLS_AES_128_GCM_SHA256",
    ]);
}

/// MX-1, MB-1, MA-5: the word before a call can be the value, and so can the
/// literal in the call.
#[test]
fn a_word_before_a_call_and_its_literal_are_both_hidden() {
    masked(&[
        "let signing_key: &[u8] = match base64::decode(\"%\") { Ok(v) => v }; Md5::new();",
        "password: Optional[str] = yield from self.vault.decode(\"%\", hashlib.md5)",
        "static unsigned char hmac_key[16] = PROGMEM xor_str(\"%\", MD5(d, n, out));",
        "std::string password = co_await vault.get(\"%\", MD5(d, n, out));",
        "  password => md5_hex encode_utf8(\"%\"),",
        "  password => Digest::SHA1.hexdigest String(\"%\"),",
        "$a = [password => new Digest md5(\"%\")];",
        "password => scalar reverse(\"%\"); md5",
        "$user->update(password => crypt lc(\"%\"), $salt); md5",
        "my $secret = pack H2 join(\"%\"); md5",
        "password = Base64.decode64 fetch(\"%\"); md5",
    ]);
}

/// MA-3, MB-2, MX-3, MA-4, MX-2: what stands before a `=` is a type or the start
/// of the value.
#[test]
fn a_value_is_hidden_on_both_sides_of_an_equals_sign() {
    masked_with(
        &["tigerlily9", "tiger-lily"],
        &[
            "authorization: header=Bearer % md5",
            "proxy_authorization: auth=Basic % md5",
            "password: Option<String>=% md5",
            "fn f(password: Option<String>=%) { let x = Md5::new(); }",
            "h = hashlib.md5(x)  # password: List[str]=%",
            "password: list[str]=% md5",
            "password: Vec<u8>=% md5",
            "# pin: [u8; 9]=% md5",
            "SECRETS: char *=% md5",
            "\"password\": Option<String>=\"%\" md5",
        ],
    );
    masked(&[
        "\"PASSWORD\": value=\"%\" md5",
        "{\"password\": default=\"%\"} md5",
        "'PASSWORD': value='%' md5",
        "log(\"it's password: Token='%'\") md5",
        "\"it's pwd:auth='%' y\" md5",
        "const h = ({ \"secret\": s=\"%\" }) => crypto.createHash('md5')",
    ]);
    for text in [
        "password: value=correct horse battery staple",
        "secret: password=correct horse battery",
        "passphrase: horse=correct battery staple",
    ] {
        let shown = redact(text);
        assert!(["correct", "battery", "staple"].iter().all(|w| !shown.contains(w)), "{shown}");
    }
}

/// Both readings together take time in proportion to the text.
#[test]
fn two_readings_take_linear_time() {
    let run = |s: &String| {
        std::hint::black_box(mask_secrets(s));
    };
    for unit in
        ["mysql; -password a ", "mysql;openssl -psk a ", "key: a<b>=c ", "\"key\": a=\"b\" ", "key => a b(\"c\") ", "secret: a[b]=c "]
    {
        crate::growth::assert_linear(&format!("{unit:?}"), 64 << 10, |n| unit.repeat(n / unit.len()), run);
    }
}
