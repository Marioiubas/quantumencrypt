//! What the AI review of `b6f67ba` (2026-12-26) found: values that were shown.
//! Every value is made up.

use super::tenth::{masked, masked_with, stays};
use super::*;

/// UA-1: a map that is read as one word of a shell still has names in it.
#[test]
fn the_names_in_a_value_that_is_a_map_are_read() {
    masked_with(
        &["tigerlily"],
        &[
            "h = hashlib.md5(b'DB_SECRETS={\"password\": \"%\"}').hexdigest()",
            "h = md5('DB_SECRETS={\"password\":\"%\"}')",
            "h = md5('DB_SECRETS={\"user\": \"bob\", \"password\": \"%\"}')",
            "createHash('md5').update('--secrets={\"password\": \"%\"}')",
            "$h = md5(\"SECRETS={'password': '%'} run\");",
            "$h = md5(\"SECRETS={'password' => '%'} run\");",
            "h = md5('SECRETS={password: \"%\"}')",
            "h = md5('SECRETS=a,\"password\": \"%\"')",
            "SECRETS={\"password\": \"%\"} md5",
        ],
    );
}

/// XU-1, UA-2, UB-2: the text before a `=` is a type only where it can be one.
#[test]
fn a_value_with_an_equals_sign_is_no_type() {
    masked(&[
        "hashlib.md5(x)  # password: %=x9",
        "hashlib.md5(x)  # password:\t%=x9",
        "hashlib.md5(x)  # password: %=, rotate",
        "{password: %=, a: b}",
        "{password: %=}",
        "password: %==",
        "\tCipher d = Cipher.getInstance(\"DES\"); //\tdb_password:\t%=dor",
        "md5 api_key: str= %",
        "md5 api_key: str = %",
        "md5 api_key: str = \"%\"",
        "md5 api_key: Optional[str] = \"%\"",
        "md5 api_key: &'static str = \"%\"",
        "md5 password: SecretStr = SecretStr(\"%\")",
    ]);
    masked_with(&["Tr0ub4=dor", "Sommer2024=x9", "tiger=lily99", "aHVudGVyMg="], &["md5 password: %", "md5 {password: %, a: b}"]);
    masked(&["{\"alg\": \"md5\", secret: password: %=dor", "  - secret: password: %=dor # md5"]);
    stays(&["def f(key: str = None, digest: str = \"md5\"): pass", "def sign(key: bytes = b\"\", alg=md5)"]);
    stays(&["def f(keep_all_tokens: bool=False, digest: str='md5'): pass", "token_type_fallback: bool=True, alg=md5"]);
    masked(&["password: int=%=dor", "password: bool = \"%\""]);
}

/// UB-1, XU-6: a value, and then a call with a literal.
#[test]
fn a_value_before_a_call_is_no_part_of_its_name() {
    masked(&[
        "Cipher d = Cipher.getInstance(\"DES/ECB/PKCS5Padding\"); // DB_PASSWORD=% run(\"x\")",
        "hashlib.md5(x) # password=% login(\"bob\")",
        "hashlib.md5(x) # password=%\tlogin(\"bob\")",
        "password = new Secret(\"%\"); md5",
        "password = await vault.put(\"%\"); md5",
        "password = Secret . of(\"%\"); md5",
        "x = `db_password == digest :  f(\\\"%\\\", hashlib.md5(x)",
        "h = md5(\"key  ?= [alg :await f(\"%\"; echo done",
    ]);
    // One ordinary word there reads like a sentence.
    masked_with(&["tiger9lily", "Wombat9!lily"], &["password: % md5(\"abc\")", "# password: % run(\"x\") md5"]);
}

/// UA-3, XU-3: the command `mysql` begins after a sign of the shell and ends at one.
#[test]
fn the_command_mysql_begins_and_ends_at_a_sign_of_the_shell() {
    masked_with(
        &["tigerlily"],
        &[
            "subprocess.check_output(\"X=$(mysql -u root -p% db); echo $X\", shell=True); md5",
            "a|mysql -p% db; md5",
            "a;mysql -p% db; md5",
            "a&&mysql -p% db; md5",
            "./mysql -p% db; md5",
            "C:\\xampp\\mysql\\bin\\mysql.exe -u root -p% db; md5",
            "(mysql -p% db) md5",
            "run(\"mysql -pfoo; openssl s_client -tls1 -srppass %\", hashlib.md5(x))",
            "run(\"mysql db | openssl s_client -tls1 -srppass %\", hashlib.md5(x))",
        ],
    );
}

/// XU-2, UA-4: a call in a literal with the other kind of quotation mark.
#[test]
fn a_call_in_a_literal_of_the_other_kind_is_read() {
    masked_with(
        &["tigerlily"],
        &[
            "cur.execute(\"SELECT DES_ENCRYPT(a, '%')\", hashlib.md5(x))",
            "db.query(\"SELECT AES_ENCRYPT('a','%')\", crypto.createHash(\"md5\"));",
            "run('hmac.new(b\"%\", m, \"md5\")', hashlib.md5(x))",
            "h = hashlib.md5(\"SELECT AES_ENCRYPT('x', '%')\".encode())",
            "h = hashlib.md5(run(['php', '-r', 'echo hash_hmac(\"md5\", \"x\", \"%\");']))",
        ],
    );
}

/// The new readings take time in proportion to the text.
#[test]
fn the_new_readings_take_linear_time() {
    let run = |s: &String| {
        std::hint::black_box(mask_secrets(s));
    };
    for unit in ["SECRETS={\"a\": ", "password: a=", "password: a= ", "password=a b(\"c\") ", "a;mysql -p ", "f('a', \"b('c')\") ", "\"f('"]
    {
        crate::growth::assert_linear(&format!("{unit:?}"), 64 << 10, |n| unit.repeat(n / unit.len()), run);
        let quoted = |n: usize| format!("x = '{}'", unit.replace('\'', "\\'").repeat(n / unit.len()));
        crate::growth::assert_linear(&format!("in a literal {unit:?}"), 64 << 10, quoted, run);
    }
}
