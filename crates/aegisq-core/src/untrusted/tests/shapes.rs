//! Secrets in the forms that reviews found shown, the names that must stay,
//! excerpts of code over several lines, and what the rules measurably miss.

use super::*;

/// Every key byte below is made up.
const SECRETS: &[(&str, &str)] = &[
    // Key bytes with a cast, a suffix, quotes or more than one byte.
    (
        r#"c.init(1, new SecretKeySpec(new byte[]{(byte)0x4d, (byte)0x1f, (byte)0x9a, (byte) 0xc0, 0x7b, (byte)0xe2, 0x5d, (byte)0x88}, "DES"));"#,
        "0x4d 0x1f 0x9a 0xc0 0x7b 0xe2 0x5d 0x88",
    ),
    ("byte[] k = {(byte)0x4d,(byte)0x1f,(byte)0x9a,(byte)0xc0,(byte)0x7b,(byte)0xe2,(byte)0x5d,(byte)0x88};md5(k);", "0x4d 0x9a 0x88"),
    ("byte[] k = {77, (byte)154, (byte)-64, 123, -30, 93, -120, 54};", "154 -64 123 -120"),
    ("let k: [u8; 8] = [0x4du8, 0x1fu8, 0x9au8, 0xc0u8, 0x7bu8, 0xe2u8, 0x5du8, 0x88u8];", "0x4d 0x1f 0x9a 0x88"),
    ("Md5::digest(&[0x4d_u8, 0x1f_u8, 0x9a_u8, 0xc0_u8, 0x7b_u8, 0xe2_u8, 0x5d_u8, 0x88_u8])", "0x4d 0x1f 0x9a 0x88"),
    ("uint32_t key[4] = {0x4d1f9ac0, 0x7be25d88, 0x36b1c4e9, 0x7a02f35d};", "4d1f9ac0 7be25d88 36b1c4e9 7a02f35d"),
    ("uint64_t w[2] = {0x4d1f9ac07be25d88ULL, 0x36b1c4e97a02f35dULL}; EVP_rc4();", "4d1f9ac0 7be25d88 36b1c4e9 7a02f35d"),
    (
        "val k = byteArrayOf(0x4d, 0x1f, 0x9a.toByte(), 0xc0.toByte(), 0x7b, 0xe2.toByte(), 0x5d, 0x88.toByte())",
        "0x4d 0x1f 0x9a 0xc0 0x5d 0x88",
    ),
    (r"char k[] = {'\x4d','\x1f','\x9a','\xc0','\x7b','\xe2','\x5d','\x88'};", "x4d x1f x9a xc0 x88"),
    ("x = \"4d1f 9ac0 7be2 5d88 36b1 c4e9 7a02 f35d\"; md5(x)", "4d1f 9ac0 7be2 f35d"),
    ("x = \"4d1f9ac0 7be25d88 36b1c4e9 7a02f35d\"; md5(x)", "4d1f9ac0 7be25d88 7a02f35d"),
    ("x = \"4d1f9ac0:7be25d88:36b1c4e9:7a02f35d\"; md5(x)", "4d1f9ac0 7be25d88 7a02f35d"),
    // A name that says it is secret, whatever the value looks like.
    (r#"hashlib.md5(os.getenv("DB_PASSWORD", "hunter2x").encode())"#, "hunter2x"),
    (r#"String password = System.getProperty("pw", "hunter2x"); d("MD5");"#, "hunter2x"),
    (r#"const secret = process.env.SECRET || "hunter2x"; createHash('md5')"#, "hunter2x"),
    (r#"props.put("password", "tigerlily77"); Cipher.getInstance("DES")"#, "tigerlily77"),
    (r##"let password = r#"Sup3rS3cret!"#;"##, "Sup3rS3cret"),
    (r#"passwords = ["x", "Sup3rS3cret!"]"#, "Sup3rS3cret"),
    (r#"user, password = "bob", "Sup3rS3cret!""#, "Sup3rS3cret"),
    (r#"secret = "a" if t else "hunter2x""#, "hunter2x"),
    (r#"if (password.equals("hunter2x")) md5(x);"#, "hunter2x"),
    (r#"x = "{\"password\":\"hunter2x\"}"; md5(x)"#, "hunter2x"),
    (r#"x = "{\"kty\":\"EC\",\"d\":\"hunter2x\"}"; md5(x)"#, "hunter2x"),
    ("<password>hunter2x</password>", "hunter2x"),
    ("tool --password hunter2x --cipher des", "hunter2x"),
    (r#"["--password", "hunter2x"]"#, "hunter2x"),
    ("CREATE USER a IDENTIFIED BY 'hunter2x'; SELECT MD5(x)", "hunter2x"),
    ("password: several plain words", "several plain words"),
    ("encryption_key: hunter2x", "hunter2x"),
    ("Authorization: Token hunter2x", "hunter2x"),
    ("curl -u bob:tigerlily https://h/md5", "tigerlily"),
    ("openssl enc -des -k tigerlily -in x", "tigerlily"),
    ("openssl rsa -aes128 -passout pass:tigerlily -in x", "tigerlily"),
    ("openssl dgst -md5 -hmac tigerlily x", "tigerlily"),
    ("openssl dgst -md5 -mac HMAC -macopt key:tigerlily x", "tigerlily"),
    ("DB_PASSWORD=rabbit42", "rabbit42"),
    ("DB_PASSWORD=Tr0ub4dor(3xyz", "Tr0ub4dor 3xyz"),
    ("DB_PASSWORD=$ecret99xyz", "ecret99xyz"),
    ("DB_PASSWORD=ab,cdefgh12", "cdefgh12"),
    ("password: @dmin123xyz", "dmin123xyz"),
    ("db_password: correct_horse_battery", "correct_horse_battery"),
    ("{password: tigerlily, cipher: des}", "tigerlily"),
    ("# password: tigerlilymarigold, rotate", "tigerlilymarigold"),
    ("password hunter2x is for md5", "hunter2x"),
    // Rule 4 after an apostrophe that has no partner.
    (r#"s.replace(/'/g, ""); const h = crypto.createHmac('md5', 'tiger-lily-js1');"#, "tiger-lily-js1"),
    (r#"/* it's */ m.init(new SecretKeySpec("tiger-lily-mac".getBytes(), "HmacMD5"));"#, "tiger-lily-mac"),
    (r#"// don't: c = ARC4.new(b"hunter2x")"#, "hunter2x"),
    (r#"fn f<'a>(x: &'a [u8]) { Hmac::<Sha1>::new_from_slice(b"tigerlily-1") }"#, "tigerlily-1"),
    // The expressions of a formatted string.
    (r#"x = f"{hmac.new(b'tigerlily', m, 'md5').hexdigest()}""#, "tigerlily"),
    (r#"x = `${createHmac("md5", "tigerlily").digest()}`"#, "tigerlily"),
    (r##"puts "#{OpenSSL::HMAC.hexdigest('md5', 'tigerlily', x)}""##, "tigerlily"),
    // Random text with symbols, as a whole literal, and escaped base64.
    (r#"hashlib.md5(b"rq$8Kz!pL0#vXw@7Tn%Yb5&Jd*2Gh^Mc")"#, "rq$8K 7Tn%Y 2Gh^Mc"),
    ("sig=QUVHSVNR%2BLUZBS0UtS0VZ%2FLUJPRFktTk9U%3D", "QUVHSVNR LUZBS0UtS0VZ LUJPRFktTk9U"),
    (r#"x = "QUVHSVNR\u002bLUZBS0UtS0VZ\/LUJPRFktTk9U"; md5(x)"#, "QUVHSVNR LUZBS0UtS0VZ LUJPRFktTk9U"),
    // Passwords of an address.
    ("postgres://svc:Tig3r/Li1y@db.internal/x", "Tig3r Li1y"),
    ("root:tigerlily@tcp(127.0.0.1:3306)/db", "tigerlily"),
    ("jdbc:oracle:thin:scott/tigerlily@h:1521:x", "tigerlily"),
];

#[test]
fn the_forms_that_reviews_found_shown_are_masked() {
    let mut shown = Vec::new();
    for (line, secret) in SECRETS {
        for out in [redact(line), mask_secrets(line).into_owned(), safe_message(line)] {
            shown.extend(secret.split(' ').filter(|p| out.contains(p)).map(|p| (p, out.clone())));
            // What was made safe once stays as it is.
            assert_eq!(mask_secrets(&out), out, "from {line}");
        }
    }
    assert!(shown.is_empty(), "{shown:#?}");
}

/// The other side of every rule: what names an algorithm, a package, a
/// directive, a file or a setting, and ordinary code around it.
const NAMES: &[&str] = &[
    // Algorithms as libraries, protocols and standards write them.
    "aes-256-gcm aes128-cbc des-ede3-cbc chacha20-poly1305 camellia-256-cfb8 aria-192-ctr sm4-ecb id-aes256-wrap",
    "secp256r1 secp521r1 sect571k1 brainpoolP384r1 prime256v1 X25519MLKEM768 SecP256r1MLKEM768 ffdhe8192 curve25519-sha256",
    "ML-KEM-1024 ML-DSA-87 SLH-DSA-SHA2-256s Falcon-512 FN-DSA-1024 HQC-256 BIKE-L3 FrodoKEM-1344-SHAKE sntrup761x25519-sha512",
    "RS256 PS512 ES256K EdDSA HS384 RSA-OAEP-256 ECDH-ES+A256KW PBES2-HS512+A256KW dir A128CBC-HS256",
    "PBEWithMD5AndTripleDES PBKDF2WithHmacSHA256 AES_256/GCM/NoPadding RSA/ECB/OAEPWithSHA-256AndMGF1Padding SHA3-512withRSA/PSS",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 ECDHE-RSA-CHACHA20-POLY1305 DHE-RSA-AES256-SHA256 AECDH-DES-CBC3-SHA",
    "ssh-ed25519-cert-v01@openssh.com sk-ecdsa-sha2-nistp256@openssh.com hmac-sha2-512-etm@openssh.com rsa-sha2-512",
    "sha256WithRSAEncryption ecdsa-with-SHA384 id-ml-dsa-65 1.2.840.10045.4.3.2 2.16.840.1.101.3.4.3.18",
    "EVP_aes_256_cbc_hmac_sha256 EVP_PKEY_CTX_set_ec_paramgen_curve_nid NID_X9_62_prime256v1 SSL_CTX_set1_groups_list",
    "kCCAlgorithm3DES kSecAttrKeyTypeECSECPrimeRandom SecKeyCreateRandomKey CCHmac kCCHmacAlgSHA256",
    "BCRYPT_RSA_ALGORITHM CALG_SHA_256 NCRYPT_ECDSA_P256_ALGORITHM CryptAcquireContextW BCryptGenerateSymmetricKey",
    // Packages.
    "crypto-js@4.2.0 node-forge@1.3.1 jsonwebtoken@9.0.2 @noble/curves@1.4.0 @aws-crypto/sha256-browser@5.2.0 bcryptjs@2.4.3",
    "org.bouncycastle:bcprov-jdk18on:1.78.1 com.nimbusds:nimbus-jose-jwt:9.40 io.jsonwebtoken:jjwt-api:0.12.6",
    "golang.org/x/crypto v0.0.0-20210921155107-089bfa567519 github.com/golang-jwt/jwt/v5 v5.2.1 filippo.io/edwards25519",
    "aws-lc-rs = \"1.9.0\" ed25519-dalek = \"2.1.1\" rustls-webpki = \"0.102.8\" x25519-dalek chacha20poly1305",
    "pycryptodomex==3.20.0 cryptography>=42.0.5 M2Crypto PyNaCl passlib[bcrypt]==1.7.4 liboqs-python",
    // Directives and settings.
    "SSLOpenSSLConfCmd Curves X25519:secp256r1",
    "SSLCertificateKeyFile /etc/ssl/private/www.key",
    "ssl_certificate_key /etc/nginx/tls/server.key;",
    "ssl_session_tickets off; ssl_prefer_server_ciphers on; ssl_dhparam /etc/nginx/dhparam.pem;",
    "SSLHonorCipherOrder on SSLSessionTickets off SSLStaplingCache shmcb:/run/ocsp(128000)",
    "PubkeyAcceptedAlgorithms +ssh-rsa HostbasedAcceptedKeyTypes ssh-dss PasswordAuthentication no GSSAPIKexAlgorithms gss-group14-sha1-",
    "tls_min_version = \"TLS1.2\" ssl_min_protocol_version = TLSv1.3 MinProtocol = TLSv1.2 CipherString = DEFAULT@SECLEVEL=2",
    "jdk.tls.disabledAlgorithms=SSLv3, TLSv1, RC4, DES, MD5withRSA, DH keySize < 1024, EC keySize < 224, anon, NULL",
    "spring.security.oauth2.resourceserver.jwt.jws-algorithms=RS256",
    "password_encryption = scram-sha-256",
    "customer_managed_key_type = \"RSA-HSM\" key_vault_key_id = var.key_id key_usage = \"SIGN_VERIFY\"",
    // Paths and addresses.
    "/usr/lib/x86_64-linux-gnu/libcrypto.so.3 C:\\Windows\\System32\\bcryptprimitives.dll src/main/java/com/acme/crypto/KeyStoreLoader.java",
    "https://docs.oracle.com/en/java/javase/21/docs/specs/security/standard-names.html",
    "https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8",
    "https://registry.npmjs.org/@noble/hashes/-/hashes-1.4.0.tgz",
    "docker.io/library/eclipse-temurin:21-jre-alpine registry:4873/@scope/pkg",
    // Code.
    "c = AES.new(key, AES.MODE_CBC, iv)",
    "h = hmac.new(key, msg, digestmod='sha256')",
    "jwt.encode(payload, private_key, algorithm='RS256', headers={'kid': kid})",
    "Mac mac = Mac.getInstance(\"HmacSHA256\"); mac.init(new SecretKeySpec(key, \"HmacSHA256\"));",
    "KeyStore ks = KeyStore.getInstance(\"PKCS12\", \"BC\"); ks.load(in, password);",
    "KeyFactory.getInstance(\"EC\").generatePrivate(new PKCS8EncodedKeySpec(bytes))",
    "Cipher c = Cipher.getInstance(\"DESede/CBC/PKCS5Padding\", \"SunJCE\"); c.init(Cipher.ENCRYPT_MODE, key);",
    "const key = await crypto.subtle.generateKey({ name: \"AES-GCM\", length: 256 }, true, [\"encrypt\", \"decrypt\"]);",
    "crypto.generateKeyPairSync('rsa', { modulusLength: 2048, publicKeyEncoding: { type: 'spki', format: 'pem' } })",
    "crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512')",
    "CryptoJS.AES.encrypt(msg, key, { mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.Pkcs7 })",
    "block, err := des.NewCipher(key); mac := hmac.New(sha1.New, key); if err != nil { return err }",
    "key, err := rsa.GenerateKey(rand.Reader, 2048)",
    "let key = Hmac::<Sha256>::new_from_slice(&key).expect(\"any length\");",
    "let k = SigningKey::<Sha256>::random(&mut rng, 2048)?;",
    "EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), NULL, key, iv);",
    "using var h = new HMACSHA1(key); var a = SignatureAlgorithm.HmacSha256Signature;",
    "bytes32 h = keccak256(abi.encodePacked(owner, nonce)); address s = ecrecover(h, v, r, s);",
    "OpenSSL::Cipher.new('aes-256-cbc').encrypt; OpenSSL::HMAC.hexdigest('SHA256', key, data)",
    "openssl_encrypt($data, 'aes-256-cbc', $key, OPENSSL_RAW_DATA, $iv); hash_hmac('sha256', $data, $key);",
    "os.environ[\"SIGNING_KEY\"] System.getenv(\"DB_PASSWORD\") process.env.JWT_SECRET ENV['API_KEY']",
    "String pw = config.getString(\"db.password\"); val token = prefs.getString(\"auth_token\", null)",
    "if (password == null || password.isEmpty()) throw new IllegalArgumentException(\"password\");",
    "it's hashed with MD5, isn't it? // don't use Cipher.getInstance(\"DES\")",
    "0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9",
    "for bits in [1024, 2048, 3072, 4096, 6144, 8192, 512, 128]",
    "[2001:db8:85a3:1:1:8a2e:370:7334]:443 2001:0db8:85a3:0000:0000:8a2e:0370:7334",
    "password hashing uses Argon2id; the password is case-sensitive; no secret key is stored",
    "openssl enc -aes-256-cbc -pbkdf2 -in a -out b; openssl genrsa -out key.pem 2048",
    "tool --key-type ec --key-size 256 --signature-algorithm SHA256withRSA --key FILE",
];

#[test]
fn ordinary_names_stay_in_an_excerpt_a_name_and_a_message() {
    let mut changed = Vec::new();
    for line in NAMES {
        for out in [mask_secrets(line).into_owned(), safe_message(line)] {
            if out != *line {
                changed.push((line, out));
            }
        }
        // Each name alone too: a finding is known by it, and a name that is
        // masked in one release and not in the next is another finding.
        for word in line.split(' ').filter(|w| !w.contains(['(', '"', '\'', '=', '{', ';'])) {
            for out in [safe_name(word), safe_identifier(word, MAX_NAME)] {
                if out != word {
                    changed.push((line, out));
                }
            }
        }
    }
    assert!(changed.is_empty(), "{changed:#?}");
}

/// An excerpt of one line of a longer text, as a scan makes it: `>` marks
/// the line, `%` the secret.
#[test]
fn a_line_inside_a_call_is_masked_as_the_call_is() {
    let mut shown = Vec::new();
    for text in [
        "tok = jwt.encode(\n>    payload, \"%\", algorithm=\"HS256\"\n)",
        "tok = jwt.encode(\n    payload,\n>    \"%\",\n    algorithm=\"HS256\")",
        "m = hmac.new(\n>    b\"%\", m, hashlib.md5\n)",
        "m = hmac.new(\n    key=(\"abc\"\n>    \"%\"), msg=m, digestmod=\"md5\")",
        "jwt.sign(\n  { a: 1 },\n>  \"%\", { algorithm: \"HS256\" });",
        "let k = ring::hmac::Key::new(\n    ALG,\n>    b\"%\");",
        "OpenSSL::HMAC.hexdigest(\n  Digest::MD5.new,\n>  '%', d)",
        "password = (\n>    \"%\")",
        "password = \\\n>    \"%\"; hashlib.md5(x)",
        "secret:\n>  \"%\"",
        "c.init(1, new SecretKeySpec(\n>    \"%\".getBytes(), \"DES\"));",
        "conn = connect(\n    user=\"a\",\n    password=\n>    \"%\")",
        "PASSWORD = \"\"\"\n>% \"\"\"",
        "x = f(a, [\n  1, 2],\n  createHmac('md5',\n>   '%'))",
        "/* it's */ jwt.sign(\n  c,\n>  \"%\");",
    ] {
        for value in ["tiger-lily", "Sup3rS3cret!", "rainbow42"] {
            let text = text.replace('%', value);
            let at = text.find('>').unwrap();
            let text = text.replacen('>', "", 1);
            let line = text[at..].lines().next().unwrap();
            let context = Context::new(&text);
            let out = context.redact(line, at, 0);
            if out.contains(value) || !out.contains(REDACTED) {
                shown.push((text.clone(), out));
            }
            // And an excerpt that starts later in the line.
            let start = line.find(value).unwrap().saturating_sub(1);
            assert!(!context.redact(line, at, start).contains(value), "{text}");
        }
    }
    assert!(shown.is_empty(), "{shown:#?}");
}

#[test]
fn a_line_after_a_call_or_among_names_stays() {
    for text in [
        "tok = jwt.encode(payload, key)\n>names = [\"tiger-lily\", \"md5\"]",
        "tok = jwt.encode(\n    payload,\n>    key, algorithm=\"HS256\")",
        "    cookie: Some(PayloadU16::new(vec![1, 2, 3])),\n>    signature_schemes: Some(vec![Scheme::RSA_PKCS1_SHA1]),",
        "    password: None,\n>    cipher_suites: suites,",
        "f(password=None,\n>  digest=md5, name=key_name)",
        "c = createCipheriv(\n>  \"aes-128-cbc\", key, iv)",
        "Cipher.getInstance(\n>   \"DES/ECB/PKCS5Padding\", \"SunJCE\")",
        "password = read()\n>log(\"tiger-lily\"); md5(x)",
        "# the key (see\n\n>print(\"tiger-lily\")",
    ] {
        let at = text.find('>').unwrap();
        let text = text.replacen('>', "", 1);
        let line = text[at..].lines().next().unwrap();
        assert_eq!(Context::new(&text).redact(line, at, 0), line.trim_start(), "{text}");
    }
}

/// In a line of any length the context masks at least what the line alone
/// does, wherever the excerpt starts.
#[test]
fn a_context_never_shows_more_than_the_line_alone() {
    let text: String = SECRETS.iter().map(|(l, _)| format!("{l}\n")).collect::<String>() + "f(\n" + &NAMES.join("\n");
    let context = Context::new(&text);
    let mut at = 0;
    for line in text.lines() {
        let (alone, with) = (redact(line), context.redact(line, at, 0));
        assert!(with.matches(REDACTED).count() >= alone.matches(REDACTED).count(), "{line}: {alone} and {with}");
        at += line.len() + 1;
    }
    for (line, secret) in SECRETS {
        let whole = Context::new(line);
        for p in secret.split(' ') {
            for start in 0..line.find(p).unwrap_or(0) {
                if line.is_char_boundary(start) {
                    assert!(!whole.redact(line, 0, start).contains(p), "{p} from {start} of {line}");
                }
            }
        }
    }
}

/// `n` random strings of `len` characters from `alphabet`.
fn random(alphabet: &str, len: usize, n: usize) -> Vec<String> {
    let chars: Vec<char> = alphabet.chars().collect();
    let mut x = 0x9e37_79b9_7f4a_7c15_u64 ^ (len as u64) << 32 ^ alphabet.len() as u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 16) as usize
    };
    (0..n).map(|_| (0..len).map(|_| chars[next() % chars.len()]).collect()).collect()
}

/// The table of the module's documentation: the share of random strings that
/// rule 5 does not recognise, in a line that marks them in no other way. A
/// change that lets more through has to change the table.
#[test]
fn the_documented_limits_of_random_text_hold() {
    let upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let lower = upper.to_lowercase();
    let digits = "0123456789";
    let b64 = format!("{upper}{lower}{digits}+/");
    let z85 = format!("{digits}{lower}{upper}.-:+=^!/*?&<>()[]{{}}@%$#");
    let b85 = format!("{digits}{upper}{lower}!#$%&()*+-;<=>?@^_`{{|}}~");
    let ascii85: String = (b'!'..=b'u').filter(|c| !b"\"'\\".contains(c)).map(char::from).collect();
    let mut over = Vec::new();
    // The bounds are per thousand, for 16, 20, 24, 32 and 40 characters.
    for (name, alphabet, bounds) in [
        ("hexadecimal", "0123456789abcdef".to_string(), [1, 1, 1, 0, 0]),
        ("base64", b64, [25, 15, 5, 5, 3]),
        ("base32", format!("{upper}234567"), [25, 10, 3, 0, 0]),
        ("small letters and digits", format!("{lower}{digits}"), [15, 5, 1, 0, 0]),
        ("small letters", lower.clone(), [30, 20, 5, 3, 1]),
        ("Z85", z85, [250, 150, 70, 35, 20]),
        ("base85", b85, [200, 120, 45, 20, 10]),
        ("ascii85", ascii85, [250, 190, 90, 45, 25]),
    ] {
        for (len, bound) in [16, 20, 24, 32, 40].into_iter().zip(bounds) {
            let strings = random(&alphabet, len, 4000);
            let shown = strings.iter().filter(|s| mask_secrets(&format!("x = \"{s}\"; md5(x)")).contains(s.as_str())).count();
            if shown > 4 * bound {
                over.push(format!("{name} of {len}: {shown} of 4000 shown, more than {bound} in 1000"));
            }
        }
    }
    assert!(over.is_empty(), "{over:#?}");
}

/// The worst inputs found, each 2 MiB: an excerpt, the rules without a cut,
/// and the context of a file.
#[test]
fn two_mebibytes_of_one_piece_are_read_in_linear_time() {
    for unit in [
        "\"",
        "'",
        "`",
        "\"\"\"",
        "\\\"",
        "\"a\"",
        "\"a\" + ",
        "'a",
        "'a',",
        "a:",
        ",",
        "(",
        "key=(",
        "hmac(\"x\", ",
        "(byte)",
        "(byte)0x1f, ",
        "0x1f1f1f1f,",
        "0b",
        "4d1f ",
        "4d1f9ac0 ",
        "<",
        "a<b>",
        "<password>",
        "%q(",
        "r#\"",
        "\"{",
        "f\"{",
        "\"#{'a'}\"",
        "-----BEGIN PRIVATE KEY-----",
        "-----BEGIN ",
        "://",
        "https://a:b",
        "https://a/?token=",
        "a@tcp(",
        ":thin:a/b@",
        "password=",
        "password is a1 ",
        "--password x ",
        "openssl -k x ",
        "%2B",
        "\\u002b",
        "a\u{200b}",
        "password = (\n",
        "\"a\n",
        "key: |\n",
        "#",
        "/*",
    ] {
        let text = unit.repeat((2 << 20) / unit.len());
        let started = std::time::Instant::now();
        let _ = mask_secrets(&text);
        let _ = (redact(&text), safe_identifier(&text, MAX_NAME), safe_message(&text));
        let context = Context::new(&text);
        for i in 0..64 {
            let at = boundary(&text, i * (text.len() / 64));
            let _ = context.redact(&text[at..], at, 0);
        }
        // About 1 s without optimisation; a quadratic step takes minutes.
        assert!(started.elapsed().as_secs() < 30, "{unit:?}: {:?}", started.elapsed());
    }
}

/// What a dependency file gives as version or name, and a certificate as
/// subject.
#[test]
fn an_identifier_shows_no_credential_of_an_address() {
    let token = "Zk3qT9xLw2VbRnPy7Hs";
    for (text, kept) in [
        (format!("https://git.example/x.tgz?private_token={token}"), "https://git.example/x.tgz?private_token="),
        ("https://git.example/f.tgz?private_token=tigerlily99".into(), "https://git.example/f.tgz"),
        ("https://h/x.tgz?token=9f8e7d6c5b4a39281706f5e4d3c2b1a0".into(), "https://h/x.tgz"),
        (format!("https://h/dl/{token}/x.tgz"), "/x.tgz"),
        (format!("git+https://h/x.git#{token}"), "git+https://h/x.git"),
        (format!("https://bob:{token}@h/x.tgz"), "@h/x.tgz"),
        (format!("https://h/x.tgz?a=1&sig={token}%3D"), "https://h/x.tgz"),
        (format!("CN=-----BEGIN PRIVATE KEY----- {token}"), "CN=-----BEGIN PRIVATE KEY-----"),
        (format!("ghp_{token}{token}"), ""),
    ] {
        let out = safe_identifier(&text, MAX_NAME);
        for secret in [token, "tigerlily99", "9f8e7d6c5b4a39281706f5e4d3c2b1a0"] {
            assert!(!out.contains(secret), "{text}: {out}");
        }
        assert!(out.contains(kept) && out.contains(REDACTED), "{text}: {out}");
    }
    for text in [
        "https://registry.npmjs.org/jose/-/jose-5.2.0.tgz",
        "git+https://github.com/acme/jose.git#4d1f9ac07be25d8836b1c4e97a02f35d11223344",
        "git+https://github.com/acme/jose.git?tag=v1.2.3#4d1f9ac07be25d8836b1c4e97a02f35d11223344",
        "https://github.com/acme/jose/archive/refs/tags/v1.2.3.tar.gz",
        "v0.0.0-20210921155107-089bfa567519",
        "npm:@noble/curves@^1.4.0",
        "CN=4d1f9ac07be25d8836b1c4e97a02f35d, O=Example",
        "sha512-4d1f9ac07be25d8836b1c4e97a02f35d",
    ] {
        assert_eq!(safe_identifier(text, MAX_NAME), text);
    }
}

/// U1b-13: a character that shows nothing between two parts of a secret hid
/// it from the rules, and the parts stayed.
#[test]
fn an_invisible_character_does_not_split_a_secret() {
    for c in ['\u{200b}', '\u{fe0f}', '\u{34f}', '\u{3164}', '\u{e0100}', '\u{2060}', '\u{ad}'] {
        assert!(is_unsafe_char(c), "{c:?}");
        for (line, parts) in [
            (format!("t = ghp_Zq7k3m{c}9x2wFAKE{c}c0T4vB8nJ5hL1sD6gR2pYx"), ["Zq7k3m", "9x2wFAKE", "c0T4vB8n"]),
            (format!("pass{c}word = \"tiger-lily\""), ["tiger", "lily", "tiger-lily"]),
            (format!("https://bob:tig{c}erlily@h/x"), ["tig", "erlily", "tigerlily"]),
        ] {
            for out in [redact(&line), safe_name(&line), safe_message(&line), safe_identifier(&line, MAX_NAME)] {
                // An identifier is no assignment.
                let assigned = line.contains("= \"") && out.contains("tiger");
                assert!(assigned || parts.iter().all(|p| !out.contains(p)), "{line:?}: {out}");
                assert!(!out.contains(is_unsafe_char));
            }
            assert_eq!(redact(&redact(&line)), redact(&line));
        }
    }
}

#[test]
fn a_constant_is_shown_only_when_its_name_and_value_allow_it() {
    for (name, value) in
        [("ALGORITHM", "HS256"), ("BITS", "2048"), ("signing_alg", "RS256"), ("CIPHER", "aes-128-cbc"), ("make_key(bits)", "1024")]
    {
        assert!(is_shown_constant(name.trim_start_matches("make_key(").trim_end_matches(')'), value), "{name}");
    }
    for (name, value) in [("SIGNING_KEY", "rainbow42"), ("PASSWORD", "HS256"), ("SECRET", "tiger"), ("KEY", "rabbit"), ("X", "tiger-lily")]
    {
        assert!(!is_shown_constant(name, value), "{name}");
    }
}

/// r1-9: the name of an algorithm that AegisQ does not know, where a call
/// chooses its algorithm by name.
#[test]
fn an_unknown_algorithm_name_stays_where_a_call_selects_by_name() {
    for line in [
        "crypto.createCipheriv(\"magma-ctr\", key, iv)",
        "crypto.createCipheriv(\"kuznyechik-cbc\", key, iv)",
        "Cipher.getInstance(\"Grasshopper\")",
        "Cipher.getInstance(\"PBEWITHSHA256AND256BITAES-CBC-BC\", \"BC\")",
    ] {
        assert_eq!(redact(line), line);
    }
}
