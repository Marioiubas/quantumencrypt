//! The two sides of rules 3 and 4 in the languages that the scanner reads: a
//! literal key or password is masked, and what names an algorithm, a setting,
//! a directive, a package or a file stays.

use super::*;

/// Values that nothing but their place marks as secret.
const VALUES: &[&str] = &["tiger-lily", "hunter2x", "Sup3rS3kret!", "correct horse battery", "rainbow42", "it-s 4 us"];

/// Common calls that take a key or a password. `%` stands for the value.
const KEYED: &[(&str, &[&str])] = &[
    (
        "python",
        &[
            r#"c = ARC4.new(b"%")"#,
            r#"cipher = DES.new(b"%", DES.MODE_ECB)"#,
            r#"cipher = AES.new("%".encode(), AES.MODE_CBC, iv=iv)"#,
            r#"Blowfish.new(b'%', Blowfish.MODE_ECB)"#,
            r#"mac = CMAC.new(b"%", ciphermod=AES)"#,
            r#"h = HMAC.new(b"%", digestmod=SHA1)"#,
            r#"hmac.new(b"%", msg, hashlib.md5).hexdigest()"#,
            r#"hmac.digest(b"%", msg, "sha256")"#,
            r#"jwt.encode(claims, "%", algorithm="HS256")"#,
            r#"jwt.decode(token, "%", algorithms=["HS256"])"#,
            r#"jws.sign(p, '%', algorithm='HS256')"#,
            r#"algorithms.TripleDES(b"%")"#,
            r#"Cipher(algorithms.ARC4(b"%"), mode=None)"#,
            r#"hashlib.pbkdf2_hmac("sha1", b"%", salt, 1000)"#,
            r#"PBKDF2("%", salt, 16, count=1000)"#,
            r#"kdf = scrypt("%", salt, 32, N=2**14, r=8, p=1)"#,
            r#"HKDF(b"%", 32, salt, SHA256)"#,
            r#"bcrypt.hashpw(b"%", bcrypt.gensalt(4))"#,
            r#"f = Fernet(b"%")"#,
            r#"serialization.load_pem_private_key(data, password=b"%")"#,
            r#"key.private_bytes(e, f, BestAvailableEncryption(b"%"))"#,
            r#"RSA.import_key(open("k.pem").read(), "%")"#,
            r#"k.export_key(passphrase="%", pkcs=8)"#,
            r#"ctx.load_cert_chain("c.pem", "c.key", password="%")"#,
            r#"URLSafeSerializer("%", salt="x")"#,
            r#"hashlib.blake2b(m, key=b"%")"#,
            r#"password = f"%"; hashlib.md5(password)"#,
            r#"user, password = "bob", "%"; hashlib.md5(x)"#,
            r#"passwords = ["x", "%"]; hashlib.md5(x)"#,
            r#"hashlib.md5(os.getenv("DB_PASSWORD", "%").encode())"#,
            r#"secret = os.environ.get("X") or "%""#,
            r#"secret = "a" if t else "%""#,
            r#"if password == "%": hashlib.md5(x)"#,
            r#"if "%" == password: hashlib.md5(x)"#,
            r#"cfg = {"password": "%", "cipher": "des"}"#,
            r#"cfg["signing_key"] = "%""#,
            r#"subprocess.run(["openssl", "enc", "-des", "--password", "%"])"#,
            r#"password = ("%")"#,
            r#"password = os.environ["PW"] if x else ("a" "%")"#,
        ],
    ),
    (
        "jvm",
        &[
            r#"c.init(1, new SecretKeySpec("%".getBytes(), "DES"));"#,
            r#"Mac m = Mac.getInstance("HmacMD5"); m.init(new SecretKeySpec("%".getBytes(UTF_8), "HmacMD5"));"#,
            r#"KeyStore.getInstance("JKS").load(in, "%".toCharArray());"#,
            r#"ks.load(new FileInputStream("a.jks"), "%".toCharArray());"#,
            r#"ks.getKey("alias", "%".toCharArray());"#,
            r#"new PBEKeySpec("%".toCharArray(), salt, 1000, 128)"#,
            r#"new DESKeySpec("%".getBytes())"#,
            r#"Jwts.builder().signWith(SignatureAlgorithm.HS256, "%").compact()"#,
            r#"Algorithm.HMAC256("%")"#,
            r#"HmacUtils.hmacMd5Hex("%", data)"#,
            r#"new HmacUtils(HmacAlgorithms.HMAC_MD5, "%")"#,
            r#"Keys.hmacShaKeyFor("%".getBytes())"#,
            r#"props.put("password", "%"); Cipher.getInstance("DES")"#,
            r#"props.setProperty("javax.net.ssl.keyStorePassword", "%"); Cipher.getInstance("DES")"#,
            r#"String password = System.getProperty("pw", "%"); MessageDigest.getInstance("MD5")"#,
            r#"cfg.setPassword("%"); Cipher.getInstance("DES")"#,
            r#"if (password.equals("%")) MessageDigest.getInstance("MD5")"#,
            r#"private static final String SECRET = "%"; // DES"#,
            r#"val key = "%".toByteArray(); Cipher.getInstance("DES")"#,
            r#"val secret: String = System.getenv("S") ?: "%""#,
            r#"def password = System.getenv('S') ?: '%'"#,
            r#"new IvParameterSpec(iv); new SecretKeySpec(Hex.decode("%"), "AES")"#,
            r#"textEncryptor.setPasswordCharArray("%".toCharArray())"#,
            r#"Encryptors.text("%", "5c0744940b5c369b")"#,
        ],
    ),
    (
        "go",
        &[
            r#"c, _ := rc4.NewCipher([]byte("%"))"#,
            r#"c, err := des.NewCipher([]byte("%"))"#,
            r#"mac := hmac.New(md5.New, []byte("%"))"#,
            r#"dk := pbkdf2.Key([]byte("%"), salt, 1000, 32, sha1.New)"#,
            r#"dk, _ := scrypt.Key([]byte("%"), salt, 1<<14, 8, 1, 32)"#,
            r#"h, _ := bcrypt.GenerateFromPassword([]byte("%"), 4)"#,
            r#"s, _ := token.SignedString([]byte("%"))"#,
            r#"password := getenv("PASSWORD", "%"); md5.Sum(x)"#,
            r#"md5.Sum([]byte(getenv("PASSWORD", "%")))"#,
            r#"cfg := Config{Password: "%", Cipher: "des"}"#,
            r#"var hmacKey []byte = []byte("%")"#,
            "secret := `%`; md5.Sum(x)",
            r#"x509.DecryptPEMBlock(block, []byte("%"))"#,
            r#"c, _ := chacha20poly1305.New([]byte("%"))"#,
        ],
    ),
    (
        "js",
        &[
            r#"crypto.createHmac('sha1', '%').update(x)"#,
            r#"crypto.createCipher('des', '%')"#,
            r#"crypto.createDecipheriv('rc4', '%', '')"#,
            r#"crypto.pbkdf2Sync('%', salt, 1000, 32, 'sha1')"#,
            r#"crypto.scryptSync("%", salt, 24)"#,
            r#"CryptoJS.RC4.encrypt(m, "%")"#,
            r#"CryptoJS.AES.encrypt(m, "%").toString()"#,
            r#"CryptoJS.HmacMD5(m, "%")"#,
            r#"CryptoJS.PBKDF2("%", salt, { keySize: 4 })"#,
            r#"jwt.sign({ a: 1 }, "%", { algorithm: "HS256" })"#,
            r#"jwt.verify(t, "%")"#,
            r#"await crypto.subtle.importKey("raw", enc.encode("%"), { name: "HMAC", hash: "SHA-1" }, false, ["sign"])"#,
            r#"crypto.createSecretKey(Buffer.from("%"))"#,
            r#"crypto.createPrivateKey({ key: pem, passphrase: "%" })"#,
            r#"const secret = process.env.SECRET || "%"; crypto.createHash('md5')"#,
            r#"const secret = process.env.SECRET ?? '%'; crypto.createHash('md5')"#,
            r#"const { password = "%" } = o; crypto.createHash('md5')"#,
            r#"s.replace(/'/g, ""); const h = crypto.createHmac('md5', '%');"#,
            r#"s.replace(/"/g, ''); const h = crypto.createHmac("md5", "%");"#,
            r#"const signingKey: string = '%'"#,
            r#"app.use(session({ secret: '%' })); crypto.createHash('md5')"#,
            r#"app.use(cookieParser('%')); crypto.createHash('md5')"#,
            "const key = `%`; crypto.createHash('md5')",
            r#"setPassword(user, "%"); crypto.createHash('md5')"#,
        ],
    ),
    (
        "rust",
        &[
            r##"Hmac::<Sha1>::new_from_slice(b"%").unwrap();"##,
            r##"let mut m = <Hmac<Md5>>::new_from_slice(b"%")?;"##,
            r##"type H = Hmac<Md5>; H::new_varkey(b"x"); let key = b"%";"##,
            r##"hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, b"%")"##,
            r##"let c = Rc4::new(b"%".into());"##,
            r##"let c = Des::new_from_slice(b"%")?;"##,
            r##"let c = TdesEde3::new_from_slice("%".as_bytes())?;"##,
            r##"pbkdf2::<Hmac<Sha1>>(b"%", salt, 1000, &mut out);"##,
            r##"pbkdf2_hmac::<Sha1>(b"%", salt, 1000, &mut out);"##,
            r##"pkcs5::pbkdf2_hmac(b"%", b"salt", 1, MessageDigest::sha1(), &mut out)?;"##,
            r##"pkcs5::scrypt(b"%", salt, 2, 1, 1, 1 << 20, &mut md5)?;"##,
            r##"pbkdf2::derive(PBKDF2_HMAC_SHA1, n, &salt, b"%", &mut out);"##,
            r##"Hkdf::<Sha1>::new(Some(salt), b"%")"##,
            r##"let k = PKey::hmac(b"%")?; Signer::new(MessageDigest::md5(), &k)"##,
            r##"let password = r#"%"#; Md5::digest(x)"##,
            r##"let password = r"%"; Md5::digest(x)"##,
            r##"encode(&h, &c, &EncodingKey::from_secret(b"%"))"##,
            r##"const API_KEY: &str = "%";"##,
            r##"let password = env::var("PW").unwrap_or("%".to_string()); Md5::digest(x)"##,
            r##"let password = std::env::var("PW").unwrap_or_else(|_| "%".into()); Md5::digest(x)"##,
            r##"fn f<'a>(x: &'a str) { Rc4::new(b"%") }"##,
        ],
    ),
    (
        "c",
        &[
            r#"RC4_set_key(&k, 8, "%");"#,
            r#"DES_string_to_key("%", &key);"#,
            r#"EVP_BytesToKey(EVP_des_cbc(), EVP_md5(), salt, (unsigned char *)"%", 8, 1, k, iv);"#,
            r#"EVP_EncryptInit_ex(ctx, EVP_rc4(), NULL, (const unsigned char *)"%", NULL);"#,
            r#"HMAC(EVP_md5(), "%", 10, d, n, out, &len);"#,
            r#"PKCS5_PBKDF2_HMAC_SHA1("%", 8, salt, 8, 1000, 32, out);"#,
            r#"AES_set_encrypt_key("%", 128, &k);"#,
            r#"static const char key[] = "%";"#,
            r#"const char *password = "%"; MD5(x, n, out);"#,
            r#"char *h = crypt("%", "$1$ab");"#,
            r#"#define DB_PASSWORD "%" /* MD5 */"#,
            r#"HMAC<SHA1> h("%", 10);"#,
            r#"PEM_read_bio_PrivateKey(b, NULL, NULL, "%"); password = "%";"#,
            r#"if (strcmp(password, "%") == 0) MD5(x, n, out);"#,
            r#"CCHmac(kCCHmacAlgMD5, "%", 10, d, n, out);"#,
            r#"std::string secret{"%"}; MD5(x, n, out);"#,
        ],
    ),
    (
        "csharp",
        &[
            r#"new HMACMD5(Encoding.UTF8.GetBytes("%"))"#,
            r#"var kdf = new Rfc2898DeriveBytes("%", salt, 1000);"#,
            r#"var kdf = new PasswordDeriveBytes("%", salt);"#,
            r#"des.Key = Encoding.ASCII.GetBytes("%");"#,
            r#"new X509Certificate2("c.pfx", "%")"#,
            r#"new SymmetricSecurityKey(Encoding.UTF8.GetBytes("%"))"#,
            r#"string password = cfg["pw"] ?? "%"; MD5.Create();"#,
            r#"var password = @"%"; MD5.Create();"#,
            r#"new Cfg { Password = "%", Cipher = "DES" }"#,
            r#"var rc4 = new RC4(Encoding.ASCII.GetBytes("%"));"#,
        ],
    ),
    (
        "solidity",
        &[
            r#"string constant SECRET = "%"; keccak256(x);"#,
            r#"bytes32 secretKey = keccak256("%");"#,
            r#"string memory password = "%"; sha256(x);"#,
        ],
    ),
    (
        "ruby",
        &[
            r#"OpenSSL::HMAC.hexdigest("md5", "%", d)"#,
            r#"OpenSSL::HMAC.digest(OpenSSL::Digest::MD5.new, '%', d)"#,
            r#"OpenSSL::HMAC.hexdigest "md5", "%", d"#,
            r#"JWT.encode(payload, "%", 'HS256')"#,
            r#"JWT.encode payload, "%", 'HS256'"#,
            r#"cipher.key = "%"; OpenSSL::Cipher.new("des")"#,
            r#"cipher.pkcs5_keyivgen("%", salt)"#,
            r#"OpenSSL::PKCS5.pbkdf2_hmac_sha1("%", salt, 1000, 16)"#,
            r#"OpenSSL::PKey::RSA.new(File.read("k.pem"), "%")"#,
            r#"secret = ENV["S"] || "%"; Digest::MD5.hexdigest(x)"#,
            r#"password = ENV.fetch("PW", "%"); Digest::MD5.hexdigest(x)"#,
            r#"opts = { password: "%", cipher: "des" }"#,
            r#"opts = { :password => "%", :cipher => "des" }"#,
            r#"password: %q(%), cipher: "des""#,
            r#"password = %q{%}; Digest::MD5.hexdigest(x)"#,
        ],
    ),
    (
        "php",
        &[
            r#"hash_hmac('md5', $d, '%');"#,
            r#"openssl_encrypt($d, 'des-ecb', '%');"#,
            r#"mcrypt_encrypt(MCRYPT_DES, '%', $d, 'ecb');"#,
            r#"hash_pbkdf2("sha1", "%", $salt, 1000);"#,
            r#"crypt('%', '$1$ab');"#,
            r#"password_hash("%", PASSWORD_BCRYPT);"#,
            r#"'app_key' => '%',"#,
            r#"$password = "%"; md5($x);"#,
            r#"$secret = getenv("S") ?: '%'; md5($x);"#,
            r#"define('DB_PASSWORD', '%'); md5($x);"#,
            r#"JWT::encode($p, '%', 'HS256');"#,
            r#"openssl_pkey_get_private($pem, "%");"#,
            r#"$conf->password = '%'; md5($x);"#,
        ],
    ),
    (
        "configuration",
        &[
            r#""{\"password\":\"%\",\"cipher\":\"des\"}""#,
            r#""{\"kty\":\"oct\",\"k\":\"%\"}""#,
            r#"<password>%</password><cipher>des</cipher>"#,
            r#"<add key="Password" value="%"/>"#,
            r#"CREATE USER a IDENTIFIED BY '%'; -- md5"#,
            r#"ALTER ROLE a WITH PASSWORD '%'; -- md5"#,
            r#"openssl enc -des --password "%""#,
            r#"password: "%""#,
            r#"password: % # md5"#,
            r#"password: %"#,
            r#"password = % ; md5"#,
            r#"DB_PASSWORD="%""#,
            r#"Authorization: Token %"#,
            r#"Authorization: Basic %"#,
        ],
    ),
];

/// The same with a value of one word: forms in which a space ends the value.
const KEYED_WORD: &[&str] = &[
    "DB_PASSWORD=%",
    "export SIGNING_KEY=% # md5",
    "openssl enc -des -pass pass:% -in x",
    "openssl enc -des -k % -in x",
    "openssl rsa -des3 -passin pass:% -passout pass:%",
    "mysql --password=% --ssl-cipher=des",
    "tool --password % --cipher des",
    "tool --cipher des --api-key %",
    "curl -u user:% https://h/x --ciphers RC4",
    "user:%@tcp(127.0.0.1:3306)/db md5",
    "jdbc:oracle:thin:scott/%@host:1521:x md5",
    "postgres://svc:%/x@db.local/x md5",
    "encryption_key: %",
    "{password: %, cipher: des}",
    "{cipher: des, password: %}",
    "# password: %, rotate it; md5",
    "keytool -genkey -keyalg DES -storepass % -keypass %",
];

fn check(kind: &str, line: &str, value: &str) -> Option<String> {
    let text = line.replace('%', value).replace(&format!("{value}q("), "%q(").replace(&format!("{value}q{{"), "%q{");
    let out = redact(&text);
    // Four letters in a row are enough to know a word by; `rain` and `lily`
    // are in none of the lines.
    let left = value.as_bytes().windows(4).any(|w| out.contains(std::str::from_utf8(w).unwrap()));
    left.then(|| format!("{kind}: {text}\n      -> {out}"))
}

#[test]
fn the_key_of_a_common_call_is_masked_in_every_language() {
    let mut left = Vec::new();
    for (language, lines) in KEYED {
        for line in *lines {
            left.extend(VALUES.iter().filter(|v| !(line.starts_with("Auth") && v.contains(' '))).filter_map(|v| check(language, line, v)));
        }
    }
    for line in KEYED_WORD {
        let words = VALUES.iter().filter(|v| !v.contains([' ', '!']));
        left.extend(words.filter_map(|v| check("one word", line, v)));
    }
    assert!(left.is_empty(), "{} are left:\n{}", left.len(), left.join("\n"));
}
