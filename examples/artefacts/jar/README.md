# JAR fixture

`bank-payments.jar` is a small application JAR for the archive scanner (workstream 07-01). It is committed, and `cargo xtask artefacts jar` rebuilds it from the sources here with `javac` (JDK 9 or later), with sorted entries, a fixed timestamp and fixed permissions, so a rebuild with the same JDK gives the same bytes:

```sh
cargo xtask artefacts jar
aegisq scan examples/artefacts/jar/bank-payments.jar
```

| Member | What it exercises |
|---|---|
| `bank/jar/PaymentCrypto.class` (`src/app/`) | JCA names as class-file string constants: `RSA/ECB/PKCS1Padding`, `AES/GCM/NoPadding`, `SHA1withRSA`, `EC`, `MD5` |
| `bank/jar/Notes.class` | Negative cases: prose naming an algorithm, `EC2`, an identifier, and a bare `RSA` in a class that uses no JCA engine class |
| `bank/jar/KeyHolder.class` | A PEM private key hard-coded in a string constant |
| `BOOT-INF/lib/legacy-crypto.jar` (`src/legacy/`) | A nested JAR, stored as Spring Boot stores them: `DESede/CBC/PKCS5Padding`, `HmacMD5` |
| `config/server-key.pem` (`members/`) | A PEM private key member |
| `config/client.p12`, `config/legacy.jks` | A PKCS#12 DER prefix and a JKS header, each followed by a marker |
| `META-INF/maven/bank/payments/pom.xml` (`members/`) | A Maven manifest member (a BouncyCastle dependency) |

**No key material.** Every key body is the base64 or the bytes of an `AEGISQ-FAKE-...-NOT-A-KEY` marker, and the key stores are not loadable. `crates/aegisq-cli/tests/artefacts_jar.rs` checks the findings and that no body, nor its base64, reaches any output format.
