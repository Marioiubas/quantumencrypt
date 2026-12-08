#!/usr/bin/env python3
"""Build the JAR fixture examples/artefacts/jar/bank-payments.jar.

The JAR is committed; this script documents and reproduces it. It compiles the
tiny Java sources under src/ with javac (--release 8, so any JDK from 9 on
works) and writes the archives with Python's zipfile: entries sorted, a fixed
timestamp and fixed permissions, so a rebuild with the same JDK gives the same
bytes.

    python3 -I examples/artefacts/jar/build.py

Layout of bank-payments.jar (what crates/aegisq-cli/tests/artefacts_jar.rs
expects):

    META-INF/MANIFEST.MF
    META-INF/maven/bank/payments/pom.xml   a Maven manifest (bcprov dependency)
    bank/jar/PaymentCrypto.class           JCA names as string constants
    bank/jar/Notes.class                   negative cases (prose, EC2, a bare
                                           name with no JCA engine class)
    bank/jar/KeyHolder.class               a PEM private key in a constant
    BOOT-INF/lib/legacy-crypto.jar         a nested JAR (stored, like Spring
                                           Boot): DESede and HmacMD5
    config/server-key.pem                  a PEM private key (fake body)
    config/client.p12                      a PKCS#12 prefix and a fake body
    config/legacy.jks                      a JKS header and a fake body

Nothing here is key material: every "key" body is the base64 or the bytes of
an AEGISQ-FAKE-...-NOT-A-KEY marker, so the tests can assert that neither the
body nor its base64 reaches any output. The PKCS#12 and JKS members carry
only the magic bytes or the DER prefix AegisQ recognises, followed by the
marker; they are not loadable key stores.
"""

import pathlib
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE / "bank-payments.jar"
DATE = (2026, 1, 1, 0, 0, 0)

MANIFEST = b"Manifest-Version: 1.0\r\nCreated-By: aegisq examples/artefacts/jar/build.py\r\n\r\n"

# PKCS#12 (RFC 7292): PFX ::= SEQUENCE { version INTEGER (3), authSafe
# ContentInfo ::= SEQUENCE { contentType OID pkcs7-data, ... } ... }. The
# lengths are consistent with the bytes that follow, which are a marker.
P12_BODY = b"AEGISQ-FAKE-PKCS12-BODY-NOT-A-KEY"
P12_OID_DATA = bytes.fromhex("06092a864886f70d010701")


def der(tag, content):
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    elif n < 0x100:
        length = bytes([0x81, n])
    else:
        length = bytes([0x82, n >> 8, n & 0xFF])
    return bytes([tag]) + length + content


def fake_pkcs12():
    auth_safe = der(0x30, P12_OID_DATA + der(0xA0, der(0x04, P12_BODY)))
    return der(0x30, der(0x02, b"\x03") + auth_safe)


def fake_jks():
    # JKS: magic 0xFEEDFEED, version 2, entry count 1, then a fake body.
    return bytes.fromhex("feedfeed" "00000002" "00000001") + b"AEGISQ-FAKE-JKS-BODY-NOT-A-KEY"


def javac(src, out):
    sources = sorted(str(p) for p in src.rglob("*.java"))
    subprocess.run(["javac", "--release", "8", "-Xlint:-options", "-d", str(out), *sources], check=True)


def entry(name, compress):
    info = zipfile.ZipInfo(name, DATE)
    info.compress_type = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED
    info.external_attr = 0o644 << 16
    info.create_system = 3
    return info


def write_jar(path, members, compress=True):
    with zipfile.ZipFile(path, "w") as z:
        for name in sorted(members):
            data, member_compress = members[name]
            z.writestr(entry(name, compress and member_compress), data)


def classes(root):
    return {p.relative_to(root).as_posix(): (p.read_bytes(), True) for p in sorted(root.rglob("*.class"))}


def main():
    if shutil.which("javac") is None:
        sys.exit("javac not found: a JDK (9 or later) is needed to rebuild the fixture")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        javac(HERE / "src" / "legacy", tmp / "legacy")
        javac(HERE / "src" / "app", tmp / "app")

        legacy = tmp / "legacy-crypto.jar"
        write_jar(legacy, {"META-INF/MANIFEST.MF": (MANIFEST, True), **classes(tmp / "legacy")})

        members = {"META-INF/MANIFEST.MF": (MANIFEST, True), **classes(tmp / "app")}
        for p in sorted((HERE / "members").rglob("*")):
            if p.is_file():
                members[p.relative_to(HERE / "members").as_posix()] = (p.read_bytes(), True)
        # Nested JARs are stored, not deflated again, as Spring Boot does.
        members["BOOT-INF/lib/legacy-crypto.jar"] = (legacy.read_bytes(), False)
        members["config/client.p12"] = (fake_pkcs12(), True)
        members["config/legacy.jks"] = (fake_jks(), True)
        write_jar(OUT, members)
    print(f"wrote {OUT.relative_to(HERE.parent.parent.parent)} ({OUT.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
