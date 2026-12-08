#!/usr/bin/env python3
"""Write the tiny PE fixtures of examples/artefacts/bin/.

    python3 -I examples/artefacts/bin/make_pe.py [OUT_DIR]

No Windows toolchain is needed: each fixture is a minimal PE32+ (x86-64)
image laid out by hand, with a .text section holding one `ret`, a .rdata
section holding strings, and an .idata section holding a real import
directory (descriptors, lookup tables, address tables, hint/name entries).
The images are never run; AegisQ reads their headers, import tables and
read-only data. The output is deterministic (no timestamps), so re-running
the script leaves the committed files unchanged.

- cng-keygen.exe imports CNG (bcrypt.dll, ncrypt.dll), crypt32.dll and the
  legacy CryptoAPI from advapi32.dll, and holds a certificate (copied from
  examples/simulated-bank/pki/legacy-partner.pem) and a TEST ONLY private-key
  header with filler, not a key, in .rdata.
- plain.exe imports kernel32.dll and non-crypto advapi32.dll functions, and
  names crypto DLLs and functions only in strings: AegisQ must report
  nothing for it.
"""

import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent.parent
FILE_ALIGN = 0x200
SECTION_ALIGN = 0x1000
IMAGE_BASE = 0x140000000


def align(n, a):
    return (n + a - 1) // a * a


def import_section(rva, imports):
    """The bytes of an import directory placed at `rva`, its size and the IAT's place.

    `imports` is a list of (dll name, [function names]).
    """
    n = len(imports)
    desc_size = (n + 1) * 20
    lookup_sizes = [(len(funcs) + 1) * 8 for _, funcs in imports]
    ilt_at = desc_size
    iat_at = ilt_at + sum(lookup_sizes)
    names_at = iat_at + sum(lookup_sizes)

    # Hint/name entries and DLL names, after both lookup tables.
    names = bytearray()
    hint_name_rvas = []
    dll_name_rvas = []
    for dll, funcs in imports:
        rvas = []
        for f in funcs:
            if (names_at + len(names)) % 2:
                names += b"\0"
            rvas.append(rva + names_at + len(names))
            names += struct.pack("<H", 0) + f.encode() + b"\0"
        hint_name_rvas.append(rvas)
        dll_name_rvas.append(rva + names_at + len(names))
        names += dll.encode() + b"\0"

    descriptors = bytearray()
    lookups = bytearray()
    ilt_offsets = []
    offset = 0
    for i, (dll, funcs) in enumerate(imports):
        ilt_offsets.append(offset)
        for hn in hint_name_rvas[i]:
            lookups += struct.pack("<Q", hn)
        lookups += struct.pack("<Q", 0)
        offset += lookup_sizes[i]
    for i in range(n):
        ilt = rva + ilt_at + ilt_offsets[i]
        iat = rva + iat_at + ilt_offsets[i]
        descriptors += struct.pack("<IIIII", ilt, 0, 0, dll_name_rvas[i], iat)
    descriptors += b"\0" * 20
    body = bytes(descriptors) + bytes(lookups) + bytes(lookups) + bytes(names)
    return body, desc_size, rva + iat_at, len(lookups)


def section_header(name, vsize, rva, raw_size, raw_at, characteristics):
    return struct.pack("<8sIIIIIIHHI", name, vsize, rva, raw_size, raw_at, 0, 0, 0, 0, characteristics)


def pe(rdata, imports):
    """A PE32+ image with .text (one `ret`), .rdata and .idata."""
    text = b"\xc3"
    sections = [(b".text", 0x1000, text, 0x60000020), (b".rdata", 0x2000, rdata, 0x40000040)]
    idata_rva = 0x2000 + align(len(rdata), SECTION_ALIGN)
    idata, import_size, iat_rva, iat_size = import_section(idata_rva, imports)
    sections.append((b".idata", idata_rva, idata, 0xC0000040))

    headers_size = FILE_ALIGN
    raw_at = headers_size
    table = bytearray()
    body = bytearray()
    for name, rva, data, characteristics in sections:
        raw_size = align(len(data), FILE_ALIGN)
        table += section_header(name, len(data), rva, raw_size, raw_at, characteristics)
        body += data + b"\0" * (raw_size - len(data))
        raw_at += raw_size
    last_name, last_rva, last_data, _ = sections[-1]
    size_of_image = align(last_rva + len(last_data), SECTION_ALIGN)

    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    coff = b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, len(sections), 0, 0, 0, 0xF0, 0x0022)
    directories = [(0, 0)] * 16
    directories[1] = (idata_rva, import_size)
    directories[12] = (iat_rva, iat_size)
    optional = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B,  # PE32+
        14, 0,  # linker version
        align(len(text), FILE_ALIGN),  # SizeOfCode
        align(len(rdata), FILE_ALIGN) + align(len(idata), FILE_ALIGN),  # SizeOfInitializedData
        0,  # SizeOfUninitializedData
        0x1000,  # AddressOfEntryPoint
        0x1000,  # BaseOfCode
        IMAGE_BASE,
        SECTION_ALIGN,
        FILE_ALIGN,
        6, 0,  # OS version
        0, 0,  # image version
        6, 0,  # subsystem version
        0,  # Win32VersionValue
        size_of_image,
        headers_size,
        0,  # CheckSum
        3,  # IMAGE_SUBSYSTEM_WINDOWS_CUI
        0x8160,  # DllCharacteristics: high-entropy VA, dynamic base, NX, terminal-server aware
        0x100000, 0x1000, 0x100000, 0x1000,  # stack and heap
        0,  # LoaderFlags
        16,  # NumberOfRvaAndSizes
    ) + b"".join(struct.pack("<II", r, s) for r, s in directories)
    assert len(optional) == 0xF0
    headers = bytes(dos) + coff + optional + bytes(table)
    assert len(headers) <= headers_size
    return headers + b"\0" * (headers_size - len(headers)) + bytes(body)


def strings(*items):
    return b"".join(s.encode() + b"\0" for s in items)


def main():
    out = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE
    certificate = (ROOT / "examples" / "simulated-bank" / "pki" / "legacy-partner.pem").read_text()
    # TEST ONLY filler after a private-key header: not a key.
    fake_key = (
        "-----BEGIN EC PRIVATE KEY-----\n"
        "AEGISQTESTONLY0fakePEbody1line1notAkey2AEGISQTESTONLY0fakePEbody\n"
        "-----END EC PRIVATE KEY-----\n"
    )
    cng = pe(
        strings("RSA", "ECDSA_P256", certificate, fake_key),
        [
            (
                "bcrypt.dll",
                [
                    "BCryptOpenAlgorithmProvider",
                    "BCryptGenerateKeyPair",
                    "BCryptFinalizeKeyPair",
                    "BCryptSignHash",
                    "BCryptGenRandom",
                    "BCryptCloseAlgorithmProvider",
                ],
            ),
            ("ncrypt.dll", ["NCryptOpenStorageProvider", "NCryptCreatePersistedKey", "NCryptFinalizeKey"]),
            ("CRYPT32.dll", ["CertOpenStore", "CryptStringToBinaryA"]),
            ("ADVAPI32.dll", ["CryptAcquireContextW", "CryptGenKey", "RegOpenKeyExW"]),
            ("KERNEL32.dll", ["ExitProcess"]),
        ],
    )
    plain = pe(
        strings("bcrypt.dll", "BCryptGenerateKeyPair", "libcrypto-3-x64.dll", "EVP_PKEY_keygen", "BEGIN PRIVATE KEY"),
        [
            ("KERNEL32.dll", ["ExitProcess", "GetStdHandle", "WriteFile"]),
            ("ADVAPI32.dll", ["RegOpenKeyExW", "RegCloseKey"]),
        ],
    )
    (out / "cng-keygen.exe").write_bytes(cng)
    (out / "plain.exe").write_bytes(plain)


if __name__ == "__main__":
    main()
