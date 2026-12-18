//! The PE fixtures of examples/artefacts/bin/ (formerly make_pe.py).
//!
//! Each fixture is a minimal PE32+ (x86-64) image laid out by hand, with a
//! .text section holding one `ret`, a .rdata section holding strings, and an
//! .idata section holding a real import directory (descriptors, lookup
//! tables, address tables, hint/name entries). The images are never run;
//! AegisQ reads their headers, import tables and read-only data. The output
//! is deterministic (no timestamps), so re-running leaves the committed
//! files unchanged.
//!
//! - cng-keygen.exe imports CNG (bcrypt.dll, ncrypt.dll), crypt32.dll and
//!   the legacy CryptoAPI from advapi32.dll, and holds a certificate (copied
//!   from examples/simulated-bank/pki/legacy-partner.pem) and a TEST ONLY
//!   private-key header with filler, not a key, in .rdata.
//! - plain.exe imports kernel32.dll and non-crypto advapi32.dll functions,
//!   and names crypto DLLs and functions only in strings: AegisQ must report
//!   nothing for it.

use std::path::Path;

const FILE_ALIGN: usize = 0x200;
const SECTION_ALIGN: usize = 0x1000;
const IMAGE_BASE: u64 = 0x1_4000_0000;

type Imports<'a> = [(&'a str, &'a [&'a str])];

fn align(n: usize, a: usize) -> usize {
    n.div_ceil(a) * a
}

fn u16le(out: &mut Vec<u8>, v: usize) {
    out.extend_from_slice(&u16::try_from(v).expect("u16 field").to_le_bytes());
}

fn u32le(out: &mut Vec<u8>, v: usize) {
    out.extend_from_slice(&u32::try_from(v).expect("u32 field").to_le_bytes());
}

fn u64le(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// The bytes of an import directory placed at `rva`, its size, the IAT's
/// RVA and the IAT's size.
fn import_section(rva: usize, imports: &Imports) -> (Vec<u8>, usize, usize, usize) {
    let desc_size = (imports.len() + 1) * 20;
    let lookup_sizes: Vec<usize> = imports.iter().map(|(_, f)| (f.len() + 1) * 8).collect();
    let ilt_at = desc_size;
    let iat_at = ilt_at + lookup_sizes.iter().sum::<usize>();
    let names_at = iat_at + lookup_sizes.iter().sum::<usize>();

    // Hint/name entries and DLL names, after both lookup tables.
    let mut names = Vec::new();
    let mut hint_name_rvas = Vec::new();
    let mut dll_name_rvas = Vec::new();
    for (dll, funcs) in imports {
        let mut rvas = Vec::new();
        for f in *funcs {
            if (names_at + names.len()) % 2 == 1 {
                names.push(0);
            }
            rvas.push(rva + names_at + names.len());
            names.extend_from_slice(&[0, 0]);
            names.extend_from_slice(f.as_bytes());
            names.push(0);
        }
        hint_name_rvas.push(rvas);
        dll_name_rvas.push(rva + names_at + names.len());
        names.extend_from_slice(dll.as_bytes());
        names.push(0);
    }

    let mut lookups = Vec::new();
    let mut ilt_offsets = Vec::new();
    let mut offset = 0;
    for (i, size) in lookup_sizes.iter().enumerate() {
        ilt_offsets.push(offset);
        for hn in &hint_name_rvas[i] {
            u64le(&mut lookups, *hn as u64);
        }
        u64le(&mut lookups, 0);
        offset += size;
    }
    let mut body = Vec::new();
    for (i, ilt_offset) in ilt_offsets.iter().enumerate() {
        u32le(&mut body, rva + ilt_at + ilt_offset);
        u32le(&mut body, 0);
        u32le(&mut body, 0);
        u32le(&mut body, dll_name_rvas[i]);
        u32le(&mut body, rva + iat_at + ilt_offset);
    }
    body.extend_from_slice(&[0; 20]);
    let iat_size = lookups.len();
    body.extend_from_slice(&lookups);
    body.extend_from_slice(&lookups);
    body.extend_from_slice(&names);
    (body, desc_size, rva + iat_at, iat_size)
}

fn section_header(out: &mut Vec<u8>, name: &[u8], vsize: usize, rva: usize, raw_size: usize, raw_at: usize, characteristics: usize) {
    let mut n = [0u8; 8];
    n[..name.len()].copy_from_slice(name);
    out.extend_from_slice(&n);
    for v in [vsize, rva, raw_size, raw_at, 0, 0] {
        u32le(out, v);
    }
    u16le(out, 0);
    u16le(out, 0);
    u32le(out, characteristics);
}

/// A PE32+ image with .text (one `ret`), .rdata and .idata.
pub fn pe(rdata: &[u8], imports: &Imports) -> Vec<u8> {
    let text: &[u8] = b"\xc3";
    let idata_rva = 0x2000 + align(rdata.len(), SECTION_ALIGN);
    let (idata, import_size, iat_rva, iat_size) = import_section(idata_rva, imports);
    let sections: [(&[u8], usize, &[u8], usize); 3] =
        [(b".text", 0x1000, text, 0x6000_0020), (b".rdata", 0x2000, rdata, 0x4000_0040), (b".idata", idata_rva, &idata, 0xC000_0040)];

    let headers_size = FILE_ALIGN;
    let mut raw_at = headers_size;
    let mut table = Vec::new();
    let mut body = Vec::new();
    for (name, rva, data, characteristics) in sections {
        let raw_size = align(data.len(), FILE_ALIGN);
        section_header(&mut table, name, data.len(), rva, raw_size, raw_at, characteristics);
        body.extend_from_slice(data);
        body.resize(body.len() + raw_size - data.len(), 0);
        raw_at += raw_size;
    }
    let size_of_image = align(idata_rva + idata.len(), SECTION_ALIGN);

    let mut headers = vec![0u8; 0x40];
    headers[0..2].copy_from_slice(b"MZ");
    headers[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    headers.extend_from_slice(b"PE\0\0");
    u16le(&mut headers, 0x8664);
    u16le(&mut headers, sections.len());
    for v in [0, 0, 0] {
        u32le(&mut headers, v);
    }
    u16le(&mut headers, 0xF0);
    u16le(&mut headers, 0x0022);

    let optional_at = headers.len();
    u16le(&mut headers, 0x20B); // PE32+
    headers.extend_from_slice(&[14, 0]); // linker version
    u32le(&mut headers, align(text.len(), FILE_ALIGN)); // SizeOfCode
    u32le(&mut headers, align(rdata.len(), FILE_ALIGN) + align(idata.len(), FILE_ALIGN)); // SizeOfInitializedData
    u32le(&mut headers, 0); // SizeOfUninitializedData
    u32le(&mut headers, 0x1000); // AddressOfEntryPoint
    u32le(&mut headers, 0x1000); // BaseOfCode
    u64le(&mut headers, IMAGE_BASE);
    u32le(&mut headers, SECTION_ALIGN);
    u32le(&mut headers, FILE_ALIGN);
    for v in [6, 0, 0, 0, 6, 0] {
        u16le(&mut headers, v); // OS, image and subsystem versions
    }
    u32le(&mut headers, 0); // Win32VersionValue
    u32le(&mut headers, size_of_image);
    u32le(&mut headers, headers_size);
    u32le(&mut headers, 0); // CheckSum
    u16le(&mut headers, 3); // IMAGE_SUBSYSTEM_WINDOWS_CUI
    u16le(&mut headers, 0x8160); // high-entropy VA, dynamic base, NX, terminal-server aware
    for v in [0x10_0000, 0x1000, 0x10_0000, 0x1000] {
        u64le(&mut headers, v); // stack and heap
    }
    u32le(&mut headers, 0); // LoaderFlags
    u32le(&mut headers, 16); // NumberOfRvaAndSizes
    let mut directories = [(0, 0); 16];
    directories[1] = (idata_rva, import_size);
    directories[12] = (iat_rva, iat_size);
    for (r, s) in directories {
        u32le(&mut headers, r);
        u32le(&mut headers, s);
    }
    assert_eq!(headers.len() - optional_at, 0xF0);
    headers.extend_from_slice(&table);
    assert!(headers.len() <= headers_size);
    headers.resize(headers_size, 0);
    headers.extend_from_slice(&body);
    headers
}

fn strings(items: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for s in items {
        out.extend_from_slice(s.as_bytes());
        out.push(0);
    }
    out
}

/// `(cng-keygen.exe, plain.exe)`, from the certificate at `certificate`.
pub fn fixtures(certificate: &Path) -> Result<(Vec<u8>, Vec<u8>), String> {
    let raw = std::fs::read(certificate).map_err(|e| format!("{}: {e}", certificate.display()))?;
    let text = String::from_utf8(raw).map_err(|_| format!("{}: not UTF-8", certificate.display()))?;
    // Python's read_text: universal newlines.
    let certificate = text.replace("\r\n", "\n").replace('\r', "\n");
    // TEST ONLY filler after a private-key header: not a key.
    let fake_key = "-----BEGIN EC PRIVATE KEY-----\n\
                    AEGISQTESTONLY0fakePEbody1line1notAkey2AEGISQTESTONLY0fakePEbody\n\
                    -----END EC PRIVATE KEY-----\n";
    let cng = pe(
        &strings(&["RSA", "ECDSA_P256", &certificate, fake_key]),
        &[
            (
                "bcrypt.dll",
                &[
                    "BCryptOpenAlgorithmProvider",
                    "BCryptGenerateKeyPair",
                    "BCryptFinalizeKeyPair",
                    "BCryptSignHash",
                    "BCryptGenRandom",
                    "BCryptCloseAlgorithmProvider",
                ],
            ),
            ("ncrypt.dll", &["NCryptOpenStorageProvider", "NCryptCreatePersistedKey", "NCryptFinalizeKey"]),
            ("CRYPT32.dll", &["CertOpenStore", "CryptStringToBinaryA"]),
            ("ADVAPI32.dll", &["CryptAcquireContextW", "CryptGenKey", "RegOpenKeyExW"]),
            ("KERNEL32.dll", &["ExitProcess"]),
        ],
    );
    let plain = pe(
        &strings(&["bcrypt.dll", "BCryptGenerateKeyPair", "libcrypto-3-x64.dll", "EVP_PKEY_keygen", "BEGIN PRIVATE KEY"]),
        &[("KERNEL32.dll", &["ExitProcess", "GetStdHandle", "WriteFile"]), ("ADVAPI32.dll", &["RegOpenKeyExW", "RegCloseKey"])],
    );
    Ok((cng, plain))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::repo;

    #[test]
    fn the_committed_pe_fixtures_are_what_it_writes() {
        let bin = repo().join("examples/artefacts/bin");
        let (cng, plain) = fixtures(&repo().join("examples/simulated-bank/pki/legacy-partner.pem")).unwrap();
        assert!(cng == std::fs::read(bin.join("cng-keygen.exe")).unwrap(), "cng-keygen.exe differs: run cargo xtask artefacts pe");
        assert!(plain == std::fs::read(bin.join("plain.exe")).unwrap(), "plain.exe differs: run cargo xtask artefacts pe");
    }

    #[test]
    fn the_import_directory_is_laid_out_as_the_pe_format_says() {
        // One DLL, one function, at RVA 0x3000: descriptors (2 x 20), ILT
        // (2 x 8), IAT (2 x 8), then the hint/name entry and the DLL name.
        let (b, size, iat, iat_size) = import_section(0x3000, &[("K.dll", &["F"])]);
        assert_eq!((size, iat, iat_size), (40, 0x3000 + 56, 16));
        assert_eq!(&b[0..4], &(0x3000u32 + 40).to_le_bytes()); // OriginalFirstThunk
        assert_eq!(&b[16..20], &(0x3000u32 + 56).to_le_bytes()); // FirstThunk
        assert_eq!(&b[40..48], &(0x3000u64 + 72).to_le_bytes()); // hint/name RVA
        assert_eq!(&b[56..64], &b[40..48]); // the IAT starts as a copy
        assert_eq!(&b[72..], b"\0\0F\0K.dll\0");
        assert_eq!(&b[12..16], &(0x3000u32 + 76).to_le_bytes()); // Name
    }
}
