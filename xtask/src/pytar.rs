//! Tar archives written byte for byte as Python's tarfile writes them, in
//! its USTAR, GNU and PAX formats, for the fixtures whose committed bytes
//! came from tarfile (examples/artefacts/oci). Only what those fixtures use:
//! regular files, directories, symbolic and hard links, uid and gid 0, no
//! user or group names.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    Ustar,
    Gnu,
    Pax,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Hardlink,
}

impl Kind {
    fn flag(self) -> u8 {
        match self {
            Kind::File => b'0',
            Kind::Hardlink => b'1',
            Kind::Symlink => b'2',
            Kind::Dir => b'5',
        }
    }
}

/// One member: what a tarfile.TarInfo with uid = gid = 0 and empty user and
/// group names holds.
#[derive(Clone, Debug)]
pub struct Member {
    pub name: String,
    pub kind: Kind,
    pub mode: u32,
    pub mtime: u64,
    pub link: String,
    pub data: Vec<u8>,
}

const BLOCK: usize = 512;
const RECORD: usize = 20 * BLOCK;
const POSIX_MAGIC: &[u8; 8] = b"ustar\x0000";
const GNU_MAGIC: &[u8; 8] = b"ustar  \0";

/// tarfile's stn: the bytes, cut or NUL-padded to `n`.
fn stn(out: &mut Vec<u8>, s: &[u8], n: usize) {
    let s = &s[..s.len().min(n)];
    out.extend_from_slice(s);
    out.resize(out.len() + n - s.len(), 0);
}

/// tarfile's itn for values that fit: `digits - 1` octal digits and a NUL.
fn itn(out: &mut Vec<u8>, v: u64, digits: usize) -> Result<(), String> {
    let s = format!("{v:0w$o}", w = digits - 1);
    if s.len() > digits - 1 {
        return Err(format!("{v} does not fit a {digits}-byte tar field"));
    }
    out.extend_from_slice(s.as_bytes());
    out.push(0);
    Ok(())
}

/// The fields of one header block (tarfile's info dict).
struct Fields<'a> {
    name: &'a [u8],
    mode: u32,
    size: u64,
    mtime: u64,
    flag: u8,
    link: &'a [u8],
    magic: &'a [u8; 8],
    prefix: &'a [u8],
}

/// tarfile's _create_header.
fn header(f: &Fields) -> Result<Vec<u8>, String> {
    let mut b = Vec::with_capacity(BLOCK);
    stn(&mut b, f.name, 100);
    itn(&mut b, u64::from(f.mode & 0o7777), 8)?;
    itn(&mut b, 0, 8)?; // uid
    itn(&mut b, 0, 8)?; // gid
    itn(&mut b, f.size, 12)?;
    itn(&mut b, f.mtime, 12)?;
    b.extend_from_slice(b"        ");
    b.push(f.flag);
    stn(&mut b, f.link, 100);
    b.extend_from_slice(f.magic);
    stn(&mut b, b"", 32); // uname
    stn(&mut b, b"", 32); // gname
    stn(&mut b, b"", 8); // devmajor
    stn(&mut b, b"", 8); // devminor
    stn(&mut b, f.prefix, 155);
    b.resize(BLOCK, 0);
    let sum: u32 = b.iter().map(|&x| u32::from(x)).sum();
    b[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    Ok(b)
}

/// tarfile's _create_payload: the bytes, NUL-padded to whole blocks.
fn payload(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(data);
    out.resize(out.len().div_ceil(BLOCK) * BLOCK, 0);
}

/// A `././@LongLink` (GNU) or `././@PaxHeader` (PAX) member holding `data`.
fn extension(flag: u8, magic: &[u8; 8], name: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out =
        header(&Fields { name: name.as_bytes(), mode: 0, size: data.len() as u64, mtime: 0, flag, link: b"", magic, prefix: b"" })?;
    payload(&mut out, data);
    Ok(out)
}

/// A PAX record: "<length> <keyword>=<value>\n", the length counting itself.
fn pax_record(keyword: &str, value: &str) -> String {
    let l = keyword.len() + value.len() + 3;
    let mut p = 0;
    loop {
        let n = l + p.to_string().len();
        if n == p {
            break;
        }
        p = n;
    }
    format!("{p} {keyword}={value}\n")
}

/// tarfile's _posix_split_name: the first `/` that makes both parts fit.
fn split_name(name: &str) -> Result<(&str, &str), String> {
    for (i, _) in name.match_indices('/') {
        let (prefix, rest) = (&name[..i], &name[i + 1..]);
        if prefix.len() <= 155 && rest.len() <= 100 {
            return Ok((prefix, rest));
        }
    }
    Err(format!("name is too long for ustar: {name}"))
}

/// The header blocks of `m` (TarInfo.tobuf).
pub fn header_of(m: &Member, format: Format) -> Result<Vec<u8>, String> {
    if !m.name.is_ascii() || !m.link.is_ascii() {
        return Err(format!("only ASCII names are supported: {}", m.name));
    }
    let name = if m.kind == Kind::Dir && !m.name.ends_with('/') { format!("{}/", m.name) } else { m.name.clone() };
    let size = if m.kind == Kind::File { m.data.len() as u64 } else { 0 };
    let base = |name: &str, magic: &[u8; 8], prefix: &[u8]| -> Result<Vec<u8>, String> {
        header(&Fields {
            name: name.as_bytes(),
            mode: m.mode,
            size,
            mtime: m.mtime,
            flag: m.kind.flag(),
            link: m.link.as_bytes(),
            magic,
            prefix,
        })
    };
    let mut out = Vec::new();
    match format {
        Format::Ustar => {
            if m.link.len() > 100 {
                return Err(format!("link name is too long for ustar: {}", m.link));
            }
            let (prefix, short) = if name.len() > 100 { split_name(&name)? } else { ("", name.as_str()) };
            out.extend(base(short, POSIX_MAGIC, prefix.as_bytes())?);
        }
        Format::Gnu => {
            if m.link.len() > 100 {
                out.extend(extension(b'K', GNU_MAGIC, "././@LongLink", format!("{}\0", m.link).as_bytes())?);
            }
            if name.len() > 100 {
                out.extend(extension(b'L', GNU_MAGIC, "././@LongLink", format!("{name}\0").as_bytes())?);
            }
            out.extend(base(&name, GNU_MAGIC, b"")?);
        }
        Format::Pax => {
            let mut records = String::new();
            if name.len() > 100 {
                records += &pax_record("path", &name);
            }
            if m.link.len() > 100 {
                records += &pax_record("linkpath", &m.link);
            }
            if !records.is_empty() {
                out.extend(extension(b'x', POSIX_MAGIC, "././@PaxHeader", records.as_bytes())?);
            }
            out.extend(base(&name, POSIX_MAGIC, b"")?);
        }
    }
    Ok(out)
}

/// The archive of `members`, in order, as tarfile closes it: two zero
/// blocks, then zeros to a whole 10240-byte record.
pub fn archive(members: &[Member], format: Format) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for m in members {
        out.extend(header_of(m, format)?);
        if m.kind == Kind::File {
            payload(&mut out, &m.data);
        }
    }
    out.resize(out.len() + 2 * BLOCK, 0);
    out.resize(out.len().div_ceil(RECORD) * RECORD, 0);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(name: &str, kind: Kind, link: &str, data: &[u8]) -> Member {
        Member { name: name.into(), kind, mode: 0o644, mtime: 1_767_225_600, link: link.into(), data: data.into() }
    }

    #[test]
    fn pax_record_lengths_count_themselves() {
        assert_eq!(pax_record("path", "a"), "9 path=a\n");
        // 4 + 92 + 3 = 99, plus three digits for the length itself: 102.
        let r = pax_record("path", &"x".repeat(92));
        assert_eq!(r.len(), 102);
        assert!(r.starts_with("102 "));
    }

    #[test]
    fn long_names_take_the_form_of_each_format() {
        let long = format!("{}/f", "d".repeat(120));
        let m = member(&long, Kind::File, "", b"x");
        let gnu = header_of(&m, Format::Gnu).unwrap();
        assert_eq!(gnu.len(), 3 * BLOCK);
        assert_eq!(&gnu[..13], b"././@LongLink");
        assert_eq!(gnu[156], b'L');
        assert_eq!(&gnu[BLOCK..BLOCK + long.len() + 1], format!("{long}\0").as_bytes());
        assert_eq!(&gnu[2 * BLOCK..2 * BLOCK + 100], &long.as_bytes()[..100]);
        let pax = header_of(&m, Format::Pax).unwrap();
        assert_eq!(&pax[..14], b"././@PaxHeader");
        assert_eq!(pax[156], b'x');
        let ustar = header_of(&m, Format::Ustar).unwrap();
        assert_eq!(ustar.len(), BLOCK);
        assert_eq!(&ustar[..2], b"f\0");
        assert_eq!(&ustar[345..465], "d".repeat(120).as_bytes());
    }

    #[test]
    fn checksums_and_padding_are_tarfiles() {
        let out = archive(&[member("a", Kind::File, "", b"hello")], Format::Ustar).unwrap();
        assert_eq!(out.len(), RECORD);
        let mut h = out[..BLOCK].to_vec();
        let stored = std::str::from_utf8(&h[148..154]).unwrap().to_string();
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|&x| u32::from(x)).sum();
        assert_eq!(stored, format!("{sum:06o}"));
        assert_eq!(&out[BLOCK..BLOCK + 5], b"hello");
        assert!(archive(&[member("l", Kind::Symlink, &"t".repeat(101), b"")], Format::Ustar).is_err());
    }
}
