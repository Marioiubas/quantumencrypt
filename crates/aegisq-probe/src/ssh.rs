//! SSH key-exchange probing.
//!
//! The probe exchanges version banners and reads the server's first packet,
//! `SSH_MSG_KEXINIT` (RFC 4253 §7.1). That packet is sent in clear text before
//! any key exchange and lists every algorithm the server will negotiate. The
//! probe then closes the connection. It never sends a KEXINIT of its own,
//! never authenticates, and never completes a key exchange.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;

/// Our identification string (RFC 4253 §4.2).
pub const CLIENT_BANNER: &str = "SSH-2.0-AegisQ_probe";
/// Upper bound on the KEXINIT packet we accept.
const MAX_PACKET: usize = 64 * 1024;
const MAX_PRE_BANNER_LINES: usize = 32;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KexInit {
    pub banner: String,
    pub kex: Vec<String>,
    pub host_keys: Vec<String>,
    /// Client to server. A weak cipher or MAC offered in one direction only
    /// is still offered (AQ-10).
    pub ciphers_c2s: Vec<String>,
    pub ciphers_s2c: Vec<String>,
    pub macs_c2s: Vec<String>,
    pub macs_s2c: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum SshError {
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("not an SSH-2 server: {0}")]
    NotSsh(String),
    #[error("malformed KEXINIT: {0}")]
    Malformed(&'static str),
}

/// Read the server banner, skipping any lines sent before it.
fn read_banner(r: &mut impl BufRead) -> Result<String, SshError> {
    for _ in 0..MAX_PRE_BANNER_LINES {
        let mut line = Vec::new();
        r.by_ref().take(256).read_until(b'\n', &mut line)?;
        if line.is_empty() {
            return Err(SshError::NotSsh("connection closed before the version banner".into()));
        }
        let s = String::from_utf8_lossy(&line).trim_end().to_string();
        if s.starts_with("SSH-2.0-") || s.starts_with("SSH-1.99-") {
            return Ok(s);
        }
        if s.starts_with("SSH-") {
            return Err(SshError::NotSsh(format!("unsupported protocol version '{}'", aegisq_core::finding::redact(&s))));
        }
    }
    Err(SshError::NotSsh("no version banner".into()))
}

fn name_list(p: &[u8], i: &mut usize) -> Result<Vec<String>, SshError> {
    let len_bytes = p.get(*i..*i + 4).ok_or(SshError::Malformed("truncated name-list length"))?;
    let len = u32::from_be_bytes(len_bytes.try_into().unwrap()) as usize;
    let raw = p.get(*i + 4..*i + 4 + len).ok_or(SshError::Malformed("truncated name-list"))?;
    *i += 4 + len;
    // RFC 4251 §5 and §6: algorithm names are printable US-ASCII with no
    // whitespace or control characters, and commas only separate names.
    // Anything else is refused, so a hostile server cannot smuggle a newline
    // or another directive into the text that `ssh_findings` re-parses.
    if !raw.iter().all(|b| (0x21..=0x7e).contains(b)) {
        return Err(SshError::Malformed("name-list has a character outside printable US-ASCII"));
    }
    let s = std::str::from_utf8(raw).map_err(|_| SshError::Malformed("name-list is not ASCII"))?;
    if s.is_empty() {
        return Ok(Vec::new());
    }
    // A name is never empty: no leading, trailing or doubled comma (AQ-10).
    if s.split(',').any(str::is_empty) {
        return Err(SshError::Malformed("name-list has an empty name"));
    }
    Ok(s.split(',').map(str::to_string).collect())
}

/// Parse the payload of an unencrypted binary packet holding a KEXINIT.
pub fn parse_kexinit(payload: &[u8]) -> Result<KexInit, SshError> {
    if payload.first() != Some(&20) {
        return Err(SshError::Malformed("first packet is not SSH_MSG_KEXINIT"));
    }
    if payload.len() < 1 + 16 {
        return Err(SshError::Malformed("truncated cookie"));
    }
    let mut i = 1 + 16; // message type, cookie
    let kex = name_list(payload, &mut i)?;
    let host_keys = name_list(payload, &mut i)?;
    let ciphers_c2s = name_list(payload, &mut i)?;
    let ciphers_s2c = name_list(payload, &mut i)?;
    let macs_c2s = name_list(payload, &mut i)?;
    let macs_s2c = name_list(payload, &mut i)?;
    // All ten lists are read, not six (AQ-10). Every algorithm list but the
    // languages must name at least one algorithm.
    let compression_c2s = name_list(payload, &mut i)?;
    let compression_s2c = name_list(payload, &mut i)?;
    let _languages_c2s = name_list(payload, &mut i)?;
    let _languages_s2c = name_list(payload, &mut i)?;
    let lists = [&kex, &host_keys, &ciphers_c2s, &ciphers_s2c, &macs_c2s, &macs_s2c, &compression_c2s, &compression_s2c];
    if lists.iter().any(|l| l.is_empty()) {
        return Err(SshError::Malformed("an algorithm name-list is empty"));
    }
    // boolean first_kex_packet_follows, uint32 reserved, then nothing.
    let tail = payload.get(i..).unwrap_or_default();
    match tail.len() {
        0..5 => return Err(SshError::Malformed("truncated after the name-lists")),
        5 => {}
        _ => return Err(SshError::Malformed("trailing bytes after the reserved field")),
    }
    if tail[0] > 1 {
        return Err(SshError::Malformed("first_kex_packet_follows is not a boolean"));
    }
    Ok(KexInit { banner: String::new(), kex, host_keys, ciphers_c2s, ciphers_s2c, macs_c2s, macs_s2c })
}

/// Read one unencrypted binary packet (RFC 4253 §6) and return its payload.
fn read_packet(r: &mut impl Read) -> Result<Vec<u8>, SshError> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if !(5..=MAX_PACKET).contains(&len) {
        return Err(SshError::Malformed("implausible packet length"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    let padding = body[0] as usize;
    if padding + 1 > len {
        return Err(SshError::Malformed("padding longer than packet"));
    }
    // RFC 4253 §6: at least four bytes of padding, and the whole packet a
    // multiple of eight bytes before any cipher is agreed (AQ-10).
    if padding < 4 {
        return Err(SshError::Malformed("padding shorter than four bytes"));
    }
    if !(len + 4).is_multiple_of(8) {
        return Err(SshError::Malformed("packet length is not a multiple of 8"));
    }
    Ok(body[1..len - padding].to_vec())
}

/// Read what the server sends first: its banner, then its KEXINIT packet.
pub(crate) fn read_kexinit(r: &mut impl BufRead) -> Result<KexInit, SshError> {
    let banner = read_banner(r)?;
    let payload = read_packet(r)?;
    let mut k = parse_kexinit(&payload)?;
    k.banner = banner;
    Ok(k)
}

/// Probe one connected stream.
///
/// The banner and the KEXINIT must arrive within one timeout (the stream's
/// read timeout), not one timeout per read: a server sending a byte at a
/// time could otherwise hold the probe for days (AQ-07).
pub fn probe_stream(mut stream: TcpStream) -> Result<KexInit, SshError> {
    let until = crate::legacy::deadline(&stream);
    let mut io = crate::legacy::ByDeadline { s: &mut stream, until };
    io.write_all(format!("{CLIENT_BANNER}\r\n").as_bytes())?;
    let k = read_kexinit(&mut BufReader::new(&mut io))?;
    let _ = stream.shutdown(std::net::Shutdown::Both);
    Ok(k)
}

/// Names that are protocol signals, not algorithms: RFC 8308 section 2.1, and
/// the strict key exchange of OpenSSH under its two names. By the whole name:
/// what else a server puts after such a prefix is reported as any name is.
pub fn is_pseudo_algorithm(name: &str) -> bool {
    const SIGNALS: [&str; 6] =
        ["ext-info-c", "ext-info-s", "kex-strict-c-v00@openssh.com", "kex-strict-s-v00@openssh.com", "kex-strict-c", "kex-strict-s"];
    SIGNALS.contains(&name)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// AQ-07: a server that sends its banner one byte at a time is cut off
    /// at one read timeout for the whole exchange, not one per read.
    #[test]
    fn a_trickling_banner_is_cut_off_at_one_timeout() {
        use std::time::{Duration, Instant};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            // 150 pre-banner bytes, one every 50 ms (7.5 s in all).
            for _ in 0..150 {
                if c.write_all(b"x").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(400))).unwrap();
        let started = Instant::now();
        let r = probe_stream(s);
        let took = started.elapsed();
        assert!(r.is_err(), "{r:?}");
        assert!(took < Duration::from_secs(2), "took {took:?}");
        let _ = server.join();
    }

    fn put_list(out: &mut Vec<u8>, list: &str) {
        out.extend((list.len() as u32).to_be_bytes());
        out.extend(list.as_bytes());
    }

    /// An unencrypted binary packet carrying a KEXINIT.
    pub(crate) fn kexinit_packet(kex: &str, hostkeys: &str, ciphers: &str, macs: &str) -> Vec<u8> {
        let mut payload = vec![20u8];
        payload.extend([7u8; 16]);
        for l in [kex, hostkeys, ciphers, ciphers, macs, macs, "none", "none", "", ""] {
            put_list(&mut payload, l);
        }
        payload.push(0);
        payload.extend([0u8; 4]);
        let mut padding = 8 - ((payload.len() + 5) % 8);
        if padding < 4 {
            padding += 8;
        }
        let len = 1 + payload.len() + padding;
        let mut pkt = (len as u32).to_be_bytes().to_vec();
        pkt.push(padding as u8);
        pkt.extend(payload);
        pkt.extend(vec![0u8; padding]);
        pkt
    }

    #[test]
    fn parses_a_kexinit() {
        let pkt =
            kexinit_packet("mlkem768x25519-sha256,curve25519-sha256,ext-info-s", "ssh-ed25519", "aes256-gcm@openssh.com", "hmac-sha2-256");
        let payload = read_packet(&mut &pkt[..]).unwrap();
        let k = parse_kexinit(&payload).unwrap();
        assert_eq!(k.kex, ["mlkem768x25519-sha256", "curve25519-sha256", "ext-info-s"]);
        assert_eq!(k.host_keys, ["ssh-ed25519"]);
        assert_eq!(k.ciphers_s2c, ["aes256-gcm@openssh.com"]);
        assert!(is_pseudo_algorithm("ext-info-s") && is_pseudo_algorithm("kex-strict-s-v00@openssh.com"));
        for name in ["ext-info-s-diffie-hellman-group1-sha1", "kex-strict-s-v00@openssh.com-rsa1024", "kex-strict@x", "ext-info-"] {
            assert!(!is_pseudo_algorithm(name), "{name}");
        }
    }

    #[test]
    fn rejects_malformed_input() {
        assert!(read_packet(&mut &[0u8, 0, 0, 1, 0][..]).is_err());
        assert!(read_packet(&mut &[0xffu8, 0xff, 0xff, 0xff][..]).is_err());
        assert!(parse_kexinit(&[21, 0, 0]).is_err());
        let mut truncated = vec![20u8];
        truncated.extend([0u8; 16]);
        truncated.extend(1000u32.to_be_bytes());
        assert!(parse_kexinit(&truncated).is_err());
        let mut r = &b"HTTP/1.1 400 Bad Request\r\n"[..];
        assert!(read_banner(&mut BufReader::new(&mut r)).is_err());
        let mut r = &b"SSH-1.5-old\r\n"[..];
        assert!(read_banner(&mut BufReader::new(&mut r)).is_err());
        let mut r = &b"welcome\r\nSSH-2.0-OpenSSH_9.9\r\n"[..];
        assert_eq!(read_banner(&mut BufReader::new(&mut r)).unwrap(), "SSH-2.0-OpenSSH_9.9");
    }

    /// A KEXINIT payload of ten name-lists and the given tail (the
    /// first_kex_packet_follows byte and the reserved word).
    fn payload(lists: [&str; 10], tail: &[u8]) -> Vec<u8> {
        let mut p = vec![20u8];
        p.extend([7u8; 16]);
        for l in lists {
            put_list(&mut p, l);
        }
        p.extend(tail);
        p
    }

    const GOOD: [&str; 10] =
        ["curve25519-sha256", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""];

    /// AQ-10: every one of the ten name-lists is read, the payload ends
    /// with the boolean and reserved word and nothing after them, and no
    /// name is empty. The parser used to stop after the sixth list.
    #[test]
    fn aq_10_the_kexinit_structure_is_checked_whole() {
        assert!(parse_kexinit(&payload(GOOD, &[0, 0, 0, 0, 0])).is_ok());
        let refused = |p: Vec<u8>, why: &str| {
            let e = parse_kexinit(&p).expect_err(why).to_string();
            assert!(e.contains(why), "expected {why:?}: {e}");
        };
        // Only six lists: the old parser accepted this.
        let mut six = vec![20u8];
        six.extend([7u8; 16]);
        for l in &GOOD[..6] {
            put_list(&mut six, l);
        }
        refused(six, "truncated name-list");
        refused(payload(GOOD, &[0]), "truncated after the name-lists");
        refused(payload(GOOD, &[0, 0, 0, 0, 0, 9]), "trailing bytes");
        refused(payload(GOOD, &[2, 0, 0, 0, 0]), "first_kex_packet_follows");
        for (at, bad) in [(0, "a,,b"), (2, ",aes128-ctr"), (4, "hmac-sha2-256,"), (6, "")] {
            let mut lists = GOOD;
            lists[at] = bad;
            refused(payload(lists, &[0, 0, 0, 0, 0]), "empty");
        }
    }

    /// AQ-10: the packet's padding is at least four bytes and the packet a
    /// multiple of eight bytes long (RFC 4253 §6).
    #[test]
    fn aq_10_packet_padding_and_alignment_are_checked() {
        let good = kexinit_packet("curve25519-sha256", "ssh-ed25519", "aes128-ctr", "hmac-sha2-256");
        assert!(read_packet(&mut &good[..]).is_ok());
        // Padding of 3: the old reader accepted it.
        let mut short = 12u32.to_be_bytes().to_vec();
        short.push(3);
        short.extend([20u8; 8]);
        short.extend([0u8; 3]);
        let e = read_packet(&mut &short[..]).unwrap_err().to_string();
        assert!(e.contains("padding"), "{e}");
        // 4 + 13 bytes: not a multiple of eight.
        let mut odd = 13u32.to_be_bytes().to_vec();
        odd.push(4);
        odd.extend([20u8; 8]);
        odd.extend([0u8; 4]);
        let e = read_packet(&mut &odd[..]).unwrap_err().to_string();
        assert!(e.contains("multiple of 8"), "{e}");
    }

    #[test]
    fn names_outside_printable_ascii_are_refused() {
        // A newline would let a server inject a directive line into the text
        // that ssh_findings re-parses; spaces, tabs, DEL and non-ASCII are
        // equally outside RFC 4251's alphabet.
        for bad in ["curve25519-sha256\nCiphers 3des-cbc", "a b", "a\tb", "a\u{7f}", "kyber\u{e9}", "a\r"] {
            let pkt = kexinit_packet(bad, "ssh-ed25519", "aes256-gcm@openssh.com", "hmac-sha2-256");
            let payload = read_packet(&mut &pkt[..]).unwrap();
            assert!(parse_kexinit(&payload).is_err(), "{bad:?} was accepted");
            let pkt = kexinit_packet("curve25519-sha256", "ssh-ed25519", bad, "hmac-sha2-256");
            let payload = read_packet(&mut &pkt[..]).unwrap();
            assert!(parse_kexinit(&payload).is_err(), "{bad:?} was accepted in the cipher list");
        }
    }
}
