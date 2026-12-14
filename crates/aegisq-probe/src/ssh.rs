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
    pub ciphers_s2c: Vec<String>,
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
    Ok(s.split(',').filter(|v| !v.is_empty()).map(str::to_string).collect())
}

/// Parse the payload of an unencrypted binary packet holding a KEXINIT.
pub fn parse_kexinit(payload: &[u8]) -> Result<KexInit, SshError> {
    if payload.first() != Some(&20) {
        return Err(SshError::Malformed("first packet is not SSH_MSG_KEXINIT"));
    }
    let mut i = 1 + 16; // message type, cookie
    let kex = name_list(payload, &mut i)?;
    let host_keys = name_list(payload, &mut i)?;
    let _ciphers_c2s = name_list(payload, &mut i)?;
    let ciphers_s2c = name_list(payload, &mut i)?;
    let _macs_c2s = name_list(payload, &mut i)?;
    let macs_s2c = name_list(payload, &mut i)?;
    Ok(KexInit { banner: String::new(), kex, host_keys, ciphers_s2c, macs_s2c })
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

/// Algorithm names that are protocol signals, not algorithms.
pub fn is_pseudo_algorithm(name: &str) -> bool {
    name.starts_with("ext-info-") || name.starts_with("kex-strict-") || name.starts_with("kex-strict@")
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
