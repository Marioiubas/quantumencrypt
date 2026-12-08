//! A SOCKS5 client (RFC 1928) for reaching allow-listed targets in
//! segmented networks, with no authentication or with username and password
//! (RFC 1929).
//!
//! The probe opens every connection for a proxied target to the proxy's one
//! address and then runs [`connect`] on it, which sends exactly these bytes
//! and nothing else before the target's own protocol starts:
//!
//! | Step | Bytes sent |
//! |---|---|
//! | greeting | `05 01 00` (no credentials) or `05 01 02` (credentials): one method, never both |
//! | authentication, only after the proxy chose `02` | `01`, the username's length and bytes, the password's length and bytes |
//! | CONNECT | `05 01 00`, then `01` and 4 address bytes (IPv4), `04` and 16 address bytes (IPv6), or `03`, the name's length and the name (domain), then the port, big-endian |
//!
//! The destination is the target's pinned address or IP host
//! (ATYP IPv4/IPv6), or otherwise its host name (ATYP domain), which the
//! proxy resolves; the probe never resolves a proxied name itself
//! (docs/ALLOWLIST.md).
//!
//! Replies are read with exact, bounded reads: two bytes for the method,
//! two for the authentication status, and at most [`MAX_REPLY`] bytes for
//! the CONNECT reply, whose length follows from its address type. Nothing
//! past the reply is read, so the target's first bytes are left for the
//! protocol that follows. Each reply must arrive whole within the connection
//! timeout. Errors are built from fixed text and numbers only, never from
//! the proxy's bytes or the credentials.

use crate::allow::Proxy;
use crate::starttls::Plaintext;
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// The SOCKS protocol version (RFC 1928).
pub const VERSION: u8 = 0x05;
/// Method: no authentication required.
pub const METHOD_NONE: u8 = 0x00;
/// Method: username and password (RFC 1929).
pub const METHOD_USERNAME_PASSWORD: u8 = 0x02;
/// The proxy accepts none of the offered methods.
pub const METHOD_NO_ACCEPTABLE: u8 = 0xff;
/// The version of the username and password subnegotiation (RFC 1929).
pub const AUTH_VERSION: u8 = 0x01;
/// The CONNECT command.
pub const CMD_CONNECT: u8 = 0x01;
/// Longest CONNECT reply: four header bytes, a domain of 255 bytes with its
/// length byte, and the port.
pub const MAX_REPLY: usize = 4 + 1 + 255 + 2;

/// Where the proxy is asked to connect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    /// ATYP 0x01 (IPv4) or 0x04 (IPv6): the target's pin or IP host.
    Ip(IpAddr),
    /// ATYP 0x03: a host name the proxy resolves.
    Domain(String),
}

/// RFC 1929 credentials, read from the environment variables a `[[proxy]]`
/// entry names, only when a target is about to be contacted through it. They
/// are never formatted: `Debug` shows neither value, and no error repeats
/// them.
pub struct Credentials {
    username: Vec<u8>,
    password: Vec<u8>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials(<not shown>)")
    }
}

impl Credentials {
    /// Each value must be 1 to 255 bytes (RFC 1929).
    pub fn new(username: impl Into<Vec<u8>>, password: impl Into<Vec<u8>>) -> Result<Self, SocksError> {
        let (username, password) = (username.into(), password.into());
        for (what, v) in [("username", &username), ("password", &password)] {
            if !(1..=255).contains(&v.len()) {
                return Err(SocksError::Credentials(format!("the {what} must be 1 to 255 bytes long")));
            }
        }
        Ok(Credentials { username, password })
    }

    /// The credentials of `proxy`, from the environment variables it names,
    /// or `None` when it names none. The error says which key's variable is
    /// unset or unusable, without the variable's name or value.
    pub fn from_env(proxy: &Proxy) -> Result<Option<Self>, SocksError> {
        let (Some(user_var), Some(pass_var)) = (&proxy.username_env, &proxy.password_env) else { return Ok(None) };
        let read = |key: &str, var: &str| match std::env::var(var) {
            Ok(v) => Ok(v),
            Err(std::env::VarError::NotPresent) => {
                Err(SocksError::Credentials(format!("proxy '{}': the variable named by {key} is not set", proxy.name)))
            }
            Err(std::env::VarError::NotUnicode(_)) => {
                Err(SocksError::Credentials(format!("proxy '{}': the variable named by {key} is not valid UTF-8", proxy.name)))
            }
        };
        let (user, pass) = (read("username_env", user_var)?, read("password_env", pass_var)?);
        Credentials::new(user, pass).map(Some).map_err(|e| SocksError::Credentials(format!("proxy '{}': {}", proxy.name, e.reason())))
    }
}

/// Why the proxy did not connect to the target.
#[derive(Debug, thiserror::Error)]
pub enum SocksError {
    /// The proxy answered within the protocol but would not connect.
    #[error("SOCKS5 proxy refused: {0}")]
    Refused(String),
    /// The proxy's bytes are not a valid SOCKS5 reply.
    #[error("SOCKS5 proxy sent a malformed reply: {0}")]
    Malformed(String),
    /// The connection failed, closed or timed out during the exchange.
    #[error("SOCKS5 exchange failed: {0}")]
    Io(String),
    /// The credentials could not be read or are not usable; nothing was sent.
    #[error("SOCKS5 credentials: {0}")]
    Credentials(String),
}

impl SocksError {
    fn reason(&self) -> &str {
        match self {
            SocksError::Refused(s) | SocksError::Malformed(s) | SocksError::Io(s) | SocksError::Credentials(s) => s,
        }
    }
}

impl From<io::Error> for SocksError {
    fn from(e: io::Error) -> Self {
        match e.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => SocksError::Io("timed out waiting for the proxy's reply".into()),
            io::ErrorKind::UnexpectedEof => SocksError::Io("the proxy closed the connection before its reply was complete".into()),
            _ => SocksError::Io(aegisq_core::finding::redact(&e.to_string())),
        }
    }
}

/// The greeting: version 5 and the one method the probe can use.
pub fn greeting(with_credentials: bool) -> [u8; 3] {
    [VERSION, 1, if with_credentials { METHOD_USERNAME_PASSWORD } else { METHOD_NONE }]
}

/// The RFC 1929 request.
pub fn auth_request(c: &Credentials) -> Vec<u8> {
    let mut b = Vec::with_capacity(3 + c.username.len() + c.password.len());
    b.push(AUTH_VERSION);
    b.push(c.username.len() as u8); // 1 to 255, checked in `Credentials::new`
    b.extend_from_slice(&c.username);
    b.push(c.password.len() as u8);
    b.extend_from_slice(&c.password);
    b
}

/// The CONNECT request for `dest` and `port`. A domain must be 1 to 255
/// bytes (allow-list host names are at most 253).
pub fn connect_request(dest: &Destination, port: u16) -> Result<Vec<u8>, SocksError> {
    let mut b = vec![VERSION, CMD_CONNECT, 0x00];
    match dest {
        Destination::Ip(IpAddr::V4(a)) => {
            b.push(0x01);
            b.extend_from_slice(&a.octets());
        }
        Destination::Ip(IpAddr::V6(a)) => {
            b.push(0x04);
            b.extend_from_slice(&a.octets());
        }
        Destination::Domain(name) => {
            if !(1..=255).contains(&name.len()) {
                return Err(SocksError::Malformed("the host name does not fit a SOCKS5 request".into()));
            }
            b.push(0x03);
            b.push(name.len() as u8);
            b.extend_from_slice(name.as_bytes());
        }
    }
    b.extend_from_slice(&port.to_be_bytes());
    Ok(b)
}

/// RFC 1928 §6: the meaning of a non-zero REP field.
pub fn reply_text(rep: u8) -> String {
    match rep {
        0x01 => "general SOCKS server failure".into(),
        0x02 => "connection not allowed by ruleset".into(),
        0x03 => "network unreachable".into(),
        0x04 => "host unreachable".into(),
        0x05 => "connection refused".into(),
        0x06 => "TTL expired".into(),
        0x07 => "command not supported".into(),
        0x08 => "address type not supported".into(),
        other => format!("unassigned reply code 0x{other:02x}"),
    }
}

fn malformed(why: impl Into<String>) -> SocksError {
    SocksError::Malformed(why.into())
}

/// Fill `buf` exactly, before `deadline`. Never reads past it.
fn read_exact_by<P: Plaintext>(s: &mut P, buf: &mut [u8], deadline: Instant) -> Result<(), SocksError> {
    let mut filled = 0;
    while filled < buf.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::from(io::ErrorKind::TimedOut).into());
        }
        s.limit_read(left)?;
        match s.read(&mut buf[filled..]) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

fn send<P: Plaintext>(s: &mut P, bytes: &[u8]) -> Result<(), SocksError> {
    s.write_all(bytes)?;
    s.flush()?;
    Ok(())
}

/// Ask the proxy on `s` to connect to `dest`:`port`, authenticating with
/// `creds` if given. On success `s` carries the target's bytes, and nothing
/// of them has been read. Every reply must arrive within `timeout`; the
/// caller restores the stream's own read timeout afterwards.
pub fn connect<P: Plaintext>(
    s: &mut P,
    dest: &Destination,
    port: u16,
    creds: Option<&Credentials>,
    timeout: Duration,
) -> Result<(), SocksError> {
    let request = connect_request(dest, port)?;
    let offered = greeting(creds.is_some());
    send(s, &offered)?;
    let mut method = [0u8; 2];
    read_exact_by(s, &mut method, Instant::now() + timeout)?;
    if method[0] != VERSION {
        return Err(malformed(format!("the method reply has version {} instead of 5", method[0])));
    }
    match (method[1], creds) {
        (METHOD_NO_ACCEPTABLE, _) => {
            return Err(SocksError::Refused(match creds {
                Some(_) => "the proxy does not accept username and password authentication".into(),
                None => "the proxy requires authentication; name its credentials with username_env and password_env".into(),
            }))
        }
        (m, _) if m != offered[2] => {
            return Err(malformed(format!("the proxy chose authentication method 0x{m:02x}, which was not offered")));
        }
        (_, Some(c)) => {
            send(s, &auth_request(c))?;
            let mut status = [0u8; 2];
            read_exact_by(s, &mut status, Instant::now() + timeout)?;
            if status[0] != AUTH_VERSION {
                return Err(malformed(format!("the authentication reply has version {} instead of 1", status[0])));
            }
            if status[1] != 0 {
                return Err(SocksError::Refused("the username and password were rejected".into()));
            }
        }
        (_, None) => {}
    }
    send(s, &request)?;
    read_connect_reply(s, Instant::now() + timeout)
}

/// Read one CONNECT reply (at most [`MAX_REPLY`] bytes, and nothing after
/// it) and judge it.
fn read_connect_reply<P: Plaintext>(s: &mut P, deadline: Instant) -> Result<(), SocksError> {
    let mut head = [0u8; 2];
    read_exact_by(s, &mut head, deadline)?;
    if head[0] != VERSION {
        return Err(malformed(format!("the CONNECT reply has version {} instead of 5", head[0])));
    }
    if head[1] != 0 {
        // The proxy may close without the rest of the reply; it is not read.
        return Err(SocksError::Refused(reply_text(head[1])));
    }
    let mut rest = [0u8; 2];
    read_exact_by(s, &mut rest, deadline)?;
    if rest[0] != 0 {
        return Err(malformed("the reserved byte of the CONNECT reply is not zero"));
    }
    let len = match rest[1] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut n = [0u8; 1];
            read_exact_by(s, &mut n, deadline)?;
            if n[0] == 0 {
                return Err(malformed("the CONNECT reply names an empty domain"));
            }
            usize::from(n[0])
        }
        other => return Err(malformed(format!("the CONNECT reply has address type 0x{other:02x}"))),
    };
    // The bound address and port: read so the target's bytes start clean,
    // and not otherwise used.
    let mut bound = [0u8; 255 + 2];
    read_exact_by(s, &mut bound[..len + 2], deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzz::ByteServer;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const T: Duration = Duration::from_secs(1);

    fn run(server: &[u8], dest: &Destination, creds: Option<&Credentials>) -> (Result<(), String>, Vec<u8>, usize) {
        let mut s = ByteServer::new(server, 1);
        let r = connect(&mut s, dest, 443, creds, T).map_err(|e| e.to_string());
        let left = s.remaining();
        (r, s.sent, left)
    }

    fn v4() -> Destination {
        Destination::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))
    }

    const OK_V4: &[u8] = &[5, 0, 0, 1, 10, 0, 0, 9, 0x04, 0x38];

    #[test]
    fn request_bytes_follow_rfc_1928_and_1929() {
        assert_eq!(greeting(false), [5, 1, 0]);
        assert_eq!(greeting(true), [5, 1, 2]);
        assert_eq!(connect_request(&v4(), 443).unwrap(), [5, 1, 0, 1, 192, 0, 2, 10, 1, 0xbb]);
        let v6 = Destination::Ip(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xa)));
        let mut want = vec![5, 1, 0, 4, 0x20, 0x01, 0x0d, 0xb8];
        want.extend([0; 11]);
        want.extend([0x0a, 0, 22]);
        assert_eq!(connect_request(&v6, 22).unwrap(), want);
        let d = Destination::Domain("inner.example".into());
        assert_eq!(connect_request(&d, 25).unwrap(), [&[5, 1, 0, 3, 13][..], b"inner.example", &[0, 25]].concat());
        assert!(connect_request(&Destination::Domain(String::new()), 1).is_err());
        assert!(connect_request(&Destination::Domain("a".repeat(256)), 1).is_err());
        let c = Credentials::new("probe", "s3cret").unwrap();
        assert_eq!(auth_request(&c), [&[1, 5][..], b"probe", &[6], b"s3cret"].concat());
    }

    #[test]
    fn a_full_exchange_reads_exactly_the_replies() {
        // No authentication; the target's first bytes follow the reply.
        let server = [&[5, 0][..], OK_V4, b"SSH-2.0-x\r\n"].concat();
        let (r, sent, left) = run(&server, &v4(), None);
        assert_eq!(r, Ok(()));
        assert_eq!(sent, [&greeting(false)[..], &connect_request(&v4(), 443).unwrap()].concat());
        assert_eq!(left, 11, "nothing after the reply is read");

        // Username and password; a domain-typed and an IPv6 bound address.
        let c = Credentials::new("u", "p").unwrap();
        let d = Destination::Domain("inner.example".into());
        for bound in [&[5, 0, 0, 3, 3, b'a', b'.', b'b', 0, 1][..], &[[5, 0, 0, 4].as_slice(), &[0; 16], &[0, 1]].concat()] {
            let server = [&[5, 2][..], &[1, 0], bound, b"T"].concat();
            let (r, sent, left) = run(&server, &d, Some(&c));
            assert_eq!(r, Ok(()));
            assert_eq!(sent, [&greeting(true)[..], &auth_request(&c), &connect_request(&d, 443).unwrap()].concat());
            assert_eq!(left, 1);
        }
    }

    #[test]
    fn refusals_are_reported_with_their_meaning() {
        let c = Credentials::new("u", "p").unwrap();
        for (server, creds, want, sent_connect) in [
            (&[5, 0xff][..], None, "requires authentication", false),
            (&[5, 0xff], Some(&c), "does not accept username and password", false),
            (&[5, 2, 1, 1], Some(&c), "username and password were rejected", false),
            (&[5, 0, 5, 2], None, "connection not allowed by ruleset", true),
            (&[5, 0, 5, 4, 0, 1, 0, 0, 0, 0, 0, 0], None, "host unreachable", true),
            (&[5, 0, 5, 0x42], None, "unassigned reply code 0x42", true),
        ] {
            let (r, sent, _) = run(server, &v4(), creds);
            let e = r.unwrap_err();
            assert!(e.starts_with("SOCKS5 proxy refused: ") && e.contains(want), "{e}");
            assert_eq!(sent.ends_with(&connect_request(&v4(), 443).unwrap()), sent_connect, "{e}");
        }
    }

    #[test]
    fn malformed_and_truncated_replies_fail_cleanly() {
        let c = Credentials::new("u", "p").unwrap();
        for (server, creds, want) in [
            (&[4, 0][..], None, "method reply has version 4"),
            (&[5, 2], None, "method 0x02, which was not offered"),
            (&[5, 0], Some(&c), "method 0x00, which was not offered"),
            (&[5, 2, 5, 0], Some(&c), "authentication reply has version 5"),
            (&[5, 0, 4, 0], None, "CONNECT reply has version 4"),
            (&[5, 0, 5, 0, 1, 1, 0, 0, 0, 0, 0, 0], None, "reserved byte"),
            (&[5, 0, 5, 0, 0, 2], None, "address type 0x02"),
            (&[5, 0, 5, 0, 0, 3, 0, 0, 0], None, "empty domain"),
            (&[], None, "closed the connection"),
            (&[5], None, "closed the connection"),
            (&[5, 0, 5, 0, 0, 1, 10, 0], None, "closed the connection"),
            (&[5, 0, 5, 0, 0, 3, 200, b'a'], None, "closed the connection"),
        ] {
            let (r, _, _) = run(server, &v4(), creds);
            let e = r.unwrap_err();
            assert!(e.contains(want), "{server:?}: {e}");
        }
    }

    #[test]
    fn the_longest_reply_is_read_and_no_more() {
        let server = [&[5, 0, 5, 0, 0, 3, 255][..], &[b'a'; 255], &[0, 1], b"rest"].concat();
        let (r, _, left) = run(&server, &v4(), None);
        assert_eq!(r, Ok(()));
        assert_eq!(left, 4);
        assert_eq!(MAX_REPLY, 7 + 255);
    }

    #[test]
    fn credentials_are_bounded_and_never_shown() {
        assert!(Credentials::new("", "p").is_err());
        assert!(Credentials::new("u", vec![b'p'; 256]).is_err());
        assert!(Credentials::new(vec![b'u'; 255], vec![b'p'; 255]).is_ok());
        let e = Credentials::new("hunter2-user", "").unwrap_err().to_string();
        assert!(!e.contains("hunter2"), "{e}");
        assert_eq!(format!("{:?}", Credentials::new("hunter2-user", "hunter2-pass").unwrap()), "Credentials(<not shown>)");
    }
}
