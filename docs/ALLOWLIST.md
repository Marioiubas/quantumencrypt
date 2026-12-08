# The probe allow-list

`aegisq probe` contacts only the endpoints an operator wrote down in an
allow-list file. This document specifies that file and what the probe does
with each entry. It is part of the stability contract ([PLAN_1.0.md](PLAN_1.0.md),
"Stability contract"): protocol values, the proxy table, the address pin and
the single-address rule below do not change incompatibly within 1.x, and every
allow-list written for an earlier release keeps loading.

Only list systems you own or are explicitly authorised to assess.

## File format

TOML. Unknown keys are rejected at every level, so a misspelt key is an error,
never a silently ignored setting.

```toml
[[target]]
host = "online.bank.example"   # one host name or IP address
port = 443                      # 1 to 65535
protocol = "tls"                # see "Protocol values"
address = "203.0.113.10"        # optional: the one IP address to contact
proxy = "dmz"                   # optional: the name of a [[proxy]] entry

[[proxy]]
name = "dmz"                    # referred to by targets
protocol = "socks5"             # the only proxy protocol
host = "10.20.0.9"
port = 1080
address = "10.20.0.9"           # optional, as for targets
username_env = "AEGISQ_DMZ_USER"  # optional: names of environment variables,
password_env = "AEGISQ_DMZ_PASS"  # never the credentials themselves
```

### `[[target]]`

| Key | Required | Meaning |
|---|---|---|
| `host` | yes | One host name (labels of letters, digits and inner hyphens, at most 253 characters) or one IPv4 or IPv6 address (an IPv6 address may be written in brackets). Compared in lower case. |
| `port` | yes | 1 to 65535. |
| `protocol` | yes | One of the protocol values below. |
| `address` | no | An IPv4 or IPv6 address: the only address the probe contacts for this target (the *pin*). |
| `proxy` | no | The `name` of a `[[proxy]]` entry in the same file. |

Rejected when the file is loaded (exit code 2, nothing contacted):
- wildcards (`*`), CIDR ranges, URLs, paths, or anything else that is not one
  host name or one address;
- port 0;
- an `address` that is not an IP address, or is unspecified (`0.0.0.0`, `::`)
  or multicast (and `255.255.255.255`);
- an `address` that differs from `host` when `host` is itself an IP address;
- a `proxy` that does not name a `[[proxy]]` entry of the same file;
- the same `protocol://host:port` listed twice with a different `address` or
  `proxy` (an identical repeat is accepted and counted once);
- a file with no targets.

### Protocol values

| Value | What the probe does | Since |
|---|---|---|
| `tls` | TLS 1.3 and 1.2 handshakes with rustls ([ARCHITECTURE.md](ARCHITECTURE.md)); since 0.8, also one fixed TLS 1.0 and one TLS 1.1 ClientHello, reading only the ServerHello | 0.1 |
| `ssh` | SSH version banner, then reads the server's KEXINIT; never completes a key exchange | 0.1 |
| `smtp-starttls` | On every connection: reads the greeting, sends exactly `EHLO aegisq-probe\r\n` and, only if the EHLO reply advertises STARTTLS, exactly `STARTTLS\r\n`; after a `220` reply, the `tls` handshakes. Nothing else is sent in plain text | 0.8 |
| `ldap-starttls` | On every connection: sends exactly the 31-byte StartTLS ExtendedRequest, message ID 1 (hex `30 1d 02 01 01 77 18 80 16` followed by the ASCII OID `1.3.6.1.4.1.1466.20037`), and reads one LDAPMessage with a bounded BER parser; after an ExtendedResponse to message ID 1 with result code 0, the `tls` handshakes. Any other result code, or a notice of disconnection, is reported as `STARTTLS refused`. Nothing else is sent in plain text: no bind, no search | 0.8 |
| `postgres-starttls` | On every connection: sends exactly the 8-byte SSLRequest (hex `00 00 00 08 04 d2 16 2f`) and reads one byte; after `S`, the `tls` handshakes. `N`, or an ErrorResponse, is reported as `STARTTLS refused`. Nothing else is sent in plain text: no startup message, user or database name | 0.8 |

For the three STARTTLS protocols, data that arrives together with the
server's go-ahead, before the probe's ClientHello, is refused rather than
passed to the TLS handshake, and TLS 1.0/1.1 acceptance is not tested.

### `[[proxy]]`

| Key | Required | Meaning |
|---|---|---|
| `name` | yes | 1 to 64 characters of letters, digits, `.`, `_` and `-`, starting with a letter or digit. Unique within the file. |
| `protocol` | yes | `socks5` (RFC 1928). |
| `host`, `port`, `address` | `host` and `port` | Validated exactly as for targets. The proxy is contacted at one address by the same rule as a target. |
| `username_env`, `password_env` | no, but both or neither | Names of environment variables (letters, digits and `_`, not starting with a digit, at most 128 characters) that hold the RFC 1929 username and password. Without them the proxy is used without authentication. |

The proxy itself must be an allow-list entry: a target can only go through a
proxy declared as a `[[proxy]]` entry in the same file, which is validated
like a target (exact host, non-zero port, no wildcard, range or URL). No other
source of proxy settings is honoured: not a command-line flag, and not the
`ALL_PROXY`, `HTTPS_PROXY` or `SOCKS_PROXY` environment variables.

Credentials are never written in the allow-list. A `username` or `password`
key is rejected with an error that does not repeat its value. The values of the
named environment variables are read only when a connection through the proxy
is made, and never appear in reports, warnings or the audit log; only the
proxy's `name` does.

**Proxy support is not implemented yet.** In this version a target with a
`proxy` is loaded and validated but not contacted (outcome `skipped`); nothing
is sent to the proxy or to the target.

## Selecting targets

`aegisq probe --allow-list FILE` probes every target in file order. Targets
named on the command line must each match an entry exactly, written as
`protocol://host:port` or `host:port` (matching every protocol listed for that
endpoint). A request that matches no entry stops the run with exit code 2
before anything is contacted.

## One address per target

For each target the probe contacts exactly one IP address:

1. the pin (`address`), when present; no DNS query is made for the target;
2. otherwise `host` itself, when it is an IP address;
3. otherwise the first address the operating system's resolver returns for
   `host` (`getaddrinfo` order). The name is resolved once per target, before
   the first connection, and every connection for that target goes to that
   address. When the connection to it fails, the probe reports the target as
   unreachable; it never tries a second address.

`host`, not the address, is sent as the TLS server name (SNI) unless `host` is
an IP address.

Every finding from a target records the address contacted in its `address`
field (native JSON report, `schemas/aegisq-report.v1.schema.json`), and every
warning about a target names it.

### Through a SOCKS5 proxy

When a target has a `proxy` (from 08-05 onward):
- the proxy is contacted at one address, chosen as above from the proxy entry;
- with a pin, the CONNECT request carries the pinned address
  (ATYP 0x01 IPv4 or 0x04 IPv6), and findings record it as the `address`;
- without a pin, the CONNECT request carries `host` as a domain name
  (ATYP 0x03) and the proxy resolves it; no local DNS query is made for the
  target, findings have no `address`, and they and the audit log record that
  the target was *resolved by proxy*;
- the target is checked against the allow-list before any byte goes to the
  proxy.

## Audit log

`aegisq probe --audit-log FILE` appends one JSON object per line to `FILE` for
every target the run processes, including failures and skipped targets, and
for a command-line request the allow-list refuses. The file is opened before
any target is contacted (if it cannot be opened, the run stops with exit
code 2 and contacts nothing), in append mode, created owner-only (0600) on
Unix, and never through a symbolic link. A target that is contacted gets two
lines: an `attempt` line once its address is chosen and before any connection
is opened, and a final line when it is finished, before the next target is
started. If a line cannot be written the run stops at once with exit code 2:
an attempt that cannot be recorded is not made, so an interrupted run or a
full disk never leaves a contact unrecorded. Existing lines are never
rewritten.

| Field | Value |
|---|---|
| `timestamp` | RFC 3339 UTC time the line was written (the real clock, also under `SOURCE_DATE_EPOCH`) |
| `user` | The operating-system user from the `USER` (or `USERNAME`) environment variable, or `null`. Reported by the environment, not authenticated |
| `target` | `protocol://host:port`, as in reports, or the refused request as given (redacted and capped like evidence) |
| `address` | The IP address contacted, or `null` when none was (skipped, refused, unresolved, or resolved by a proxy) |
| `resolved_by` | `pin`, `literal` (`host` is an address), `dns`, `proxy`, or `null` |
| `proxy` | The proxy entry's `name`, or `null` |
| `outcome` | `attempt` (about to contact `address`; a final line follows unless the run was interrupted), `ok` (at least one handshake or KEXINIT succeeded), `failed` (connected, but no handshake succeeded), `unreachable` (the TCP connection failed), `unresolved` (the name resolved to no address), `skipped` (not contacted), or `refused` (not in the allow-list) |
| `detail` | A redacted reason, or `null` |

Credentials never appear in the audit log.

## Versions

- 0.1 to 0.7: `[[target]]` with `host`, `port` and `protocol` (`tls`, `ssh`).
  The probe connected to the first resolved address that accepted a
  connection, re-resolving the name for each connection.
- 0.8: `address`, `proxy`, `[[proxy]]`, the STARTTLS protocol values, one
  address per target, the `address` field in findings, and `--audit-log`.
  Files from earlier versions load unchanged
  (`tests/compat/v0.4.0/allow-list.toml`).
