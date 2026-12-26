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

A file larger than 1 MiB, or with more than 4,096 `[[target]]` or 64
`[[proxy]]` entries, is refused (exit 2) before any entry is checked.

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
| `host` | yes | One host name (labels of letters, digits and inner hyphens, at most 253 characters) or one IPv4 or IPv6 address (an IPv6 address may be written in brackets). Compared in lower case; an IP address is kept in its canonical spelling (RFC 5952 for IPv6), so `2001:DB8:0:0::A` and `2001:db8::a` are one endpoint, and a request matches whichever spelling it uses. An IPv4-mapped IPv6 address (`::ffff:10.0.0.5`) is that IPv4 address (`10.0.0.5`), which is where a connection to it goes. |
| `port` | yes | 1 to 65535. |
| `protocol` | yes | One of the protocol values below. |
| `address` | no | An IPv4 or IPv6 address: the only address the probe contacts for this target (the *pin*). |
| `proxy` | no | The `name` of a `[[proxy]]` entry in the same file. |

Rejected when the file is loaded (exit code 2, nothing contacted):
- wildcards (`*`), CIDR ranges, URLs, paths, or anything else that is not one
  host name or one address;
- port 0;
- an `address` that is not an IP address;
- a `host` or `address` that is an IP address but does not name one host:
  unspecified (`0.0.0.0`, `::`), multicast, or `255.255.255.255`, also when
  written as an IPv4-mapped IPv6 address;
- an `address` that differs from `host` when `host` is itself an IP address;
- a `proxy` that does not name a `[[proxy]]` entry of the same file;
- the same `protocol://host:port` listed twice with a different `address` or
  `proxy` (an identical repeat is accepted and counted once);
- a file with no targets.

The error names the entry, or the line and column, and what was expected
there. It does not repeat the value found, since a credential written in the
wrong place is a likely mistake. Only a proxy's name, an address that
contradicts an address used as `host`, and an unknown key that looks like a
key (at most 24 lower-case letters, `_` and `-`) are shown.

### Protocol values

| Value | What the probe does | Since |
|---|---|---|
| `tls` | Six TLS handshakes with rustls ([ARCHITECTURE.md](ARCHITECTURE.md)), then one fixed TLS 1.2 ClientHello, reading only the ServerHello and the Certificate message, which TLS 1.2 sends in the clear; since 0.8, also one fixed TLS 1.0 and one TLS 1.1 ClientHello, read the same way. When all certificates seen are of one kind of key (RSA or elliptic curve), at most two more connections ask for one of the other kind: a TLS 1.2 ClientHello with the suites of that kind alone, and a TLS 1.3 handshake with its signature algorithms alone; or, for a server that accepts neither, the TLS 1.0 and TLS 1.1 ClientHellos with the suites of that kind alone. So nine to eleven connections | 0.1 |
| `ssh` | SSH version banner, then reads the server's KEXINIT; never completes a key exchange | 0.1 |
| `smtp-starttls` | On every connection: reads the greeting, sends exactly `EHLO aegisq-probe\r\n` and, only if the EHLO reply advertises STARTTLS, exactly `STARTTLS\r\n`; after a `220` reply, the `tls` handshakes and TLS 1.2 ClientHellos. Nothing else is sent in plain text | 0.8 |
| `ldap-starttls` | On every connection: sends exactly the 31-byte StartTLS ExtendedRequest, message ID 1 (hex `30 1d 02 01 01 77 18 80 16` followed by the ASCII OID `1.3.6.1.4.1.1466.20037`), and reads one LDAPMessage with a bounded BER parser; after an ExtendedResponse to message ID 1 with result code 0, the `tls` handshakes and TLS 1.2 ClientHellos. Any other result code, or a notice of disconnection, is reported as `STARTTLS refused`. Nothing else is sent in plain text: no bind, no search | 0.8 |
| `postgres-starttls` | On every connection: sends exactly the 8-byte SSLRequest (hex `00 00 00 08 04 d2 16 2f`) and reads one byte; after `S`, the `tls` handshakes and TLS 1.2 ClientHellos. `N`, or an ErrorResponse, is reported as `STARTTLS refused`. Nothing else is sent in plain text: no startup message, user or database name | 0.8 |

For the three STARTTLS protocols, data that arrives together with the
server's go-ahead, before the probe's ClientHello, is refused rather than
passed to the TLS handshake, and TLS 1.0/1.1 acceptance is not tested. The
report says so, and counts a classical key exchange as still offered.

An answer in an older version than the one offered (SSL 3.0, TLS 1.0 or
TLS 1.1) to any of these is reported as what it is, a `probe.tls.version`
finding, with every protocol. So is an SSH banner that names SSH 1
(`SSH-1.99-` or `SSH-1.5-`), as `probe.ssh.version`.

### `[[proxy]]`

| Key | Required | Meaning |
|---|---|---|
| `name` | yes | 1 to 64 characters of letters, digits, `.`, `_` and `-`, starting with a letter or digit. Unique within the file. |
| `protocol` | yes | `socks5` (RFC 1928). |
| `host`, `port`, `address` | `host` and `port` | Validated exactly as for targets. The proxy is contacted at one address by the same rule as a target. |
| `username_env`, `password_env` | no, but both or neither | Names of environment variables (letters, digits and `_`, not starting with a digit, at most 128 characters) that hold the RFC 1929 username and password. Without them the proxy is used without authentication. A proxy with credentials must have an `address` pin or an IP address as its `host` (refused at load otherwise): RFC 1929 sends the credentials in clear text, so the address they go to must not be decided by a DNS answer. |

The proxy itself must be an allow-list entry: a target can only go through a
proxy declared as a `[[proxy]]` entry in the same file, which is validated
like a target (exact host, non-zero port, no wildcard, range or URL). No other
source of proxy settings is honoured: not a command-line flag, and not the
`ALL_PROXY`, `HTTPS_PROXY` or `SOCKS_PROXY` environment variables.

Credentials are never written in the allow-list. A `username` or `password`
key is rejected with an error that does not repeat its value. The values of the
named environment variables are read only when a target is about to be
contacted through the proxy (once per target, held in memory only while that
target is probed), and never appear in reports, warnings or the audit log;
only the proxy's `name` does. If the proxy or the target sends them back (in a
banner, an error text, a certificate name or an algorithm name), they are
replaced with `[REDACTED]`: each value in full, and any part of at least 8
characters, whatever the case. A value of fewer than 4 characters is replaced
only as a word of its own, and an encoded or reversed copy is not recognised.
If a named variable is unset, not UTF-8, empty
or longer than 255 bytes, the target is not contacted (outcome `skipped`) and
nothing is sent to the proxy; the warning says which key's variable is at
fault without naming the variable or its value. RFC 1929 sends the username
and password to the proxy in clear text, so use credentials that are only
for the proxy, on a network segment you trust.

Since 0.8 (08-05) targets with a `proxy` are probed through it; see
[Through a SOCKS5 proxy](#through-a-socks5-proxy).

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
   `host` (`getaddrinfo` order). A name with a dot in it is looked up as a
   full name (with a final dot, unless the hosts file, `/etc/hosts` on Unix,
   lists it), so that the resolver's search list cannot complete it to
   another name; a name
   without a dot is completed as usual. The name is resolved once per target, before
   the first connection, and every connection for that target goes to that
   address. When the first connection to it fails, the probe reports the
   target as unreachable; it never tries a second address. An answer that would be
   refused as a pin (`0.0.0.0`, a multicast address) makes the target
   `unresolved`.

Everything done for one target, from resolving its name to the last reply,
must finish within four timeouts (`--timeout`). A lookup that takes longer
makes the target `unresolved`. The operating system's resolver cannot be
interrupted, so the lookup goes on in the background until it returns or the
run ends; once 64 lookups of a run are left waiting, further names are not
looked up and their targets are `unresolved`.

What was observed is kept, whatever happens to the target's later
connections. A check whose connection is refused, or that the budget leaves no
time for, is reported as *not determined*, with a warning. When no handshake
succeeded before that, the target is `failed`.

## What could not be checked

Since 1.1 the report's `coverage` says whether every target was checked in
full. Each of these makes it incomplete (`complete: false`,
`evidence_status: "inconclusive"`) and is listed under `coverage_failures`
with the target:

| Kind | Meaning |
|---|---|
| `target-not-checked` | Nothing was learnt about the target: it was not contacted, not reached, or completed no handshake. |
| `check-not-determined` | A group or a version got no answer that says whether it is accepted. |
| `certificate-not-read` | A certificate the server sent could not be read, or only in part, or the server chose TLS 1.2 without the probe seeing its certificate. |
| `names-not-read` | An SSH server listed more than 256 different algorithm names; the rest are not reported one by one. |

`probe --fail-on LEVEL` exits 1 for an incomplete probe, as `scan` does for an
incomplete scan. `--fail-on-incomplete` does so without a level, and
`--allow-incomplete` leaves the exit status to the findings; the report still
says what is missing. `aegisq diff` does not count a finding as resolved when
the later report does not show that its target was checked in full.

`host`, not the address, is sent as the TLS server name (SNI) unless `host` is
an IP address.

Every finding from a target records the address contacted in its `address`
field (native JSON report, `schemas/aegisq-report.v1.schema.json`), and every
warning about a target names it.

### Through a SOCKS5 proxy

When a target has a `proxy` (since 0.8):
- the proxy is contacted at one address, chosen as above from the proxy entry
  (its pin, its host when that is an address, or the first address its name
  resolves to, once per target); every connection for the target goes to it;
- with a pin, the CONNECT request carries the pinned address
  (ATYP 0x01 IPv4 or 0x04 IPv6), and findings record it as the `address`; a
  `host` that is itself an IP address is sent the same way (`resolved_by`
  `literal`);
- otherwise the CONNECT request carries `host` as a domain name
  (ATYP 0x03) and the proxy resolves it; no local DNS query is made for the
  target, findings have no `address`, and they and the audit log record that
  the target was *resolved by proxy*;
- the target is checked against the allow-list before any byte goes to the
  proxy: the proxy used is always the target's own entry, and a command-line
  request that matches no entry stops the run (exit 2) before anything is
  contacted;
- every finding from the target carries a note naming the proxy, its address
  and either the address it was asked to connect to or that it resolved the
  name.

On each connection the probe sends the proxy exactly these bytes, and nothing
else before the target's own protocol starts (`crates/aegisq-probe/src/socks.rs`):

| Step | Bytes |
|---|---|
| Greeting | `05 01 00` without credentials, `05 01 02` with them: one method, never both |
| Authentication (RFC 1929), only after the proxy chose `02` | `01`, the username's length and bytes, the password's length and bytes |
| CONNECT | `05 01 00`, then `01` and the 4 address bytes, `04` and the 16 address bytes, or `03`, the name's length and the name; then the port, big-endian |

The replies are read with exact, bounded reads (2 bytes, 2 bytes, and at most
262 bytes for the CONNECT reply, whose length follows from its address type),
each within the connection timeout, and nothing after them, so the target's
first bytes are left for its protocol. A proxy that refuses (no acceptable
method, rejected credentials, or a non-zero reply code such as *connection not
allowed by ruleset* or *host unreachable*), sends a malformed reply or does
not answer in time makes the target `unreachable`, with the reason in a
warning that names the proxy. The probe uses only CONNECT: never BIND, UDP
ASSOCIATE or GSSAPI authentication.

## Audit log

`aegisq probe --audit-log FILE` appends one JSON object per line to `FILE` for
every target the run processes, including failures and skipped targets, and
for each command-line request the allow-list refuses. The file is opened before
any target is contacted (if it cannot be opened, the run stops with exit
code 2 and contacts nothing), in append mode, created owner-only (0600) on
Unix (an existing file keeps its mode: set it yourself if the log is shared),
and never through a symbolic link. A target that is contacted gets two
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
| `target` | `protocol://host:port`, as in reports, or the refused request (known kinds of tokens masked, at most 256 characters) |
| `address` | The IP address contacted (through a proxy: the address the proxy was asked to connect to), or `null` when none was (skipped, refused, unresolved, or resolved by a proxy) |
| `resolved_by` | `pin`, `literal` (`host` is an address), `dns`, `proxy`, or `null` |
| `proxy` | The proxy entry's `name`, or `null` |
| `proxy_address` | The one IP address of the proxy the probe connected to, or `null` (since 0.8, 08-05) |
| `outcome` | `attempt` (about to contact `address`; a final line follows unless the run was interrupted), `ok` (at least one handshake or KEXINIT succeeded), `failed` (connected, but no handshake succeeded; a TLS 1.2 ServerHello or a certificate it did send is still reported), `unreachable` (the TCP connection failed, or the proxy did not connect to the target), `unresolved` (the name, or the proxy's name, resolved to no usable address, or not in time), `skipped` (not contacted: the proxy's credential variables are unusable), or `refused` (not in the allow-list) |
| `detail` | The reason, with secrets masked and control characters removed, or `null` |

Credentials never appear in the audit log.

## Versions

- 0.1 to 0.7: `[[target]]` with `host`, `port` and `protocol` (`tls`, `ssh`).
  The probe connected to the first resolved address that accepted a
  connection, re-resolving the name for each connection.
- 0.8: `address`, `proxy`, `[[proxy]]`, the STARTTLS protocol values, one
  address per target, the `address` field in findings, and `--audit-log`;
  probing through SOCKS5 proxies, and `proxy_address` in the audit log.
  Files from earlier versions load unchanged
  (`tests/compat/v0.4.0/allow-list.toml`).
- Unreleased: the 1 MiB, 4,096-target and 64-proxy limits (code review of
  2026-12-14, AQ-13). A `host` that names no single host is refused, as an
  `address` already was; an IPv4-mapped IPv6 address is its IPv4 address, in
  findings, too; error texts do not repeat values; name resolution counts
  towards the time budget (AI review of 2026-12-23, U6). A name with a dot is
  not completed from the resolver's search list: write the full name
  (AI review of 2026-12-24, U6b). An allow-list that
  names real hosts loads as before.
