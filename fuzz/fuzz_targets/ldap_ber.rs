//! Fuzz target: an LDAP server's response to the StartTLS ExtendedRequest
//! (the bounded BER parser), and the same bytes as a PostgreSQL server's
//! answer to the SSLRequest, as `aegisq probe` reads them for
//! `ldap-starttls` and `postgres-starttls` targets. The checks live in
//! `aegisq_probe::fuzz::fuzz_ldap_ber`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_probe::fuzz::fuzz_ldap_ber(data));
