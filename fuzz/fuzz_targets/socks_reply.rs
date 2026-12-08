//! Fuzz target: a SOCKS5 proxy's replies, as `aegisq probe` reads them for a proxied target.
//! The checks live in `aegisq_probe::fuzz::fuzz_socks_reply`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_probe::fuzz::fuzz_socks_reply(data));
