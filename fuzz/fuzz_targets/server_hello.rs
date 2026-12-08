//! Fuzz target: a server's reply to the TLS 1.0/1.1 ClientHello, as `aegisq probe` reads it.
//! The checks live in `aegisq_probe::fuzz::fuzz_server_hello`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_probe::fuzz::fuzz_server_hello(data));
