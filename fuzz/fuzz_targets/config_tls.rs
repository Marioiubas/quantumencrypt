//! Fuzz target: nginx, Apache httpd and `openssl.cnf` TLS settings (`protocols::read`).
//! The checks live in `aegisq_discovery::fuzz::fuzz_config_tls`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_config_tls(data));
