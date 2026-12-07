//! Fuzz target: OpenSSH public keys in `authorized_keys`, `known_hosts` and `*.pub` (`material::scan_ssh_public_keys`).
//! The checks live in `aegisq_discovery::fuzz::fuzz_ssh_public_keys`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_ssh_public_keys(data));
