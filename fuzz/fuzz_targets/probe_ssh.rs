//! Fuzz target: an SSH server's banner and KEXINIT packet, as `aegisq probe` reads them.
//! The checks live in `aegisq_probe::fuzz::fuzz_ssh_server`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_probe::fuzz::fuzz_ssh_server(data));
