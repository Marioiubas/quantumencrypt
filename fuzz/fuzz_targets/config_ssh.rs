//! Fuzz target: `sshd_config` and `ssh_config` (`protocols::read`).
//! The checks live in `aegisq_discovery::fuzz::fuzz_config_ssh`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_config_ssh(data));
