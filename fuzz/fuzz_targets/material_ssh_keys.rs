//! Fuzz target: OpenSSH public keys in `authorized_keys`, `known_hosts` and `*.pub` (`material::scan_ssh_public_keys`).
//! The checks live in `aegisq_discovery::fuzz::fuzz_ssh_public_keys`.
//!
//! The seeds run once before the fuzzer starts (`init`): the regular
//! expressions behind the parser are compiled on first use, and libFuzzer
//! would count that work as coverage of whichever input came first. A replay
//! of the corpus in another order then seemed to lose 6 to 10% of it
//! (fuzz/COVERAGE_REPLAY.md).

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(
    init: {
        aegisq_discovery::fuzz::fuzz_ssh_public_keys(include_bytes!("../corpus/material_ssh_keys/seed-authorized_keys"));
        aegisq_discovery::fuzz::fuzz_ssh_public_keys(include_bytes!("../corpus/material_ssh_keys/seed-certificates"));
    },
    |data: &[u8]| { aegisq_discovery::fuzz::fuzz_ssh_public_keys(data) }
);
