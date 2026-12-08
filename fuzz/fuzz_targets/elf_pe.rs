//! Fuzz target: ELF and PE library lists, imports and read-only data (`binary::elf_pe`).
//! The checks live in `aegisq_discovery::fuzz::fuzz_elf_pe`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_elf_pe(data));
