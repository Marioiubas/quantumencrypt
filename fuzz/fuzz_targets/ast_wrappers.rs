//! Fuzz target: syntax analysis with one-level wrapper following
//! (`ast/wrappers.rs`) in every parsed grammar, the first byte picking the
//! grammar; the one target that drives Python, Java and Go. The checks live
//! in `aegisq_discovery::fuzz::fuzz_ast_wrappers`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_ast_wrappers(data));
