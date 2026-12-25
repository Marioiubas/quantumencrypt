//! Fuzz target: the answer of the parser process (`ast::process`) and the scan
//! that uses it. The checks live in `aegisq_discovery::fuzz::fuzz_ast_answer`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_ast_answer(data));
