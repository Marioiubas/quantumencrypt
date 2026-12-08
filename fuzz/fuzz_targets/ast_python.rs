//! Fuzz target: Python syntax analysis (tree-sitter-python, `ast::analyze`) and a
//! `.py` scan with it. The checks live in
//! `aegisq_discovery::fuzz::fuzz_ast_python`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_ast_python(data));
