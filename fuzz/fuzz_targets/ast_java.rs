//! Fuzz target: Java syntax analysis (tree-sitter-java, `ast::analyze`) and a
//! `.java` scan with it. The checks live in
//! `aegisq_discovery::fuzz::fuzz_ast_java`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_ast_java(data));
