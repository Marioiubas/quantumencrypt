//! Fuzz target: Go syntax analysis (tree-sitter-go, `ast::analyze`) and a
//! `.go` scan with it. The checks live in
//! `aegisq_discovery::fuzz::fuzz_ast_go`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_ast_go(data));
