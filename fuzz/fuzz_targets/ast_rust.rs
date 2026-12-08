//! Fuzz target: Rust syntax analysis (tree-sitter-rust, `ast::analyze`) and
//! a `.rs` scan with it. The checks live in
//! `aegisq_discovery::fuzz::fuzz_ast_rust`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_ast_rust(data));
