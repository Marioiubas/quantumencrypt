//! Fuzz target: C# syntax analysis (tree-sitter-c-sharp, `ast::analyze`) and
//! a `.cs` scan with it. The checks live in
//! `aegisq_discovery::fuzz::fuzz_ast_csharp`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_ast_csharp(data));
