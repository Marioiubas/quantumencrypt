//! Fuzz target: TypeScript, TSX and JavaScript syntax analysis (the
//! tree-sitter parse, the walks and call rendering in `ast`) and the rules
//! that run on it. The checks live in `aegisq_discovery::fuzz::fuzz_ast_ts`.

#![no_main]
#![forbid(unsafe_code)]

libfuzzer_sys::fuzz_target!(|data: &[u8]| aegisq_discovery::fuzz::fuzz_ast_ts(data));
