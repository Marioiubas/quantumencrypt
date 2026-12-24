//! `cargo xtask openssl-harness`: compile the OpenSSL 3.5 KAT harness
//! (tools/providers/openssl35/harness.c) against the pinned OpenSSL 3.5 from
//! `cargo xtask openssl-build` (formerly tools/providers/openssl35/build.sh).
//! The harness is an out-of-process provider for `aegisq bench kat
//! --provider-cmd`; AegisQ never links to it.
//!
//! It is compiled with -Wall -Wextra -Werror (and more), and linked with an
//! rpath (DT_RPATH on Linux, which LD_LIBRARY_PATH does not override) to the
//! prefix's lib/, so it loads the pinned libcrypto and never the system one.
//! The harness also refuses to start on a libcrypto older than 3.5.
//!
//! A pass is only worth what the library under it is, so the prefix must be
//! the build of `cargo xtask openssl-build`: another one is refused unless
//! `--unpinned` is given.

use crate::common::repo;
use crate::openssl_build;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const USAGE: &str = "usage: cargo xtask openssl-harness [--sanitize] [--unpinned] [--out FILE] [PREFIX]

  PREFIX       the OpenSSL 3.5 install prefix (default: $AEGISQ_OPENSSL35_PREFIX,
               else ~/.cache/aegisq/openssl-3.5, as for cargo xtask openssl-build)
  --out FILE   where to write the program (default: openssl35-kat, or
               openssl35-kat-asan with --sanitize, in tools/providers/openssl35)
  --sanitize   build with AddressSanitizer and UndefinedBehaviorSanitizer
               (-fsanitize=address,undefined, no recovery)
  --unpinned   accept a PREFIX that is not the OpenSSL pinned in
               tools/interop/PINS.toml, as cargo xtask openssl-build left it

Environment: CC (default cc); AEGISQ_OPENSSL35_PINS, as for openssl-build.
An earlier program at FILE is removed first, so a failed run leaves none.
Output: the program's path on stdout; compiler messages on stderr.";

/// The warnings every build uses.
pub const WARNINGS: [&str; 12] = [
    "-std=c11",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-Wpedantic",
    "-Wshadow",
    "-Wstrict-prototypes",
    "-Wformat=2",
    "-Wvla",
    "-Wcast-qual",
    "-Wwrite-strings",
    "-Wmissing-prototypes",
];
/// The sanitizer build's flags (crates/aegisq-bench/tests/openssl35_kat.rs
/// compiles its negative controls with the same ones).
pub const SANITIZE: [&str; 5] = ["-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"];
/// The normal build's flags.
pub const HARDEN: [&str; 3] = ["-O2", "-D_FORTIFY_SOURCE=2", "-fstack-protector-strong"];

#[derive(Debug, PartialEq)]
struct Args {
    sanitize: bool,
    unpinned: bool,
    out: Option<PathBuf>,
    prefix: Option<PathBuf>,
}

fn parse(args: &[String]) -> Result<Args, String> {
    let mut a = Args { sanitize: false, unpinned: false, out: None, prefix: None };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--sanitize" => a.sanitize = true,
            "--unpinned" => a.unpinned = true,
            "--out" => a.out = Some(it.next().ok_or("--out needs a file name")?.into()),
            s if s.starts_with('-') => return Err(format!("unknown argument: {s}")),
            s => {
                if a.prefix.is_some() {
                    return Err("more than one prefix given".into());
                }
                a.prefix = Some(s.into());
            }
        }
    }
    Ok(a)
}

pub fn main(args: Vec<String>) -> u8 {
    if matches!(args.first().map(String::as_str), Some("-h" | "--help")) {
        println!("{USAGE}");
        return 0;
    }
    let a = match parse(&args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("openssl-harness: {e}\n{USAGE}");
            return 2;
        }
    };
    match build(&a) {
        Ok(out) => {
            println!("{}", out.display());
            0
        }
        Err(e) => {
            eprintln!("openssl-harness: error: {e}");
            1
        }
    }
}

/// The compiler arguments that build `src` into `out` against `prefix`.
fn compile_args(prefix: &Path, src: &Path, out: &Path, sanitize: bool, macos: bool) -> Vec<String> {
    let mut v: Vec<String> = WARNINGS.iter().map(|s| s.to_string()).collect();
    v.extend((if sanitize { &SANITIZE[..] } else { &HARDEN[..] }).iter().map(|s| s.to_string()));
    let lib = prefix.join("lib");
    v.push(format!("-I{}", prefix.join("include").display()));
    v.push("-o".into());
    v.push(out.display().to_string());
    v.push(src.display().to_string());
    v.push(format!("-L{}", lib.display()));
    v.push(format!("-Wl,-rpath,{}", lib.display()));
    // macOS's linker has no --disable-new-dtags (Mach-O records the rpath as
    // LC_RPATH).
    if !macos {
        v.push("-Wl,--disable-new-dtags".into());
    }
    v.push("-lcrypto".into());
    v
}

fn build(a: &Args) -> Result<PathBuf, String> {
    let here = repo().join("tools/providers/openssl35");
    let out = a.out.clone().unwrap_or_else(|| here.join(if a.sanitize { "openssl35-kat-asan" } else { "openssl35-kat" }));
    let out = if out.is_relative() { std::env::current_dir().map_err(|e| e.to_string())?.join(out) } else { out };
    // Before anything can fail: a caller that misses the exit status would
    // otherwise go on with the program of an earlier build.
    match fs::remove_file(&out) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(format!("{}: {e}", out.display())),
        _ => {}
    }
    let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    let prefix = a
        .prefix
        .clone()
        .or_else(|| env("AEGISQ_OPENSSL35_PREFIX"))
        .unwrap_or_else(|| env("HOME").unwrap_or_default().join(".cache/aegisq/openssl-3.5"));
    if !prefix.join("include/openssl/opensslv.h").is_file() {
        return Err(format!("no OpenSSL headers in {}/include (build OpenSSL 3.5 with cargo xtask openssl-build)", prefix.display()));
    }
    let macos = cfg!(target_os = "macos");
    let libcrypto = if macos { "libcrypto.dylib" } else { "libcrypto.so" };
    if !prefix.join("lib").join(libcrypto).exists() {
        return Err(format!("no {libcrypto} in {}/lib", prefix.display()));
    }
    if !a.unpinned {
        let pins = env("AEGISQ_OPENSSL35_PINS").unwrap_or_else(|| repo().join("tools/interop/PINS.toml"));
        openssl_build::check_pinned(&prefix, &pins).map_err(|e| format!("{e} (use --unpinned for another OpenSSL)"))?;
    }
    let prefix = fs::canonicalize(&prefix).map_err(|e| format!("{}: {e}", prefix.display()))?;

    // Compile to a temporary name and rename, so a half-written program
    // never has the requested name.
    let mut tmp = out.clone().into_os_string();
    tmp.push(format!(".tmp.{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let cc = std::env::var("CC").ok().filter(|c| !c.is_empty()).unwrap_or_else(|| "cc".into());
    let status = Command::new(&cc)
        .args(compile_args(&prefix, &here.join("harness.c"), &tmp, a.sanitize, macos))
        .stdout(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("{cc}: {e}"));
    let result = match status {
        Ok(s) if s.success() => fs::rename(&tmp, &out).map_err(|e| format!("{}: {e}", out.display())),
        Ok(s) => Err(format!("{cc} failed: {s}")),
        Err(e) => Err(e),
    };
    let _ = fs::remove_file(&tmp);
    result.map(|()| out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn arguments_are_read_as_build_sh_read_them() {
        assert_eq!(parse(&[]).unwrap(), Args { sanitize: false, unpinned: false, out: None, prefix: None });
        assert_eq!(
            parse(&strings(&["--sanitize", "--out", "x", "/p"])).unwrap(),
            Args { sanitize: true, unpinned: false, out: Some("x".into()), prefix: Some("/p".into()) }
        );
        assert!(parse(&strings(&["--out"])).unwrap_err().contains("needs a file name"));
        assert!(parse(&strings(&["/a", "/b"])).unwrap_err().contains("more than one prefix"));
        assert!(parse(&strings(&["--nope"])).unwrap_err().contains("unknown argument"));
        assert_eq!(main(strings(&["--nope"])), 2);
    }

    #[test]
    fn the_compiler_gets_the_hardening_and_the_rpath() {
        let p = Path::new("/o");
        let normal = compile_args(p, Path::new("h.c"), Path::new("out"), false, false);
        for f in
            ["-Werror", "-Wvla", "-O2", "-D_FORTIFY_SOURCE=2", "-I/o/include", "-L/o/lib", "-Wl,-rpath,/o/lib", "-Wl,--disable-new-dtags"]
        {
            assert!(normal.iter().any(|a| a == f), "{f} missing: {normal:?}");
        }
        assert_eq!(normal.last().map(String::as_str), Some("-lcrypto"));
        let asan = compile_args(p, Path::new("h.c"), Path::new("out"), true, true);
        assert!(asan.iter().any(|a| a == "-fsanitize=address,undefined"));
        assert!(!asan.iter().any(|a| a == "-O2" || a == "-Wl,--disable-new-dtags"));
    }

    #[test]
    fn the_kat_tests_negative_controls_use_the_same_sanitizer_flags() {
        let test = fs::read_to_string(repo().join("crates/aegisq-bench/tests/openssl35_kat.rs")).unwrap();
        let flags = SANITIZE.iter().map(|f| format!("{f:?}")).collect::<Vec<_>>().join(", ");
        assert!(test.contains(&flags), "openssl35_kat.rs does not compile with [{flags}]");
    }

    #[test]
    fn a_prefix_without_openssl_is_refused() {
        let t = crate::common::TempDir::new("openssl-harness");
        let a = Args { sanitize: false, unpinned: false, out: Some(t.0.join("kat")), prefix: Some(t.0.clone()) };
        // The program of an earlier build does not outlive a failed one.
        fs::write(t.0.join("kat"), "old").unwrap();
        assert!(build(&a).unwrap_err().contains("no OpenSSL headers"));
        assert!(!t.0.join("kat").exists());
    }

    #[test]
    fn a_prefix_that_is_not_the_pinned_build_needs_a_flag() {
        let t = crate::common::TempDir::new("openssl-harness-pin");
        fs::create_dir_all(t.0.join("include/openssl")).unwrap();
        fs::create_dir_all(t.0.join("lib")).unwrap();
        fs::write(t.0.join("include/openssl/opensslv.h"), "").unwrap();
        fs::write(t.0.join("lib").join(if cfg!(target_os = "macos") { "libcrypto.dylib" } else { "libcrypto.so" }), "").unwrap();
        let run = |unpinned| build(&Args { sanitize: false, unpinned, out: Some(t.0.join("kat")), prefix: Some(t.0.clone()) }).unwrap_err();
        assert!(run(false).contains("is not the pinned OpenSSL"));
        // Another version's stamp, or an unfinished build's.
        for stamp in ["openssl 3.5.0 00", "incomplete openssl 3.5.10 00"] {
            fs::write(t.0.join(".aegisq-openssl35"), stamp).unwrap();
            assert!(run(false).contains("is not the pinned OpenSSL"), "{stamp}");
        }
        // With the flag it is used, and here fails to compile.
        assert!(run(true).contains("failed"));
        assert!(parse(&strings(&["--unpinned"])).unwrap().unpinned);
    }
}
