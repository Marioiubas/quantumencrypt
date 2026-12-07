//! The embedded NIST ACVP vectors against the built-in providers.

use aegisq_bench::kat::{run, Verdict};

#[test]
fn print_report() {
    let r = run(&aegisq_bench::embedded(), &aegisq_bench::providers::all());
    print!("{}", aegisq_bench::text::render(&r));
    assert_eq!(r.count(|v| matches!(v, Verdict::Fail(_))), 0);
}
