//! AegisQ repository tooling, run as `cargo xtask <command>`.
//!
//! These are the helpers CI and `cargo xtask verify` (the local gate run,
//! with `scripts/verify.sh` as its shim) call, ported from the Python and
//! shell scripts they replace one command at a time, so the repository's
//! own tooling is Rust like the product. Each command keeps the interface,
//! output and exit codes of the script it replaces; where a message comes
//! from a library (a JSON Schema error, say) its wording may differ.
//!
//! Exit status: per command; 2 on a usage error.

#![forbid(unsafe_code)]

mod acvp_vectors;
mod artefacts;
mod artefacts_pe;
mod candidate;
mod common;
mod corpus;
mod corpus_eval;
mod corpus_v2;
mod feature_matrix;
mod fetch;
mod fuzz_basis;
mod fuzz_campaign;
mod fuzz_ledger;
mod fuzz_seeds;
mod fuzz_targets;
mod mutants;
mod openssl35_harness;
mod openssl_build;
mod openssl_report;
mod policy_packs;
mod pyjson;
mod pytar;
mod release;
mod review_gates;
mod synth_repo;
mod validate_cbom;
mod validate_report;
mod verify;

use std::process::ExitCode;

const USAGE: &str = "usage: cargo xtask <command> [options]

commands (each takes --help):
  acvp-vectors     fetch the pinned NIST ACVP vector sets, or trim them for embedding
  artefacts        rebuild the binary fixtures of examples/artefacts (bin, pe, jar, oci)
  candidate        check the tree against the frozen implementation candidate
  corpus           fetch and verify the labelled scanner corpus pinned in tests/corpus
  corpus-eval      measure aegisq scan on the corpus and gate on no regression
  corpus-eval-ai   the same for aegisq scan --ai on the AI corpus (experimental)
  corpus-v2-check  check the shape of a corpus version 2 label change (owner's acceptance)
  feature-matrix   print the experimental features of a workspace package
  fuzz-campaign    pack a fuzz campaign for ComputeMesh workers; verify what they return
  fuzz-ledger      run a local fuzz campaign, sum a run, write fuzz/STATUS.md
  fuzz-seeds       write the seed inputs of fuzz/corpus from the repository's examples
  fuzz-targets     pick the fuzz targets a change touches (JSON list)
  mutants          mutation testing of the data-policy engine (cargo-mutants)
  openssl-harness  compile the OpenSSL 3.5 KAT harness against the pinned build
  openssl-build    build (or reuse) the pinned OpenSSL 3.5 test peer and print its prefix
  openssl-report   check a bench kat report for the OpenSSL 3.5 harness
  policy-packs     check the example regulatory timeline packs
  release          build, package and check the release artefacts (release.yml, local dry run)
  review-gates     compare the gated paths with the human review ledger (advisory)
  synth-repo       generate the synthetic repository and measure a scan of it
  validate-cbom    validate a CBOM or AIBOM against the vendored CycloneDX 1.6 schema
  validate-report  validate AegisQ native JSON against its published schemas
  verify           run the CI gates locally (scripts/verify.sh); --full adds the slow jobs";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let code = match args.next().as_deref() {
        Some("acvp-vectors") => acvp_vectors::main(args.collect()),
        Some("artefacts") => artefacts::main(args.collect()),
        Some("candidate") => candidate::main(args.collect()),
        Some("corpus") => corpus::main(args.collect()),
        Some("corpus-eval") => corpus_eval::main(args.collect()),
        Some("corpus-eval-ai") => corpus_eval::main_ai(args.collect()),
        Some("corpus-v2-check") => corpus_v2::main(args.collect()),
        Some("feature-matrix") => feature_matrix::main(args.collect()),
        Some("fuzz-campaign") => fuzz_campaign::main(args.collect()),
        Some("fuzz-ledger") => fuzz_ledger::main(args.collect()),
        Some("fuzz-seeds") => fuzz_seeds::main(args.collect()),
        Some("fuzz-targets") => fuzz_targets::main(args.collect()),
        Some("mutants") => mutants::main(args.collect()),
        Some("openssl-harness") => openssl35_harness::main(args.collect()),
        Some("openssl-build") => openssl_build::main(args.collect()),
        Some("openssl-report") => openssl_report::main(args.collect()),
        Some("policy-packs") => policy_packs::main(args.collect()),
        Some("release") => release::main(args.collect()),
        Some("review-gates") => review_gates::main(args.collect()),
        Some("synth-repo") => synth_repo::main(args.collect()),
        Some("validate-cbom") => validate_cbom::main(args.collect()),
        Some("validate-report") => validate_report::main(args.collect()),
        Some("verify") => verify::main(args.collect()),
        Some("-h" | "--help") => {
            println!("{USAGE}");
            0
        }
        Some(other) => {
            eprintln!("error: unknown command: {other}\n{USAGE}");
            2
        }
        None => {
            eprintln!("{USAGE}");
            2
        }
    };
    ExitCode::from(code)
}
