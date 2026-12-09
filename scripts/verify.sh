#!/usr/bin/env bash
# Run the CI gates locally, in the same order and with the same flags as
# .github/workflows/ci.yml. Every build agent runs this before handing back,
# and the lead runs it again before integrating.
#
#   scripts/verify.sh          lint, test, pure-rust, experimental, msrv, deny,
#                              cbom, perf
#   scripts/verify.sh --full   also the acvp-full job (downloads the pinned
#                              NIST ACVP vector sets), the interop-openssl35
#                              job (builds the pinned OpenSSL 3.5 on first use)
#                              and the corpus job (fetches the pinned corpus
#                              archives on first use; AEGISQ_CORPUS_MIRROR
#                              names a directory of them for offline use)
#
# Needs: a Rust stable toolchain with rustfmt and clippy, the 1.90 toolchain
# (rustup toolchain install 1.90), Go 1.24 or later, cargo-deny 0.22.3
# (cargo install --locked cargo-deny@0.22.3), python3 (3.11+) with venv and
# GNU time at /usr/bin/time (apt-get install time) for the performance smoke;
# --full also needs curl and a C toolchain (gcc, make, perl) for OpenSSL.
# The CBOM validator's pinned Python dependencies (scripts/requirements.txt)
# are installed into target/verify-venv on first use; set AEGISQ_PYTHON to a
# python that already has them to skip that.
#
# Exit status: 0 when every gate passes, non-zero at the first failure.

set -euo pipefail

usage() { sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; }

full=0
for arg in "$@"; do
    case "$arg" in
        --full) full=1 ;;
        -h | --help) usage; exit 0 ;;
        *) echo "error: unknown argument: $arg" >&2; usage >&2; exit 2 ;;
    esac
done

cd "$(dirname "$0")/.."

step() { printf '\n==> %s\n' "$*"; }
fail() { echo "error: $*" >&2; exit 1; }

# Missing tools are errors, never skips: a gate that did not run did not pass.
command -v go >/dev/null || fail "go not found (gofmt, go vet, and the interop and external provider tests need Go 1.24+)"
command -v python3 >/dev/null || fail "python3 not found (the CBOM validator needs it)"
cargo +1.90 --version >/dev/null 2>&1 || fail "Rust 1.90 not installed (rustup toolchain install 1.90)"
cargo deny --version >/dev/null 2>&1 || fail "cargo-deny not installed (cargo install --locked cargo-deny@0.22.3)"
[ -x /usr/bin/time ] || fail "GNU time not found at /usr/bin/time (apt-get install time); the performance smoke needs it"

step "lint: rustfmt"
cargo fmt --all --check

step "lint: Go helpers format and vet"
for dir in tools/interop/go-tls tools/providers/go-mlkem; do
    (
        cd "$dir"
        unformatted=$(gofmt -l .)
        [ -z "$unformatted" ] || fail "gofmt would change in $dir: $unformatted"
        go vet .
    )
done

step "lint: review gates (script tests; the check itself is advisory)"
python3 scripts/tests/test_check_review_gates.py
python3 scripts/check_review_gates.py

step "lint: labelled corpus tooling tests (offline)"
python3 scripts/tests/test_corpus.py
python3 scripts/tests/test_corpus_ai.py

step "lint: performance and fuzz ledger tooling tests"
python3 scripts/tests/test_synth_repo.py
python3 scripts/tests/test_fuzz_ledger.py

step "lint: feature matrix script tests"
python3 scripts/tests/test_feature_matrix.py

step "lint: release script tests (offline)"
python3 scripts/tests/test_release.py

step "lint: ACVP vector trimming tests"
python3 scripts/tests/test_acvp_vectors.py

step "lint: OpenSSL build script tests (offline)"
python3 tools/interop/openssl/test_build_openssl.py
python3 tools/providers/openssl35/test_check_report.py

step "lint: clippy (default features)"
cargo clippy --locked --all-targets -- -D warnings

step "test: workspace tests (Go interop required)"
AEGISQ_REQUIRE_INTEROP=1 cargo test --locked --workspace

step "pure-rust: clippy and tests without default features"
cargo clippy --locked --workspace --exclude aegisq-probe --exclude aegisq-bench --all-targets --no-default-features -- -D warnings
cargo test --locked --workspace --exclude aegisq-probe --exclude aegisq-bench --no-default-features

step "pure-rust: no C dependencies in the CLI without default features"
tree=$(cargo tree -p aegisq-cli --no-default-features -e normal --locked)
if grep -E ' (tree-sitter[a-z-]*|aws-lc-[a-z]+|ring|cc) v' <<<"$tree"; then
    fail "the pure-Rust CLI depends on C code (above)"
fi

step "pure-rust: experimental-signing (attest, verify, diff --require-signed)"
cargo clippy --locked -p aegisq-report -p aegisq-cli --all-targets --no-default-features --features aegisq-cli/experimental-signing -- -D warnings
cargo test --locked -p aegisq-report -p aegisq-cli --no-default-features --features aegisq-cli/experimental-signing
tree=$(cargo tree -p aegisq-cli --no-default-features --features experimental-signing -e normal --locked)
if grep -E ' (tree-sitter[a-z-]*|aws-lc-[a-z]+|ring|cc) v' <<<"$tree"; then
    fail "experimental-signing depends on C code (above)"
fi

# Every experimental-* feature of the CLI at once (docs/PLAN_2.0.md, W1-07-ci):
# scripts/feature_matrix.py reads them from Cargo.toml, so a new feature joins
# the matrix without a change here, and it fails when there is none or when
# default features enable one. Each experimental feature must build without C
# code when the default features are off. ci.yml has no matching job until the
# lead applies the patch proposed with W1-07-ci; until then this is local only.
step "experimental: every experimental feature with default features (clippy, tests with Go interop required)"
metadata=$(cargo metadata --locked --format-version 1 --no-deps)
experimental=$(python3 scripts/feature_matrix.py --qualified <<<"$metadata")
experimental_cli=$(python3 scripts/feature_matrix.py <<<"$metadata")
echo "features: $experimental_cli"
cargo clippy --locked --workspace --all-targets --features "$experimental" -- -D warnings
AEGISQ_REQUIRE_INTEROP=1 cargo test --locked --workspace --features "$experimental"

step "experimental: every experimental feature without default features (clippy, tests, no C dependencies)"
cargo clippy --locked --workspace --exclude aegisq-probe --exclude aegisq-bench --all-targets --no-default-features --features "$experimental" -- -D warnings
cargo test --locked --workspace --exclude aegisq-probe --exclude aegisq-bench --no-default-features --features "$experimental"
tree=$(cargo tree -p aegisq-cli --no-default-features --features "$experimental_cli" -e normal --locked)
if grep -E ' (tree-sitter[a-z-]*|aws-lc-[a-z]+|ring|cc) v' <<<"$tree"; then
    fail "the experimental features without default features depend on C code (above)"
fi

step "msrv: cargo +1.90 check, with and without default features, and with every experimental feature"
cargo +1.90 check --locked --workspace --all-targets
cargo +1.90 check --locked --workspace --all-targets --no-default-features
cargo +1.90 check --locked -p aegisq-cli --all-targets --features experimental-signing
cargo +1.90 check --locked --workspace --all-targets --features "$experimental"
cargo +1.90 check --locked --workspace --all-targets --no-default-features --features "$experimental"

step "deny: advisories, licences, bans, sources"
cargo deny --all-features --locked check

step "cbom: validator tests, the simulated bank's CBOM, and native JSON against the published schemas"
py="${AEGISQ_PYTHON:-}"
if [ -z "$py" ]; then
    venv=target/verify-venv
    if [ ! -x "$venv/bin/python" ] || ! cmp -s scripts/requirements.txt "$venv/requirements.txt"; then
        rm -rf "$venv"
        python3 -m venv "$venv"
        "$venv/bin/pip" install -q -r scripts/requirements.txt
        cp scripts/requirements.txt "$venv/requirements.txt"
    fi
    py="$venv/bin/python"
fi
"$py" scripts/tests/test_validate_cbom.py
"$py" scripts/tests/test_validate_report.py
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
cargo run --locked --release -q -p aegisq-cli -- scan examples/simulated-bank --cbom "$out/bank.cbom.json" --sarif "$out/bank.sarif" --json "$out/bank.json" >/dev/null
"$py" scripts/validate_cbom.py "$out/bank.cbom.json"
# The native JSON formats against schemas/aegisq-*.v1.schema.json: the bank's
# report, a diff from the v0.4.0 compat report, both bench reports, a policy
# check, and the v0.4.0 and v0.8.0 reports themselves.
cargo run --locked --release -q -p aegisq-cli -- diff tests/compat/v0.4.0/simulated-bank.json "$out/bank.json" \
    --include-unchanged --format json --output "$out/bank.diff.json"
cargo run --locked --release -q -p aegisq-cli -- bench kat --format json --output "$out/bench-kat.json"
cargo run --locked --release -q -p aegisq-cli -- bench sizes --format json --output "$out/bench-sizes.json"
# Exit 1 is expected: the bank's private-key fixture is always a policy violation.
cargo run --locked --release -q -p aegisq-cli -- policy check --policy crates/aegisq-cli/tests/policy/archive-key-transport.toml \
    "$out/bank.json" --as-of 2027-07-01 --format json --output "$out/bank.policy.json" || [ $? -eq 1 ]
"$py" scripts/validate_report.py "$out/bank.json" "$out/bank.diff.json" "$out/bench-kat.json" "$out/bench-sizes.json" \
    "$out/bank.policy.json" tests/compat/v0.4.0/simulated-bank.json tests/compat/v0.8.0/simulated-bank.json
# experimental-ai (W1-01): the AIBOM against CycloneDX 1.6 and its own
# invariants, a report with AI fields against both report schemas and
# (W1-03) every line of the inventory feed against its record schema.
cargo run --locked --release -q -p aegisq-cli --features experimental-ai -- scan examples/ai-manifests --ai --reproducible \
    --json "$out/ai.json" --aibom "$out/ai.aibom.json" --inventory-feed "$out/ai.feed.jsonl" >/dev/null
"$py" scripts/validate_cbom.py --aibom "$out/ai.aibom.json"
"$py" scripts/validate_report.py "$out/ai.json"
"$py" scripts/validate_report.py --kind inventory "$out/ai.feed.jsonl"
# (W1-08b) a diff with the AI field against both diff schemas.
cargo run --locked --release -q -p aegisq-cli --features experimental-ai -- diff "$out/ai.json" "$out/ai.json" \
    --include-unchanged --format json --output "$out/ai.diff.json"
"$py" scripts/validate_report.py "$out/ai.diff.json"

step "policy packs: the example timeline packs against the rule schema, with a source on every entry"
"$py" scripts/tests/test_check_policy_packs.py
"$py" scripts/check_policy_packs.py

step "perf: scan the pinned 50,000-line synthetic repository within the smoke bound (docs/PERFORMANCE.md)"
cargo build --locked --release -p aegisq-cli
target_dir=$(cargo metadata --locked --format-version 1 --no-deps | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')
python3 scripts/synth_repo.py measure --aegisq "$target_dir/release/aegisq" --lines 50000 --max-seconds 60 --max-rss-mib 512 \
    --work "$out/perf" --record "$out/perf-50k.json" >/dev/null

if [ "$full" = 1 ]; then
    step "acvp-full: known-answer tests on the full ACVP vector sets"
    python3 scripts/acvp_vectors.py fetch --out "$out/acvp" --manifest crates/aegisq-bench/vectors/MANIFEST.json
    cargo run --locked --release -q -p aegisq-cli -- bench kat --vectors "$out/acvp"

    step "interop-openssl35: pinned OpenSSL 3.5 build and rustls <-> OpenSSL interop"
    # Builds into ~/.cache/aegisq/openssl-3.5 (or AEGISQ_OPENSSL35_PREFIX) on
    # first use and reuses it afterwards.
    prefix=$(scripts/build_openssl.sh)
    AEGISQ_REQUIRE_OPENSSL35=1 AEGISQ_OPENSSL35="$prefix/bin/openssl" \
        cargo test --locked -p aegisq-bench --test interop_openssl -- --nocapture

    step "interop-openssl35: OpenSSL 3.5 KAT harness (normal and ASan/UBSan builds)"
    harness=$(tools/providers/openssl35/build.sh --out "$out/openssl35-kat" "$prefix")
    tools/providers/openssl35/build.sh --sanitize --out "$out/openssl35-kat-asan" "$prefix" >/dev/null
    AEGISQ_REQUIRE_OPENSSL35=1 AEGISQ_OPENSSL35="$prefix/bin/openssl" \
        cargo test --locked -p aegisq-bench --test openssl35_kat -- --nocapture
    OPENSSL_CONF="$prefix/ssl/openssl.cnf" cargo run --locked --release -q -p aegisq-cli -- bench kat --vectors "$out/acvp" \
        --provider aws-lc-rs --provider-cmd "$harness" --provider-timeout 120 \
        --format json --output "$out/openssl35-kat.json"
    python3 -I tools/providers/openssl35/check_report.py "$out/openssl35-kat.json" --min-pass 1500

    step "corpus: precision and recall on the labelled corpus, no regression from the baseline"
    # Fetches into ~/.cache/aegisq/corpus (or AEGISQ_CORPUS_CACHE), verified by
    # SHA-256, and reuses verified trees afterwards.
    python3 scripts/corpus.py fetch ${AEGISQ_CORPUS_MIRROR:+--mirror "$AEGISQ_CORPUS_MIRROR"}
    python3 scripts/corpus_eval.py --aegisq target/release/aegisq
    # The AI corpus (experimental): the same gate with an experimental-ai build.
    python3 scripts/corpus.py --manifest tests/corpus/AI_MANIFEST.toml fetch ${AEGISQ_CORPUS_MIRROR:+--mirror "$AEGISQ_CORPUS_MIRROR"}
    cargo build --locked --release -q -p aegisq-cli --features experimental-ai
    python3 scripts/corpus_eval_ai.py --aegisq target/release/aegisq
fi

step "all gates passed"
