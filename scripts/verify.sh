#!/usr/bin/env bash
# Compatibility shim: the CI gates now run as `cargo xtask verify`
# (xtask/src/verify.rs), which takes the same arguments (--full, --help)
# and exits with the same status. See `cargo xtask verify --help`.
set -euo pipefail
cd "$(dirname "$0")/.."
exec cargo run --locked -q -p xtask -- verify "$@"
