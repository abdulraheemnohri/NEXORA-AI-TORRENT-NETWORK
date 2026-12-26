#!/usr/bin/env sh
set -eu
cargo fmt --all
cargo clippy --all-targets --all-features
cargo test
cargo build --release
