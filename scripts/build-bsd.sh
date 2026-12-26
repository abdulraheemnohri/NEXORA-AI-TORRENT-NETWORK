#!/usr/bin/env sh
set -eu
cargo build --release
echo "NEXORA BSD host build completed: target/release/nexora"
