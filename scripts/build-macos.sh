#!/usr/bin/env bash
set -euo pipefail
cargo build --release
echo "NEXORA macOS binary: target/release/nexora"
echo "For iOS targets, use scripts/build-ios.sh"
