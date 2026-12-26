#!/usr/bin/env bash
set -euo pipefail
if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "iOS cross-compilation requires macOS and Xcode." >&2
  exit 2
fi
targets=(aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios)
for target in "${targets[@]}"; do
  rustup target add "$target"
  cargo build --release --lib --target "$target"
  echo "Built target/$target/release/libnexora.a"
done
echo "This produces Rust static libraries; Swift app and FFI integration remain separate."
