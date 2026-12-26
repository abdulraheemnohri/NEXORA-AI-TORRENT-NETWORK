#!/usr/bin/env bash
set -euo pipefail
: "${ANDROID_NDK_HOME:?`Set ANDROID_NDK_HOME to your Android NDK directory`}"
targets=(aarch64-linux-android armv7-linux-androideabi x86_64-linux-android)
for target in "${targets[@]}"; do
  rustup target add "$target"
  cargo build --release --lib --target "$target"
  echo "Built target/$target/release/libnexora.so"
done
echo "This produces the Rust core library only; Android JNI/Kotlin application integration remains separate."
