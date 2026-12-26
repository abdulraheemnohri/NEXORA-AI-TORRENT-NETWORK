#!/usr/bin/env bash
set -euo pipefail
: "${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to your Android NDK directory}"
if ! command -v cargo-ndk >/dev/null 2>&1; then
  echo "Install cargo-ndk first: cargo install cargo-ndk" >&2
  exit 2
fi
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -- build --release --lib
for target in aarch64-linux-android armv7-linux-androideabi x86_64-linux-android; do
  echo "Built target/$target/release/libnexora.so"
done
echo "Rust core library only: JNI/Kotlin application integration is not included."
