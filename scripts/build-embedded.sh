#!/usr/bin/env bash
set -euo pipefail
if [[ -z "${NEXORA_TARGET:-}" ]]; then
  echo "Set NEXORA_TARGET to an installed Rust target triple." >&2
  exit 2
fi
rustup target add "$NEXORA_TARGET"
cargo build --release --target "$NEXORA_TARGET"
echo "Built for $NEXORA_TARGET"
