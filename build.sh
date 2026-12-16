#!/usr/bin/env bash
# Builds the Falcon wasm module into web/pkg. Needs rustup (wasm32 target) and wasm-pack.
set -euo pipefail
cd "$(dirname "$0")/falcon-wasm"
if [ -d /opt/homebrew/opt/rustup/bin ]; then export PATH="/opt/homebrew/opt/rustup/bin:$PATH"; fi
cargo test --release
wasm-pack build --release --target web --out-dir ../web/pkg --no-pack
# wasm-pack ignores its own output; this repo commits it so the pages run without Rust.
rm -f ../web/pkg/.gitignore
cd .. && node --test tests/
