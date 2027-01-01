#!/bin/sh
set -eu
cd "$(dirname "$0")"
rev=$(cat revision)
if [ ! -d upstream/.git ]; then
    git init -q upstream
fi
if ! git -C upstream cat-file -e "$rev" 2>/dev/null; then
    git -C upstream fetch --depth 1 https://github.com/BrianBland/sidewinder.git "$rev"
fi
git -C upstream checkout --detach "$rev"

# Sidewinder's Rust build generates a local Cargo workspace from the Rattle sources.
export SW_RUSTC_DIR="$PWD/generated" SW_RUSTC_PASSES=release
export CARGO_TARGET_DIR="$SW_RUSTC_DIR/target" CARGO_NET_OFFLINE=true
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-stable}"
python3 -IB upstream/tools/rustc_check.py noise

# Preserve the hash at the read/write boundary inside receive().
patch -p1 -d "$SW_RUSTC_DIR" < checkpoints.patch

# The upstream tool rewrites this generated manifest on every run.
cat >> "$SW_RUSTC_DIR/noise/Cargo.toml" <<'TOML'

[[bin]]
name = "sidewinder-peer"
path = "../../peer.rs"
TOML
RUSTFLAGS="-C target-cpu=${SW_TARGET_CPU:-native}" \
    cargo build --manifest-path "$SW_RUSTC_DIR/noise/Cargo.toml" --locked --release --bin sidewinder-peer
cp "$CARGO_TARGET_DIR/release/sidewinder-peer" sidewinder-peer
