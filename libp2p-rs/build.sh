#!/bin/sh
set -eu
cd "$(dirname "$0")"
rev=$(cat revision)
if [ ! -d upstream/.git ]; then
    git init -q upstream
fi
if ! git -C upstream cat-file -e "$rev^{commit}" 2>/dev/null; then
    git -C upstream fetch --depth 1 https://github.com/web3infra-foundation/libp2p-rs.git "$rev"
fi
git -C upstream checkout --detach "$rev"

# Expose Snow's running and final handshake hashes only in the build copy.
mkdir -p .build
git -C upstream archive "$rev" core multiaddr protocols/noise | tar -xf - -C .build
patch -d .build -p1 < handshake-hash.patch

# prost-build 0.6 has no bundled protoc for Apple Silicon.
if [ -z "${PROTOC:-}" ] && ! command -v protoc >/dev/null 2>&1 && command -v uv >/dev/null 2>&1; then
    if [ ! -x .build/tools/bin/python ]; then
        uv venv .build/tools
    fi
    uv pip install --python .build/tools/bin/python --only-binary :all: protoc-wheel-0==30.2
    export PROTOC="$PWD/.build/tools/bin/protoc"
fi

cargo build --locked --release --target-dir target
ln -sf target/release/libp2p-rs-peer libp2p-rs-peer
