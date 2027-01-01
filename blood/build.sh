#!/bin/sh
set -eu
cd "$(dirname "$0")"

rev=$(cat revision)
compiler=${BLOOD:-blood}
if [ -z "${BLOOD:-}" ] && [ -x build/toolchain/blood ]; then
    compiler="$PWD/build/toolchain/blood"
fi
case "$("$compiler" --version)" in
    "blood 0.0.25 "*) ;;
    *) echo "Use Blood 0.0.25. See blood/README.md." >&2; exit 1 ;;
esac
mkdir -p build
if [ ! -d build/upstream/.git ]; then
    git init -q build/upstream
fi
if ! git -C build/upstream cat-file -e "$rev^{commit}" 2>/dev/null; then
    git -C build/upstream fetch --depth 1 https://github.com/alt-research/eth-cl-blood.git "$rev"
fi

# Only the two packages needed by the adapter. Keep the upstream checkout intact.
work="$PWD/build/$rev"
mkdir -p "$work/apps/conformance"
git -C build/upstream archive -o "$work/source.tar" "$rev" \
    pkg/libp2p pkg/secp256k1 tools/get_secp256k1.sh LICENSE
tar -xf "$work/source.tar" -C "$work"
cp workspace.blood "$work/"
cp package.blood peer.blood "$work/apps/conformance/"

# A receive may also write the next message. Capture both inside Opening.
patch -d "$work" -p1 < handshake-hashes.patch
cat >> "$work/pkg/libp2p/noise.blood" <<'BLOOD'

pub fn Opening.conformance_hash(o: Opening) -> [u8; 32] { o.handshake.hash }
pub fn Opening.conformance_hashes(o: Opening) -> [[u8; 32]] { o.hashes.view_of() }
BLOOD

native="$work/.native/secp256k1"
if [ ! -f "$native/libsecp256k1.a" ]; then
    # Match the deployment target of Blood's arm64 macOS runtime.
    if [ "$(uname -s)" = Darwin ]; then
        export MACOSX_DEPLOYMENT_TARGET=15.0
    fi
    "$work/tools/get_secp256k1.sh"
fi
export LIBRARY_PATH="$native${LIBRARY_PATH:+:$LIBRARY_PATH}"
out="$PWD/blood-peer"
cd "$work"
"$compiler" build conformance.main --release -o "$out"
