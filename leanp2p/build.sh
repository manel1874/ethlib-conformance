#!/bin/sh
set -eu
cd "$(dirname "$0")"
rev=$(cat revision)
if [ ! -d upstream/.git ]; then
    git init -q upstream
fi
if ! git -C upstream cat-file -e "$rev^{commit}" 2>/dev/null; then
    git -C upstream fetch --depth 1 https://github.com/etheorem/leanp2p.git "$rev"
fi
git -C upstream checkout --detach "$rev"
cd upstream

# Use leanp2p's toolchain and manifest, including its pinned native dependencies.
if [ "$(uname -s)" = Darwin ]; then
    # The native dependencies link pthread, which Lean's bundled SDK omits.
    export LIBRARY_PATH="$(xcrun --show-sdk-path)/usr/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
fi
lake env true
./scripts/hazmat-vendor.sh
# Extend the build configuration in the cache. Leave the upstream sources unchanged.
cat lakefile.toml > .lake/conformance.toml
cat >> .lake/conformance.toml <<'LAKE'

[[lean_exe]]
name = "leanp2p-peer"
srcDir = ".."
root = "Peer"
LAKE
lake -f .lake/conformance.toml build leanp2p-peer
cd ..
ln -sf upstream/.lake/build/bin/leanp2p-peer leanp2p-peer
