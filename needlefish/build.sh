#!/bin/sh
set -eu
cd "$(dirname "$0")"
rev=$(cat revision)
if [ ! -d upstream/.git ]; then
    git init -q upstream
fi
if ! git -C upstream cat-file -e "$rev" 2>/dev/null; then
    git -C upstream fetch --depth 1 https://github.com/refcell/needlefish.git "$rev"
fi
git -C upstream checkout --detach "$rev"
# Preserve the hash at the read/write boundary inside receive().
mkdir -p .build
git -C upstream archive "$rev" src | tar -xf - -C .build
patch -d .build -p1 < checkpoints.patch
"${NEEDLEFISH_ZIG:-${ZIG:-zig}}" build-exe peer.zig -O ReleaseSafe -femit-bin=needlefish-peer
