#!/bin/sh
set -eu
cd "$(dirname "$0")"
rev=$(cat revision)
if [ ! -d upstream/.git ]; then
    git init -q upstream
fi
if ! git -C upstream cat-file -e "$rev" 2>/dev/null; then
    git -C upstream fetch --depth 1 https://github.com/libp2p/cpp-libp2p.git "$rev"
fi
git -C upstream checkout --detach "$rev"
git -C upstream diff --exit-code HEAD -- include src
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel "${JOBS:-4}" --target cpp-peer
