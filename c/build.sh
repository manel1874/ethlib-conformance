#!/bin/sh
set -eu
cd "$(dirname "$0")"
rev=$(cat revision)
if [ ! -d upstream/.git ]; then
    git init -q upstream
fi
if ! git -C upstream cat-file -e "$rev" 2>/dev/null; then
    git -C upstream fetch --depth 1 https://github.com/Pier-Two/c-libp2p.git "$rev"
fi
git -C upstream checkout --detach "$rev"
git -C upstream submodule update --init --depth 1 --jobs 4 -- \
    external/secp256k1 external/libtomcrypt external/libtommath external/libeddsa \
    external/noise-c external/wjcryptlib external/sha3
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 4 --target c-peer
