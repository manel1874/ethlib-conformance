#!/bin/sh
set -eu
cd "$(dirname "$0")"
export PATH="$PWD/.toolchain/elixir/bin:$PWD/.toolchain/otp/bin:$PATH"

rev=$(cat revision)
if [ ! -d upstream/.git ]; then
    git init -q upstream
fi
if ! git -C upstream cat-file -e "$rev" 2>/dev/null; then
    git -C upstream fetch --depth 1 https://github.com/timjp87/libp2p-elixir.git "$rev"
fi
git -C upstream checkout --detach "$rev"

# This release has no runtime dependencies outside Elixir and OTP.
elixirc -o _build upstream/lib peer.ex
