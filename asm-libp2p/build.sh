#!/bin/sh
set -eu
cd "$(dirname "$0")"

case "$(uname -s)" in
    Darwin) os=macos ;;
    Linux) os=linux ;;
    *) echo "Use macOS or Linux" >&2; exit 1 ;;
esac
case "$(uname -m)" in
    arm64|aarch64) isa=arm64 ;;
    x86_64) isa=x86_64 ;;
    *) echo "The adapter requires arm64 or x86_64" >&2; exit 1 ;;
esac

checkout() {
    dir=$1
    if [ ! -d "$dir/.git" ]; then
        git init -q "$dir"
    fi
    if ! git -C "$dir" cat-file -e "$3^{commit}" 2>/dev/null; then
        git -C "$dir" fetch --depth 1 "https://github.com/bitminetech/$2.git" "$3"
    fi
    git -C "$dir" checkout -q --detach "$3"
    git -C "$dir" diff --exit-code HEAD -- asm include platform
}

checkout upstream asm-libp2p "$(cat revision)"
crypto=upstream/build/deps/asm-crypto
quic=upstream/build/deps/asm-quic
checkout "$crypto" asm-crypto "$(sed -n 's/^crypto=//p' upstream/platform/deps.sh)"
checkout "$quic" asm-quic "$(sed -n 's/^quic=//p' upstream/platform/deps.sh)"

mkdir -p build
# A single noise_message call can read one message and prepare the next.
# Capture the inbound hash before loading the reply payload in either role.
awk '
    /ST_PAYLOAD_LEN/ {
        if (sub(/^31:/,"   ")) print "31:"
        print "    PEER_READ_HASH"
        count++
    }
    {print}
    END {if (count != 2) exit 1}
' "upstream/asm/core/$isa/noise.s" > build/noise.s
set -- build/bridge.o build/quic.o
clang -Ibuild -Iupstream/include -I"$crypto/include" -I"$quic/include" \
    -I"upstream/platform/$os" -I"upstream/asm/core/$isa" -c bridge.S -o build/bridge.o
clang -I"$quic/include" -I"$crypto/include" -I"$quic/platform/$os" \
    -I"$quic/asm/core/$isa" -c "$quic/asm/core/$isa/quic.s" -o build/quic.o
for name in sha256 hmac chacha20 aes x25519 p256 secp256k1 sha512 ed25519; do
    clang -I"$crypto/include" -I"$crypto/platform/$os" \
        -c "$crypto/asm/core/$isa/$name.s" -o "build/$name.o"
    set -- "$@" "build/$name.o"
done
clang -std=gnu11 -O2 -Wall -Wextra -Iupstream/tests/runner peer.c "$@" -o asm-libp2p-peer
