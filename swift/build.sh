#!/bin/sh
set -eu
cd "$(dirname "$0")"
case "$1" in
    swift) dir=current ;;
    swift-legacy) dir=legacy ;;
    *) echo 'expected swift or swift-legacy' >&2; exit 1 ;;
esac
python3 prepare.py "$1"
swift build --package-path "$dir" --disable-automatic-resolution -j "${SWIFT_JOBS:-4}"
ln -sf "$dir/.build/debug/SwiftPeer" "$1-peer"
