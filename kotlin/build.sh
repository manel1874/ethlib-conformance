#!/bin/sh
set -eu
cd "$(dirname "$0")"
if [ -x .jdk/bin/java ]; then export JAVA_HOME="$PWD/.jdk"; fi

rev=$(cat revision)
if [ ! -d upstream/.git ]; then
    git init -q upstream
fi
if ! git -C upstream cat-file -e "$rev" 2>/dev/null; then
    git -C upstream fetch --depth 1 https://github.com/erwin-kok/kotlin-libp2p.git "$rev"
fi
git -C upstream checkout --detach "$rev"
"${GRADLE:-gradle}" installDist
