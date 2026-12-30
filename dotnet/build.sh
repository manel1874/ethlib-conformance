#!/bin/sh
set -eu
cd "$(dirname "$0")"
rev=$(cat revision)
repo=https://github.com/NethermindEth/dotnet-libp2p.git
if [ ! -d upstream/.git ]; then
    git init -q upstream
    git -C upstream remote add origin "$repo"
fi
if ! git -C upstream cat-file -e "$rev" 2>/dev/null; then
    git -C upstream fetch --depth 1 "$repo" "$rev"
fi
git -C upstream checkout --detach "$rev"
dotnet restore DotnetPeer.csproj --locked-mode --disable-build-servers -m:1
dotnet build DotnetPeer.csproj --configuration Release --no-restore --disable-build-servers -m:1
