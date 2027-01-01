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
# Substitute the observed source only in this build of the Noise project.
mkdir -p obj
python3 - <<'PY'
from pathlib import Path

source = Path("upstream/libp2p/Libp2p.Protocols.Noise/NoiseProtocol.cs")
text = source.read_text()
for line, hook in (
    ("    private readonly Protocol _protocol = new(",
     "    public static Action<HandshakeState, byte[]?>? Observe;\n\n"),
    ("            var message = handshake.WriteMessage(payload, scratch);",
     "\n            Observe?.Invoke(handshake, message.HandshakeHash);"),
    ("        var decoded = handshake.ReadMessage(ciphertext, payload);",
     "\n        Observe?.Invoke(handshake, decoded.HandshakeHash);"),
):
    if text.count(line) != 1:
        raise ValueError(f"expected one observation point for {line}")
    text = text.replace(line, hook + line if "readonly" in line else line + hook)
Path("obj/ObservedNoise.cs").write_text(text)
PY
cat > obj/Observe.targets <<'EOF'
<Project>
  <ItemGroup Condition="'$(MSBuildProjectName)'=='Libp2p.Protocols.Noise'">
    <Compile Remove="NoiseProtocol.cs" />
    <Compile Include="$(MSBuildThisFileDirectory)ObservedNoise.cs" />
  </ItemGroup>
</Project>
EOF
dotnet build DotnetPeer.csproj --configuration Release --no-restore --disable-build-servers -m:1 \
    -p:CustomAfterMicrosoftCommonTargets="$PWD/obj/Observe.targets"
