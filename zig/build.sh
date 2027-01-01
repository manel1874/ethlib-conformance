#!/bin/sh
set -eu
cd "$(dirname "$0")"
rev=$(cat revision)
if [ ! -d upstream/.git ]; then
    git init -q upstream
fi
if ! git -C upstream cat-file -e "$rev" 2>/dev/null; then
    git -C upstream fetch --depth 1 https://github.com/blockblaz/zig-libp2p.git "$rev"
fi
git -C upstream checkout --detach "$rev"
# Keep upstream pristine. Observe each completed XX step in a build copy.
python3 - <<'PY'
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

root = Path.cwd()
cache = root / ".zig-cache"
cache.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(dir=cache) as tmp:
    work = Path(tmp)
    for file in ("peer.zig", "build.zig", "build.zig.zon"):
        shutil.copy2(root / file, work)
    for directory in ("upstream/src", "upstream/vendor"):
        shutil.copytree(root / directory, work / directory)
    (root / "zig-pkg").mkdir(exist_ok=True)
    (work / "zig-pkg").symlink_to(root / "zig-pkg")
    noise = work / "upstream/src/security/noise/libp2p_noise.zig"
    text = noise.read_text()
    text = text.replace("pub const HandshakeResult = struct {",
                        "pub const HandshakeResult = struct {\n    hashes: [3][32]u8,")
    text, count = re.subn(
        r"try hs\.(?:read|write)Message([123])\(.*\);",
        r"\g<0>\n    const h\1 = hs.sym.h;",
        text,
    )
    if count != 6:
        raise ValueError(f"expected three steps per role, found {count} in total")
    noise.write_text(text.replace(
        ".remote_peer_id = remote_id,",
        ".remote_peer_id = remote_id,\n        .hashes = .{ h1, h2, h3 },",
    ))
    zig = os.environ.get("ZIG", "zig")
    if "/" in zig:
        zig = str(Path(zig).resolve())
    subprocess.run([zig, "build", "--prefix", root, "--prefix-exe-dir", "."],
                   cwd=work, check=True)
PY
