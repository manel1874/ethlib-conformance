"""Build the Go peer with native Noise transcript observations."""

import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
HANDSHAKE = Path("vendor/github.com/libp2p/go-libp2p/p2p/security/noise/handshake.go")

# Both sendHandshakeMessage and readHandshakeMessage reach this check once
# after success. Only call ChannelBinding when the XX handshake is complete.
CHECK = "\tif cs1 != nil && cs2 != nil {"
OBSERVE = """\tif recorder, ok := s.insecureConn.(interface{ RecordNoiseHash([]byte) }); ok {
\t\trecorder.RecordNoiseHash(hs.XXCheckpoint())
\t}
"""
ACCESSOR = """package noise

func (s *HandshakeState) XXCheckpoint() []byte {
    if s.MessageIndex() == 3 {
        return s.ChannelBinding()
    }
    return s.ss.h
}
"""


def build():
    # Keep the module cache intact. Both observations live in a disposable copy.
    cache = ROOT.parent / ".cache"
    cache.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=cache) as temp:
        work = Path(temp)
        for src in [ROOT / "go.mod", ROOT / "go.sum", *ROOT.glob("*.go")]:
            shutil.copy2(src, work)
        subprocess.run(["go", "mod", "vendor"], cwd=work, check=True)
        source = work / HANDSHAKE
        code = source.read_text()
        if code.count(CHECK) != 2:
            raise RuntimeError("expected two Noise handshake observation points")
        source.write_text(code.replace(CHECK, OBSERVE + CHECK))
        (work / "vendor/github.com/flynn/noise/checkpoint.go").write_text(ACCESSOR)
        subprocess.run(
            ["go", "build", "-mod=vendor", "-o", ROOT / "go-peer", "."],
            cwd=work,
            check=True,
        )


if __name__ == "__main__":
    build()
