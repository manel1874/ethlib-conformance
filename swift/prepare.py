"""Compile the same Swift Noise XX handlers with two versions of the signing library."""

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
VARIANTS = {"swift-legacy": ("legacy", "0.2.7"), "swift": ("current", "0.3.0")}


def checkout(path, name, revision):
    """Export a fresh tree from the pinned Git object without editing upstream."""
    cache = path / ".cache" / name
    git = ["git", "-C", cache]
    if not cache.is_dir():
        subprocess.run(["git", "init", "--bare", "-q", cache], check=True)
    if subprocess.run(git + ["cat-file", "-e", revision], check=False).returncode:
        url = f"https://github.com/swift-libp2p/{name}.git"
        subprocess.run(git + ["fetch", "--depth=1", url, revision], check=True)
    dest = path / "deps" / name
    dest.mkdir(parents=True, exist_ok=True)
    archive = subprocess.check_output(git + ["archive", revision])
    subprocess.run(["tar", "-xf", "-", "-C", dest], input=archive, check=True)


def replace(package, old, new):
    manifest = package / "Package.swift"
    text = manifest.read_text()
    if text.count(old) != 1:
        raise ValueError(f"{manifest}: expected one occurrence of {old}")
    manifest.write_text(text.replace(old, new))


def observe(handler):
    """Observe successful reads and writes in the build copy of the handler."""
    text = handler.read_text()
    field = "    private let handshakeState: Noise.HandshakeState"
    if text.count(field) != 1:
        raise ValueError("expected one Noise handshake state")
    text = text.replace(
        field,
        field + "\n    let checkpoints = NIOLockedValueBox<[[UInt8]]>([])",
    )
    text, count = re.subn(
        r"^( +)let .* = try!? self\.handshakeState\.(read|write)Message\(.*\)$",
        r"\g<0>\n\1self.recordCheckpoint()",
        text,
        flags=re.MULTILINE,
    )
    if count != 6:
        raise ValueError(f"expected three steps per role, found {count} in total")
    handler.write_text(
        text
        + """
extension InboundNoiseHandshakeHandler {
    private func recordCheckpoint() {
        checkpoints.withLockedValue { hashes in
            // Only completed handshakes support channelBinding().
            if hashes.count == 2 {
                hashes.append(handshakeState.channelBinding())
            } else if let hash = Mirror(reflecting: handshakeState)
                .descendant("symmetricState", "h") as? [UInt8] {
                hashes.append(hash)
            }
        }
    }
}
"""
    )


def prepare(peer):
    variant, crypto = VARIANTS[peer]
    path = HERE / variant
    for name, revision in json.loads((HERE / "revisions.json").read_text()).items():
        checkout(path, name, revision)
    core = path / "deps/swift-libp2p-core"
    identity = path / "deps/swift-peer-id"
    replace(
        core,
        'url: "https://github.com/swift-libp2p/swift-peer-id.git", .upToNextMinor(from: "0.2.3")',
        'path: "../swift-peer-id"',
    )
    replace(identity, '.upToNextMinor(from: "0.2.7")', f'exact: "{crypto}"')
    # Crypto 0.3.0 requires macOS 13. Keep deployment targets equal for both builds.
    for package in (identity, core):
        replace(package, ".macOS(.v10_15)", ".macOS(.v13)")
    shutil.copyfile(HERE / "Package.swift", path / "Package.swift")
    source = path / "Sources"
    source.mkdir(exist_ok=True)
    shutil.copyfile(HERE / "main.swift", source / "main.swift")
    noise = path / "deps/swift-libp2p-noise/Sources/LibP2PNoise"
    for filename in (
        "Errors.swift",
        "Protobuf/NoiseHandshakePayload.pb.swift",
        "ChannelHandlers/HandshakeHandler.swift",
        "ChannelHandlers/EncryptionHandler.swift",
        "ChannelHandlers/DecryptionHandler.swift",
    ):
        shutil.copyfile(noise / filename, source / Path(filename).name)
    observe(source / "HandshakeHandler.swift")


if __name__ == "__main__":
    prepare(sys.argv[1])
