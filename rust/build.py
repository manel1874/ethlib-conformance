"""Build the Rust peer with observations of Snow's native handshake hash."""

import hashlib
import io
import os
import subprocess
import tarfile
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TARGET = ROOT / "target"
CRATE = "libp2p-noise"
VERSION = "0.47.0"

# The runner uses one process per connection. Only the handshake codec writes
# to this list, once per successfully encoded or decoded handshake message.
STORAGE = """
pub static HANDSHAKE_HASHES: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new());
"""
OBSERVE = "crate::HANDSHAKE_HASHES.lock().unwrap().push(self.session.get_handshake_hash().to_vec());"
SENT = """            |item, buffer| self.session.write_message(item, buffer),
        )?;"""
RECEIVED = "        Ok(Some(pb))"


def source_archive():
    packages = tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]
    (package,) = [p for p in packages if p["name"] == CRATE]
    if package["version"] != VERSION:
        raise RuntimeError(
            f"review the Noise observation points for {package['version']}"
        )
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    for path in (home / "registry/cache").glob(f"*/{CRATE}-{VERSION}.crate"):
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() == package["checksum"]:
            return data
    raise RuntimeError(f"no cached {CRATE}-{VERSION}.crate matching Cargo.lock")


def observe(crate):
    codec = crate / "src/io/framed.rs"
    source = codec.read_text()
    if source.count(SENT) != 1 or source.count(RECEIVED) != 1:
        raise RuntimeError("expected one Noise handshake encoder and decoder")
    source = source.replace(SENT, f"{SENT}\n        {OBSERVE}")
    codec.write_text(source.replace(RECEIVED, f"        {OBSERVE}\n{RECEIVED}"))
    with (crate / "src/lib.rs").open("a") as lib:
        lib.write(STORAGE)


def build():
    # Let Cargo populate its cache normally, then override only this invocation.
    flags = ["--locked", "--target-dir", TARGET]
    subprocess.run(["cargo", "build", *flags], cwd=ROOT, check=True)
    with tempfile.TemporaryDirectory(dir=TARGET) as temp:
        with tarfile.open(fileobj=io.BytesIO(source_archive())) as archive:
            archive.extractall(temp, filter="data")
        crate = Path(temp) / f"{CRATE}-{VERSION}"
        observe(crate)
        override = f'paths=["{crate.relative_to(ROOT).as_posix()}"]'
        command = ["cargo", "rustc", *flags, "--offline", "--config", override]
        subprocess.run(
            [*command, "--", "--cfg", "ethlib_observer"], cwd=ROOT, check=True
        )


if __name__ == "__main__":
    build()
