"""Build the two logging adapters from isolated copies of the pinned sources."""

import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / ".cache/direct"
ADAPTERS = {
    "dotnet": ("DotnetPeer.csproj", "Program.cs", "dotnet-peer", "packages.lock.json"),
    "zig": ("build.zig", "build.zig.zon", "peer.zig"),
}


def build():
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        work = Path(tmp)
        # Keep git apply rooted here even when the parent is a Git checkout.
        subprocess.run(["git", "init", "-q", work], check=True)
        for name, files in ADAPTERS.items():
            src = ROOT / name
            dst = work / name
            dst.mkdir()
            for item in ("revision", "build.sh", *files):
                shutil.copy2(src / item, dst)
            # Ignore local changes and generated files in the stock source trees.
            upstream = dst / "upstream"
            subprocess.run(
                [
                    "git",
                    "clone",
                    "-q",
                    "--no-checkout",
                    "--no-hardlinks",
                    src / "upstream",
                    upstream,
                ],
                check=True,
            )
            rev = (dst / "revision").read_text().strip()
            subprocess.run(
                ["git", "checkout", "-q", "--detach", rev], cwd=upstream, check=True
            )
        subprocess.run(
            ["git", "apply", ROOT / "direct/observe.patch"], cwd=work, check=True
        )
        for name in ADAPTERS:
            subprocess.run(["./build.sh"], cwd=work / name, check=True)

        shutil.copytree(work / "dotnet/bin", OUT / "bin", dirs_exist_ok=True)
        shutil.copy2(work / "dotnet/dotnet-peer", OUT)
        shutil.copy2(work / "zig/zig-peer", OUT)


if __name__ == "__main__":
    build()
