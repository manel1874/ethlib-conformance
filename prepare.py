"""Materialize the Noise PR at its exact Git object ID for a standalone Lake build."""

import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REV = "5217a8d6513cfa2f4da0a205bd1d4e9d68a01782"
SOURCE = "https://github.com/ethereum/EthLib.git"
VENDOR = ROOT / ".ethlib"
FIXTURE = "bindings/python/tests/noise/noise_xx_vector.json"


def prepare():
    repo = os.environ.get("ETHLIB_REPO")
    if not repo:
        repo = ROOT / ".cache" / "EthLib.git"
        if not repo.exists():
            subprocess.run(["git", "init", "--bare", repo], check=True)
        if subprocess.run(
            ["git", "-C", repo, "cat-file", "-e", REV], check=False
        ).returncode:
            subprocess.run(
                ["git", "-C", repo, "fetch", "--depth=1", SOURCE, REV], check=True
            )
    files = [
        "EthLib",
        "lean-toolchain",
        "LICENSE",
        FIXTURE,
        "bindings/python/tests/noise/LICENSE.noise-c",
    ]
    archive = subprocess.check_output(["git", "-C", repo, "archive", REV, *files])
    VENDOR.mkdir(exist_ok=True)
    subprocess.run(["tar", "-xf", "-", "-C", VENDOR], input=archive, check=True)
    if (VENDOR / "lean-toolchain").read_bytes() != (
        ROOT / "lean-toolchain"
    ).read_bytes():
        raise RuntimeError("Lean toolchain differs from the pinned EthLib revision")
    print(f"Prepared EthLib {REV}")


if __name__ == "__main__":
    prepare()
