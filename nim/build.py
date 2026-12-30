"""Build only the Noise dependency tree using the Nimbus submodule revisions."""

import concurrent.futures
import os
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEPS = HERE / ".deps"


def fetch(entry):
    repo, rev = entry.split()
    dest = DEPS / repo.split("/")[1]

    def git(*args):
        return subprocess.check_output(["git", "-C", dest, *args], text=True).strip()

    if not (dest / ".git").exists():
        dest.mkdir(exist_ok=True)
        git("init", "--quiet")
    head = subprocess.run(
        ["git", "-C", dest, "rev-parse", "--verify", "--quiet", "HEAD"],
        text=True,
        capture_output=True,
        check=False,
    )
    if head.stdout.strip() != rev:
        git("fetch", "--quiet", "--depth=1", f"https://github.com/{repo}.git", rev)
        git("checkout", "--quiet", "--detach", rev)
    if (dest / ".gitmodules").exists():
        git("submodule", "update", "--init", "--recursive", "--depth=1")
    return dest


def main():
    DEPS.mkdir(exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(5) as pool:
        paths = list(pool.map(fetch, (HERE / "deps.lock").read_text().splitlines()))
    subprocess.run(
        [
            os.environ.get("NIM", "nim"),
            "c",
            "--noNimblePath",
            "--mm:refc",
            "-d:release",
            "-d:libp2p_pki_schemes=secp256k1",
            "-d:chronicles_log_level=FATAL",
            "-d:chronicles_sinks=textlines[stderr]",
            "--nimcache:.nimcache",
            "--out:nim-peer",
            *(f"--path:{path}" for path in paths),
            "peer.nim",
        ],
        cwd=HERE,
        check=True,
    )


if __name__ == "__main__":
    main()
