"""Run the Noise reference vector and local EthLib ↔ libp2p sessions."""

import argparse
import asyncio
import hashlib
import json
import subprocess
import tomllib
from datetime import UTC, datetime
from pathlib import Path

from prepare import FIXTURE, REV, ROOT, VENDOR

ORACLE = ROOT / ".lake/build/bin/oracle"
PEERS = {
    "go": ROOT / "go/go-peer",
    "rust": ROOT / "rust/target/debug/rust-peer",
    "c": ROOT / "c/build/c-peer",
    "cpp": ROOT / "cpp/build/cpp-peer",
    "elixir": ROOT / "elixir/elixir-peer",
    "needlefish": ROOT / "needlefish/needlefish-peer",
    "leanp2p": ROOT / "leanp2p/leanp2p-peer",
    "kotlin": ROOT / "kotlin/kotlin-peer",
    "asm-libp2p": ROOT / "asm-libp2p/asm-libp2p-peer",
    "sidewinder": ROOT / "sidewinder/sidewinder-peer",
    "blood": ROOT / "blood/blood-peer",
    "libp2p-rs": ROOT / "libp2p-rs/libp2p-rs-peer",
    "nim": ROOT / "nim/nim-peer",
    "jvm": ROOT / "jvm/jvm-peer",
    "js": ROOT / "js/js-peer",
    "python": ROOT / "python/python-peer",
    "zig": ROOT / "zig/zig-peer",
    "dotnet": ROOT / "dotnet/dotnet-peer",
    "swift": ROOT / "swift/swift-peer",
    "swift-legacy": ROOT / "swift/swift-legacy-peer",
}
HASH_PEERS = {
    "cpp",
    "elixir",
    "needlefish",
    "leanp2p",
    "kotlin",
    "asm-libp2p",
    "sidewinder",
    "libp2p-rs",
    "blood",
}
CONTROL_PEERS = {"c", "python", "dotnet", "zig", "swift", "swift-legacy"} | HASH_PEERS
DEFAULT_PEERS = ("go", "rust")
ROLES = ("initiator", "responder")
SUITE = b"Noise_XX_25519_ChaChaPoly_SHA256"
TIMEOUT = 30
CASE_ERRORS = (
    ValueError,
    KeyError,
    IndexError,
    OSError,
    EOFError,
    RuntimeError,
    subprocess.SubprocessError,
)


def match(label, got, expected):
    if got != expected:
        raise ValueError(f"{label}: expected {expected!r}, got {got!r}")


def base58(data):
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = int.from_bytes(data, "big")
    digits = ""
    while n:
        n, i = divmod(n, 58)
        digits = alphabet[i] + digits
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + digits


def records(binary, mode, inputs=()):
    data = b"".join(len(x).to_bytes(2, "big") + x for x in inputs)
    child = subprocess.run(
        [binary, mode], input=data, capture_output=True, timeout=TIMEOUT, check=False
    )
    if child.returncode:
        raise RuntimeError(child.stderr.decode())
    result = []
    data = child.stdout
    while data:
        size = int.from_bytes(data[:2], "big")
        if len(data) < size + 2:
            raise ValueError("truncated output record")
        result.append(data[2 : size + 2])
        data = data[size + 2 :]
    return result


def transcript(messages, prologue=b""):
    """Noise rev. 34 §§5.2, 5.3 and 7.5. MixHash includes empty payloads."""
    m1, m2, m3 = messages
    h = hashlib.sha256(SUITE + prologue).digest()  # The suite name is exactly 32 bytes.
    for token in (m1[:32], m1[32:], m2[:32], m2[32:80], m2[80:], m3[:48], m3[48:]):
        h = hashlib.sha256(h + token).digest()
    return h


def vector(binary):
    fixture = json.loads((VENDOR / FIXTURE).read_text())
    v = fixture["vector"]
    match("suite", v["name"], SUITE.decode())
    inputs = [
        bytes.fromhex(v[f"{side}_{field}"])
        for side in ("init", "resp")
        for field in ("static", "ephemeral", "prologue")
    ]
    match("prologue", inputs[2], inputs[5])
    messages = v["messages"]
    match("vector length", len(messages), 6)
    out = records(
        binary, "vector", inputs + [bytes.fromhex(m["payload"]) for m in messages]
    )
    match("vector record count", len(out), 8)
    for i, (actual, case) in enumerate(
        zip(out[:3] + out[5:], messages, strict=True), 1
    ):
        match(f"noise-c message {i}", actual.hex(), case["ciphertext"])
    for label, digest in zip(
        ("responder", "initiator", "wire"), [*out[3:5], transcript(out[:3], inputs[2])]
    ):
        match(label, digest.hex(), v["handshake_hash"])
    return {
        "source": fixture["source"],
        "commit": fixture["commit"],
        "handshake_hash": v["handshake_hash"],
        "messages": len(messages),
    }


async def relay(src, dst, sent):
    """Preserve the framed stream and retain just the first two records per side."""
    try:
        while header := await src.stdout.read(2):
            header += await src.stdout.readexactly(2 - len(header))
            body = await src.stdout.readexactly(int.from_bytes(header, "big"))
            if len(sent) < 2:
                sent.append(body)
            dst.stdin.write(header + body)
            await dst.stdin.drain()
    finally:
        dst.stdin.close()


def handshake_records(role, sent, received):
    """Order the available XX messages, excluding any transport frames."""
    first, second = (received, sent) if role == "initiator" else (sent, received)
    return first[:1] + second[:1] + first[1:2]


class ExchangeFailure(RuntimeError):
    def __init__(self, message, diagnostic=None, handshake=()):
        super().__init__(message)
        self.diagnostic = diagnostic
        self.lengths = list(map(len, handshake))


async def exchange(reference_args, adapter_args):
    """Keep both stderr streams separate, including when a peer rejects a handshake."""
    children = []
    sent, received = [], []
    try:
        async with asyncio.timeout(TIMEOUT):
            for args in (reference_args, adapter_args):
                children.append(
                    await asyncio.create_subprocess_exec(
                        *args,
                        stdin=asyncio.subprocess.PIPE,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )
                )
            ref, peer = children
            results = await asyncio.gather(
                relay(ref, peer, sent),
                relay(peer, ref, received),
                ref.stderr.read(),
                peer.stderr.read(),
                ref.wait(),
                peer.wait(),
                return_exceptions=True,
            )
            _, _, ref_log, adapter_log, _, _ = results
            if not ref.returncode and not peer.returncode:
                for result in results:
                    if isinstance(result, Exception):
                        raise result
            return (
                (ref.returncode, ref_log),
                (peer.returncode, adapter_log),
                sent,
                received,
            )
    finally:
        for child in children:
            if child.returncode is None:
                child.kill()
                await child.wait()


async def pair(reference_args, adapter_args, reference_name, name):
    left, right, sent, received = await exchange(reference_args, adapter_args)
    ref_code, ref_log = left
    peer_code, adapter_log = right
    if ref_code or peer_code:
        message = ref_log.decode(errors="replace").strip()
        diagnostic = None
        if reference_name == "EthLib" and message.startswith("{") and "\n" in message:
            data, message = message.split("\n", 1)
            diagnostic = json.loads(data)
        raise ExchangeFailure(
            f"{reference_name} ({ref_code}): {message} | "
            f"{name} ({peer_code}): {adapter_log.decode(errors='replace').strip()}",
            diagnostic,
            handshake_records(adapter_args[1], sent, received),
        )
    return json.loads(ref_log), json.loads(adapter_log), sent, received


async def control_session(name, ids):
    """Use the same binary on both sides, with the two distinct test identities."""
    one, two = ids
    client, server, sent, received = await pair(
        [PEERS[name], "initiator", two, "--control"],
        [PEERS[name], "responder", one],
        f"{name} initiator",
        f"{name} responder",
    )
    expected_client = {"local_peer": one, "remote_peer": two}
    expected_server = {"local_peer": two, "remote_peer": one}
    if name in HASH_PEERS:
        wire = transcript(handshake_records("responder", sent, received)).hex()
        expected_client["handshake_hash"] = wire
        expected_server["handshake_hash"] = wire
    match("control initiator", client, expected_client)
    match("control responder", server, expected_server)
    return {
        "status": "pass",
        "initiator": client,
        "responder": server,
        "echo_bytes": [6, 256, 4096],
    }


async def session(name, role, ids):
    lean_id, peer_id = ids
    other = "responder" if role == "initiator" else "initiator"
    reference, adapter, sent, received = await pair(
        [ORACLE, other], [PEERS[name], role, lean_id], "EthLib", name
    )
    remote = reference["remote_peer"]
    digest = reference["handshake_hash"]
    match("EthLib authenticated ID", base58(bytes(remote)), peer_id)
    match("adapter local ID", adapter["local_peer"], peer_id)
    match("adapter authenticated ID", adapter["remote_peer"], lean_id)
    handshake = handshake_records(role, sent, received)
    wire = transcript(handshake).hex()
    match("EthLib vs wire hash", bytes(digest).hex(), wire)
    peer_hash = adapter.get("handshake_hash")
    if name in HASH_PEERS or peer_hash is not None:
        match(f"{name} vs EthLib and wire hash", peer_hash, wire)
    return {
        "adapter_signature_bytes": reference["signature_bytes"],
        "adapter_extension_bytes": reference["extension_bytes"],
        "handshake_message_bytes": list(map(len, handshake)),
        "ethlib_and_wire_hash": wire,
        "adapter_handshake_hash": peer_hash,
        "ethlib_authenticated": base58(bytes(remote)),
        "adapter_authenticated": adapter["remote_peer"],
        "echo_bytes": [6, 256, 4096],
    }


def swift_pins(variant):
    lock = ROOT / "swift" / variant / "Package.resolved"
    return {
        entry["identity"]: entry["state"]
        for entry in json.loads(lock.read_text())["pins"]
    }


def versions(peers):
    pins = {"ethlib": REV}
    if "go" in peers:
        go = (ROOT / "go/go.mod").read_text()
        pins["go-libp2p"] = go.split("github.com/libp2p/go-libp2p ")[1].split()[0]
        pins["flynn/noise"] = go.split("github.com/flynn/noise ")[1].split()[0]
    if "rust" in peers:
        rust = tomllib.loads((ROOT / "rust/Cargo.lock").read_text())["package"]
        pins.update(
            {
                p["name"]: p["version"]
                for p in rust
                if p["name"] in ("libp2p-noise", "snow")
            }
        )
    if "c" in peers:
        pins["c-libp2p"] = (ROOT / "c/revision").read_text().strip()
    if "nim" in peers:
        deps = dict(
            line.split() for line in (ROOT / "nim/deps.lock").read_text().splitlines()
        )
        pins["nim-libp2p"] = deps["iftech/nim-libp2p"]
    if "jvm" in peers:
        for line in (ROOT / "jvm/gradle.lockfile").read_text().splitlines():
            if line.startswith(("io.libp2p:jvm-libp2p:", "tech.pegasys:noise-java:")):
                _, artifact, version = line.split("=")[0].split(":")
                pins[artifact] = version
    if "kotlin" in peers:
        for line in (ROOT / "kotlin/gradle.lockfile").read_text().splitlines():
            if line.startswith("org.signal.forks:noise-java:"):
                pins["org.signal.forks:noise-java"] = line.split("=")[0].split(":")[2]
    if "libp2p-rs" in peers:
        lock = tomllib.loads((ROOT / "libp2p-rs/Cargo.lock").read_text())
        pins["snow (libp2p-rs)"] = next(
            pkg["version"] for pkg in lock["package"] if pkg["name"] == "snow"
        )
    if "js" in peers:
        pkg = json.loads((ROOT / "js/package.json").read_text())
        pins["@chainsafe/libp2p-noise"] = pkg["dependencies"]["@chainsafe/libp2p-noise"]
    for peer, library in (
        ("cpp", "cpp-libp2p"),
        ("elixir", "libp2p-elixir"),
        ("needlefish", "needlefish"),
        ("leanp2p", "leanp2p"),
        ("kotlin", "kotlin-libp2p"),
        ("asm-libp2p", "asm-libp2p"),
        ("sidewinder", "sidewinder"),
        ("libp2p-rs", "libp2p-rs"),
        ("blood", "eth-cl-blood"),
        ("python", "py-libp2p"),
        ("zig", "zig-libp2p"),
        ("dotnet", "dotnet-libp2p"),
    ):
        if peer in peers:
            pins[library] = (ROOT / peer / "revision").read_text().strip()
    if "python" in peers:
        for dep in (ROOT / "python/requirements.lock").read_text().splitlines():
            if dep.startswith(("noiseprotocol==", "cryptography==")):
                name, version = dep.split("==")
                pins[name] = version
    if "dotnet" in peers:
        lock = json.loads((ROOT / "dotnet/packages.lock.json").read_text())
        for library in ("Noise.NET", "BouncyCastle.Cryptography"):
            pins[library] = lock["dependencies"]["net10.0"][library]["resolved"]
    if "swift" in peers or "swift-legacy" in peers:
        pins.update(json.loads((ROOT / "swift/revisions.json").read_text()))
        for name, variant in (("swift", "current"), ("swift-legacy", "legacy")):
            if name in peers:
                lock = swift_pins(variant)
                pins["swift-noise"] = lock["swift-noise"]["version"]
                pins[f"swift-libp2p-crypto ({name})"] = lock["swift-libp2p-crypto"][
                    "version"
                ]
    return pins


async def run(repeat, report, peers=DEFAULT_PEERS):
    result = {
        "utc": datetime.now(UTC).isoformat(),
        "suite": SUITE.decode(),
        "versions": versions(peers),
        "vectors": {},
        "sessions": [],
    }
    backends = {"ethlib": ORACLE}
    if "go" in peers:
        backends["flynn/noise"] = PEERS["go"]
    if "rust" in peers:
        backends["snow"] = PEERS["rust"]
    for name, binary in backends.items():
        try:
            row = vector(binary)
            row["status"] = "pass"
        except CASE_ERRORS as exc:
            row = {"status": "failed", "error": f"{type(exc).__name__}: {exc}"}
        result["vectors"][name] = row
        print(
            f"{row['status'].upper():6} {name} vs noise-c {row.get('error', '')}",
            flush=True,
        )

    try:
        ids = [base58(x) for x in records(ORACLE, "ids")]
        match("ID count", len(ids), 2)
    except CASE_ERRORS as exc:
        result["oracle_error"] = str(exc)
        print(f"ERROR  reference peer IDs: {exc}")
    else:
        for name in peers:
            if name not in CONTROL_PEERS:
                continue
            try:
                control = await control_session(name, ids)
            except CASE_ERRORS as exc:
                control = {"status": "failed", "error": str(exc)}
            result[f"{name}_control"] = control
            print(
                f"{control['status'].upper():6} {name} to {name} control {control.get('error', '')}",
                flush=True,
            )
        for i in range(repeat):
            for name in peers:
                for role in ROLES:
                    row = {"adapter": name, "role": role, "iteration": i + 1}
                    try:
                        row.update(await session(name, role, ids))
                        row["status"] = "pass"
                    except CASE_ERRORS as exc:
                        row.update(
                            status="failed", error=f"{type(exc).__name__}: {exc}"
                        )
                        if isinstance(exc, ExchangeFailure):
                            if exc.diagnostic is not None:
                                row["identity_diagnostic"] = exc.diagnostic
                            elif exc.lengths:
                                # The other peer can stop before sending an identity.
                                row["handshake_message_bytes"] = exc.lengths
                    result["sessions"].append(row)
                    if "identity_diagnostic" in row:
                        print(
                            "       Identity check",
                            json.dumps(row["identity_diagnostic"]),
                        )
                    print(
                        f"{row['status'].upper():6} {name} {role} #{i + 1} {row.get('error', '')}",
                        flush=True,
                    )
    passed = sum(s["status"] == "pass" for s in result["sessions"])
    result["sessions_passed"] = passed
    result["sessions_expected"] = len(ROLES) * len(peers) * repeat
    result["vectors_passed"] = sum(
        s["status"] == "pass" for s in result["vectors"].values()
    )
    report.write_text(json.dumps(result, indent=2) + "\n")
    print(
        f"{result['vectors_passed']}/{len(backends)} vector replays and {passed}/{result['sessions_expected']} sessions passed. Results in {report}"
    )
    return int(
        passed != result["sessions_expected"]
        or result["vectors_passed"] != len(backends)
        or any(
            result.get(f"{name}_control", {}).get("status") == "failed"
            for name in peers
        )
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--peers",
        nargs="+",
        choices=PEERS,
        default=DEFAULT_PEERS,
        help="space-separated adapters to run (default: go rust)",
    )
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--report", type=Path, default=Path("report.json"))
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error("--repeat must be positive")
    raise SystemExit(
        asyncio.run(run(args.repeat, args.report, tuple(dict.fromkeys(args.peers))))
    )
