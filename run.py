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
AUTH_VECTORS = ROOT / "vectors/xx.json"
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
# The alternate Swift build is a historical comparison of the same adapter.
ALL_PEERS = tuple(name for name in PEERS if name != "swift-legacy")
CONTROL_PEERS = set(PEERS) - {"go", "rust", "jvm", "js", "nim"}
DEFAULT_PEERS = ("go", "rust")
ROLES = ("initiator", "responder")
COMPLETION_CHECKS = ("stepThree", "staticBound", "signatureVerified", "peerIdDerived")
SUITE = b"Noise_XX_25519_ChaChaPoly_SHA256"
TIMEOUT = 30
CASE_ERRORS = (
    TypeError,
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


def framed(inputs):
    return b"".join(len(x).to_bytes(2, "big") + x for x in inputs)


def records(binary, mode, inputs=()):
    data = framed(inputs)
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


def transcript_hashes(messages, prologue=b""):
    """Reconstruct h after each XX message per Noise rev. 34 §§5.2, 5.3 and 7.5."""
    m1, m2, m3 = messages
    h = hashlib.sha256(SUITE + prologue).digest()  # The suite name is exactly 32 bytes.
    hashes = []
    for fields in (
        (m1[:32], m1[32:]),
        (m2[:32], m2[32:80], m2[80:]),
        (m3[:48], m3[48:]),
    ):
        for field in fields:  # Even an empty payload gets a MixHash.
            h = hashlib.sha256(h + field).digest()
        hashes.append(h)
    return hashes


def transcript(messages, prologue=b""):
    return transcript_hashes(messages, prologue)[-1]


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


def authenticated_inputs(case):
    inputs = []
    for role in ROLES:
        side = case[role]
        inputs.extend(bytes.fromhex(side[k]) for k in ("static", "ephemeral"))
        ext = side["extensions"]
        inputs.append(b"\0" if ext is None else b"\1" + bytes.fromhex(ext))
    inputs.extend(bytes.fromhex(p) for p in case["transport_plaintexts"])
    match("auth-vector input count", len(inputs), 9)
    return inputs


def authenticated_vector(binary, case):
    """Reproduce a signed libp2p XX fixture from inputs alone, on both endpoints."""
    out = records(binary, "auth-vector", authenticated_inputs(case))
    match("auth-vector output count", len(out), 16)

    messages = out[:9:3]
    hashes = [h.hex() for h in transcript_hashes(messages)]
    for i, (message, expected) in enumerate(
        zip(messages, case["handshake"], strict=True)
    ):
        label = f"message {i + 1}"
        match(f"{label} bytes", message.hex(), expected["body"])
        match(f"{label} wire hash", hashes[i], expected["hash"])
        match(f"{label} writer hash", out[3 * i + 1].hex(), hashes[i])
        match(f"{label} reader hash", out[3 * i + 2].hex(), hashes[i])

    authenticated = {}
    for role, index in (("responder", 9), ("initiator", 11)):
        match(f"{role} identity payload", out[index].hex(), case[role]["payload"])
        authenticated[role] = base58(out[index + 1])
        match(f"{role} peer ID", authenticated[role], case[role]["peer_id"])
    for i, (body, expected) in enumerate(
        zip(out[13:], case["transport_ciphertexts"], strict=True), 1
    ):
        match(f"transport {i}", body.hex(), expected)
    return {"handshake_hashes": hashes, "authenticated": authenticated}


class FrameLog(list):
    """Keep the first two bodies for XX and the length of every relayed record."""

    def __init__(self):
        super().__init__()
        self.lengths = []

    def record(self, body):
        self.lengths.append(len(body))
        if len(self) < 2:
            self.append(body)


async def relay(src, dst, sent):
    """Forward each framed record without changing its bytes."""
    try:
        while header := await src.stdout.read(2):
            header += await src.stdout.readexactly(2 - len(header))
            body = await src.stdout.readexactly(int.from_bytes(header, "big"))
            sent.record(body)
            dst.stdin.write(header + body)
            await dst.stdin.drain()
    finally:
        dst.stdin.close()


def handshake_records(role, sent, received):
    """Order the available XX messages, excluding any transport frames."""
    first, second = (received, sent) if role == "initiator" else (sent, received)
    return first[:1] + second[:1] + first[1:2]


class ExchangeFailure(RuntimeError):
    def __init__(self, message, diagnostic=None, handshake=(), frame_lengths=None):
        super().__init__(message)
        self.diagnostic = diagnostic
        self.lengths = list(map(len, handshake))
        self.frame_lengths = frame_lengths


async def exchange(reference_args, adapter_args, setup=b"", *, channels=None):
    """Keep both stderr streams separate, including when a peer rejects a handshake."""
    children = []
    sent, received = FrameLog(), FrameLog()
    try:
        async with asyncio.timeout(TIMEOUT):
            for i, args in enumerate((reference_args, adapter_args)):
                children.append(
                    await asyncio.create_subprocess_exec(
                        *args,
                        stdin=channels[i].reader
                        if channels
                        else asyncio.subprocess.PIPE,
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    )
                )
            ref, peer = children
            if setup:
                if channels:
                    raise ValueError("fixture setup requires ordinary pipes")
                # The two local fixture records precede, and never enter, the wire transcript.
                ref.stdin.write(setup)
                await ref.stdin.drain()
            if channels:
                forwards = (
                    channels[1].relay(ref.stdout, sent),
                    channels[0].relay(peer.stdout, received),
                )
            else:
                forwards = (relay(ref, peer, sent), relay(peer, ref, received))
            results = await asyncio.gather(
                *forwards,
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


async def pair(
    reference_args, adapter_args, reference_name, name, setup=b"", *, channels=None
):
    kwargs = {"channels": channels} if channels else {}
    left, right, sent, received = await exchange(
        reference_args, adapter_args, setup, **kwargs
    )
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
            (sent.lengths, received.lengths),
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
    messages = handshake_records("responder", sent, received)
    match("control initiator", client, expected_peer(one, two, messages))
    match("control responder", server, expected_peer(two, one, messages))
    return {
        "status": "pass",
        "initiator": client,
        "responder": server,
        "echo_bytes": [6, 256, 4096],
    }


def expected_peer(local, remote, messages):
    hashes = [h.hex() for h in transcript_hashes(messages)]
    return {
        "local_peer": local,
        "remote_peer": remote,
        "handshake_hash": hashes[-1],
        "handshake_hashes": hashes,
    }


async def session(name, role, ids, case=None):
    lean_id = ids[0]
    other = "responder" if role == "initiator" else "initiator"
    args = [ORACLE, other]
    setup = b""
    if case is not None:
        # Identity 1 signs the static key independently of its XX role. The
        # external peer always keeps identity 2 and its own key generation.
        fixture = case["initiator"]
        match("signed fixture identity", fixture["peer_id"], lean_id)
        args.append("--fixture-payload")
        setup = framed(bytes.fromhex(fixture[k]) for k in ("static", "payload"))
    reference, adapter, sent, received = await pair(
        args, [PEERS[name], role, lean_id], "EthLib", name, setup
    )
    return validate_session(
        name, role, ids, reference, adapter, sent, received, [6, 256, 4096]
    )


def validate_session(name, role, ids, reference, adapter, sent, received, echo_sizes):
    lean_id, peer_id = ids
    remote = reference["remote_peer"]
    digest = reference["handshake_hash"]
    match("EthLib authenticated ID", base58(bytes(remote)), peer_id)
    match("adapter local ID", adapter["local_peer"], peer_id)
    match("adapter authenticated ID", adapter["remote_peer"], lean_id)
    observation = reference["authentication"]
    if not isinstance(observation, dict):
        raise TypeError("expected an EthLib authentication report")
    for field in COMPLETION_CHECKS:
        if observation.get(field) is not True:
            raise ValueError(f"EthLib completion check missing or false: {field}")
    handshake = handshake_records(role, sent, received)
    wire_hashes = [h.hex() for h in transcript_hashes(handshake)]
    wire = wire_hashes[-1]
    checkpoints = reference.get("handshake_hashes")
    if not isinstance(checkpoints, list):
        raise TypeError("EthLib missing handshake checkpoints")
    lean_hashes = [bytes(h).hex() for h in checkpoints]
    native = adapter.get("handshake_hashes")
    match("EthLib checkpoint count", len(lean_hashes), 3)
    if not isinstance(native, list):
        raise TypeError(f"{name} missing handshake checkpoints")
    match(f"{name} checkpoint count", len(native), 3)
    for i, expected in enumerate(wire_hashes):
        match(f"message {i + 1} EthLib vs wire", lean_hashes[i], expected)
        match(f"message {i + 1} {name} vs wire", native[i], expected)
    match("EthLib vs wire hash", bytes(digest).hex(), wire)
    peer_hash = adapter.get("handshake_hash")
    match(f"{name} vs EthLib and wire hash", peer_hash, wire)
    return {
        "adapter_signature_bytes": reference["signature_bytes"],
        "adapter_extension_bytes": reference["extension_bytes"],
        "handshake_message_bytes": list(map(len, handshake)),
        "ethlib_and_wire_hash": wire,
        "adapter_handshake_hash": peer_hash,
        "ethlib_and_wire_hashes": wire_hashes,
        "adapter_handshake_hashes": native,
        "ethlib_authenticated": base58(bytes(remote)),
        "ethlib_checks": observation,
        "adapter_authenticated": adapter["remote_peer"],
        "echo_bytes": echo_sizes,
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
                if p["name"] in ("libp2p-noise", "libp2p-identity", "snow", "prost")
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


def signed_fixtures():
    fixtures = json.loads(AUTH_VECTORS.read_text())
    match("auth-vector suite", fixtures["suite"], SUITE.decode())
    match("auth-vector reference", fixtures["ethlib"], REV)
    cases = fixtures["cases"]
    if not cases or len({c["name"] for c in cases}) != len(cases):
        raise ValueError("expected distinct authenticated vector cases")
    return cases


def check_authenticated(backends):
    cases = signed_fixtures()
    results = {}
    for name, binary in backends.items():
        results[name] = {}
        for case in cases:
            try:
                row = authenticated_vector(binary, case)
                row["status"] = "pass"
            except CASE_ERRORS as exc:
                row = {"status": "failed", "error": f"{type(exc).__name__}: {exc}"}
            results[name][case["name"]] = row
            print(
                f"{row['status'].upper():6} {name} authenticated XX "
                f"{case['name']} {row.get('error', '')}",
                flush=True,
            )
    return results


async def live_sessions(result, peers, repeat, cases, jobs):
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
        limit = asyncio.Semaphore(jobs)

        async def attempt(name, role, i, case):
            row = {"adapter": name, "role": role, "iteration": i}
            if case is not None:
                row["fixture"] = case["name"]
            try:
                async with limit:
                    row.update(await session(name, role, ids, case))
                row["status"] = "pass"
            except CASE_ERRORS as exc:
                row.update(status="failed", error=f"{type(exc).__name__}: {exc}")
                if isinstance(exc, ExchangeFailure):
                    if exc.diagnostic is not None:
                        row["identity_diagnostic"] = exc.diagnostic
                    elif exc.lengths:
                        row["handshake_message_bytes"] = exc.lengths
            if "identity_diagnostic" in row:
                print("       Identity check", json.dumps(row["identity_diagnostic"]))
            print(
                f"{row['status'].upper():6} {name} {role} #{i} "
                f"{row.get('fixture', '')} {row.get('error', '')}",
                flush=True,
            )
            return row

        # Keep report order independent of the order in which the processes finish.
        for key, inputs in (("sessions", [None] * repeat), ("payload_sessions", cases)):
            if inputs:
                result[key] = await asyncio.gather(
                    *(
                        attempt(name, role, i, case)
                        for i, case in enumerate(inputs, 1)
                        for name in peers
                        for role in ROLES
                    )
                )


async def run(
    repeat,
    report,
    peers=DEFAULT_PEERS,
    *,
    vectors_only=False,
    jobs=1,
    fixture_payloads=False,
):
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

    authenticated = check_authenticated(backends)
    result["authenticated_vectors"] = authenticated
    checks = [case for cases in authenticated.values() for case in cases.values()]
    verified = sum(case["status"] == "pass" for case in checks)
    result["authenticated_vectors_passed"] = verified
    result["authenticated_vectors_expected"] = len(checks)

    payload_summary = ""
    if not vectors_only:
        cases = signed_fixtures() if fixture_payloads else []
        await live_sessions(result, peers, repeat, cases, jobs)
        if fixture_payloads:
            count = sum(
                s["status"] == "pass" for s in result.get("payload_sessions", [])
            )
            total = len(peers) * len(ROLES) * len(cases)
            result.update(
                payload_sessions_passed=count, payload_sessions_expected=total
            )
            payload_summary = f" and {count}/{total} signed payload sessions"
    passed = sum(s["status"] == "pass" for s in result["sessions"])
    result["sessions_passed"] = passed
    result["sessions_expected"] = (
        0 if vectors_only else len(ROLES) * len(peers) * repeat
    )
    result["vectors_passed"] = sum(
        s["status"] == "pass" for s in result["vectors"].values()
    )
    report.write_text(json.dumps(result, indent=2) + "\n")
    live_summary = (
        "" if vectors_only else f" and {passed}/{result['sessions_expected']} sessions"
    )
    print(
        f"{result['vectors_passed']}/{len(backends)} noise-c replays, "
        f"{verified}/{len(checks)} authenticated replays{live_summary}{payload_summary} passed. Results in {report}"
    )
    return int(
        passed != result["sessions_expected"]
        or result.get("payload_sessions_passed")
        != result.get("payload_sessions_expected")
        or verified != len(checks)
        or result["vectors_passed"] != len(backends)
        or any(
            result.get(f"{name}_control", {}).get("status") == "failed"
            for name in peers
        )
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument(
        "--all",
        action="store_true",
        help="run all implementations, using current Swift",
    )
    selection.add_argument(
        "--peers",
        nargs="+",
        choices=PEERS,
        default=DEFAULT_PEERS,
        help="space-separated adapters to run (default: go rust)",
    )
    parser.add_argument(
        "--vectors-only",
        action="store_true",
        help="replay the noise-c and signed XX fixtures without live sessions",
    )
    parser.add_argument(
        "--jobs", type=int, default=1, help="maximum concurrent local sessions"
    )
    parser.add_argument(
        "--fixture-payloads",
        action="store_true",
        help="also send each of the nine fixed identity-1 payloads in both roles",
    )
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--report", type=Path, default=Path("report.json"))
    args = parser.parse_args()
    if args.all:
        args.peers = ALL_PEERS
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    if args.fixture_payloads and args.vectors_only:
        parser.error("--fixture-payloads requires live sessions")
    if args.vectors_only and set(args.peers) - set(DEFAULT_PEERS):
        parser.error("--vectors-only supports go and rust")
    if args.repeat < 1:
        parser.error("--repeat must be positive")
    raise SystemExit(
        asyncio.run(
            run(
                args.repeat,
                args.report,
                tuple(dict.fromkeys(args.peers)),
                vectors_only=args.vectors_only,
                jobs=args.jobs,
                fixture_payloads=args.fixture_payloads,
            )
        )
    )
