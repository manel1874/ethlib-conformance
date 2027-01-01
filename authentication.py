"""Check the Noise identity fixtures and attribute local peer-ID policy decisions."""

import argparse
import asyncio
import hashlib
import itertools
import json
from datetime import UTC, datetime
from pathlib import Path

import run

# How the adapter calls the library. This does not assert which layer enforces the ID.
BOTH = {"go", "nim", "jvm", "js", "kotlin", "swift", "swift-legacy", "dotnet", "zig"}
DIAL_ONLY = {"python", "cpp", "blood"}
CHECKS = ("signed_association", "other_static", "other_identity")


def identity_checks(binary, case):
    """Check two signed public fixtures offline. No handshake bytes are modified."""
    inputs = [
        bytes.fromhex(case[role][key])
        for role in run.ROLES
        for key in ("static", "payload")
    ]
    outputs = run.records(binary, "identity-checks", inputs)
    run.match("identity output count", len(outputs), 4)
    observations = {}
    for i, role in enumerate(run.ROLES):
        peer = run.base58(outputs[2 * i])
        run.match(f"{role} derived peer ID", peer, case[role]["peer_id"])
        flags = outputs[2 * i + 1]
        run.match(f"{role} verification count", len(flags), len(CHECKS))
        for field, value, expected in zip(CHECKS, flags, (1, 0, 0), strict=True):
            run.match(f"{role} {field}", value, expected)
        observations[role] = {
            "peer_id": peer,
            **dict(zip(CHECKS, map(bool, flags), strict=True)),
        }
    return observations


def fixtures(peers):
    backends = {"ethlib": run.ORACLE}
    backends.update({p: run.PEERS[p] for p in ("go", "rust") if p in peers})
    results = {p: {"status": "unsupported"} for p in peers if p not in backends}
    cases = run.signed_fixtures()
    for name, binary in backends.items():
        rows = {}
        for case in cases:
            try:
                rows[case["name"]] = identity_checks(binary, case)
            except run.CASE_ERRORS as exc:
                rows[case["name"]] = {"error": str(exc)}
        passed = sum("error" not in row for row in rows.values())
        results[name] = {
            "status": "pass" if passed == len(cases) else "failed",
            "passed": passed,
            "cases": rows,
        }
        print(f"{name}: {passed}/{len(cases)} paired identity fixtures")
    return results


def supplied(name, role):
    return name in BOTH or (name in DIAL_ONLY and role == "initiator")


def id_decision(name, role, log, actual, expected):
    """Only recognize a specific ID diagnostic from the pinned code path."""
    lines = (
        log.decode(errors="replace")
        .replace(actual, "<remote>")
        .replace(expected, "<expected>")
        .splitlines()
    )
    native = {
        "go": "handshake: peer id mismatch: expected <expected>, but remote key matches <remote>",
        "nim": "Error: unhandled exception: Noise handshake, peer id don't match! <remote> != <expected> [NoiseHandshakeError]",
        "kotlin": 'Exception in thread "main" PeerId mismatch: expected <expected>, but remote key matches <remote>',
        "js": "UnexpectedPeerError: Payload identity key <remote> does not match expected remote identity key <expected>",
        "python": "libp2p.security.noise.exceptions.PeerIDMismatchesPubkey: peer id does not correspond to the received pubkey: remote_peer=<expected>, remote_peer_id_from_pubkey=<remote>",
        "dotnet": "Libp2pException: Noise handshake identity does not match the expected remote peer ID.",
        "zig": "zig-peer: PeerIdMismatch",
        "swift": "Swift Noise: remotePeerMismatch",
        "cpp": "EXPECTED_PEER_MISMATCH",
        "blood": "EXPECTED_PEER_MISMATCH",
    }
    # InvalidRemotePubKey also represents other errors. Require the exact ID-check frame.
    matches = []
    if (
        name == "jvm"
        and role == "initiator"
        and (
            "Caused by: io.libp2p.security.InvalidRemotePubKey" in lines
            and any(
                line.strip()
                == "at io.libp2p.security.noise.NoiseIoHandshake.channelRead0(NoiseXXSecureChannel.kt:145)"
                for line in lines
            )
        )
    ):
        matches.append(
            ("library", "InvalidRemotePubKey at NoiseXXSecureChannel.kt:145")
        )
    adapter = {
        "c": "C authenticated an unexpected peer",
        "cpp": "unexpected peer ID",
        "rust": 'Error: "expected peer <expected>, authenticated <remote>"',
        "libp2p-rs": 'Error: "expected peer <expected>, authenticated <remote>"',
        "elixir": "** (RuntimeError) authenticated <remote>, expected <expected>",
        "leanp2p": "uncaught exception: unexpected peer <remote>",
        "asm-libp2p": "asm-libp2p: unexpected peer ID",
        "sidewinder": 'Error: Custom { kind: Other, error: "peer ID mismatch" }',
        "needlefish": "error: PeerIdMismatch",
        "jvm": 'Exception in thread "main" java.io.IOException: unexpected remote peer <remote>',
        "python": "ValueError: authenticated <remote>, expected <expected>",
        "blood": "unexpected authenticated peer",
        "swift": "Swift Noise: identityMismatch",
        "zig": "zig-peer: AdapterPeerIdMismatch",
    }
    if name == "swift-legacy":
        name = "swift"
    if supplied(name, role) and native.get(name) in lines:
        matches.append(("library", native[name]))
    if adapter.get(name) in lines:
        matches.append(("adapter", adapter[name]))
    if len(matches) != 1:
        raise ValueError("unrecognized or ambiguous peer ID diagnostic")
    return matches[0]


async def policy(name, role, actual, expected):
    """Only change the local caller's expectation, leaving both signing identities intact."""
    other = "responder" if role == "initiator" else "initiator"
    try:
        _, (code, log), _, _ = await run.exchange(
            [run.ORACLE, other], [run.PEERS[name], role, expected]
        )
        if code == 0:
            return {
                "status": "failed",
                "error": "adapter reported success with a different expected ID",
            }
        if code != 1:
            raise RuntimeError(f"unexpected adapter exit status {code}")
        layer, evidence = id_decision(name, role, log, actual, expected)
        return {"status": "rejected", "by": layer, "evidence": evidence}
    except run.CASE_ERRORS as exc:
        return {"status": "inconclusive", "error": f"{type(exc).__name__}: {exc}"}


def controls(report, ids):
    """Require both roles at each iteration and the same dependency revisions."""
    run.match("suite", report["suite"], run.SUITE.decode())
    rows = report["sessions"]
    peers = tuple(dict.fromkeys(r["adapter"] for r in rows))
    if not peers or not set(peers).issubset(run.PEERS):
        raise ValueError("missing or unknown adapters")
    run.match("versions", report["versions"], run.versions(peers))
    run.match("reference replays", report["vectors_passed"], len(report["vectors"]))
    run.match(
        "signed replays",
        report["authenticated_vectors_passed"],
        report["authenticated_vectors_expected"],
    )
    for name in run.CONTROL_PEERS.intersection(peers):
        run.match(f"{name} control", report[f"{name}_control"]["status"], "pass")
    repeat, remainder = divmod(len(rows), len(peers) * len(run.ROLES))
    run.match("partial round", remainder, 0)
    run.match("session count", report["sessions_expected"], len(rows))
    run.match(
        "successful sessions",
        report["sessions_passed"],
        sum(r["status"] == "pass" for r in rows),
    )
    summary = {
        name: {
            role: {
                "passed": 0,
                "ethlib_identity_rejections": 0,
                "errors": 0,
                "expected_id_supplied": supplied(name, role),
            }
            for role in run.ROLES
        }
        for name in peers
    }
    for row, expected in zip(
        rows, itertools.product(range(1, repeat + 1), peers, run.ROLES), strict=True
    ):
        name, role = row["adapter"], row["role"]
        run.match("session order", (row["iteration"], name, role), expected)
        counts = summary[name][role]
        if row["status"] == "pass":
            for check in run.COMPLETION_CHECKS:
                if row["ethlib_checks"].get(check) is not True:
                    raise ValueError(f"{name} {role}: missing or false {check}")
            run.match("reference peer", row["ethlib_authenticated"], ids[1])
            run.match("adapter peer", row["adapter_authenticated"], ids[0])
            native = row["adapter_handshake_hashes"]
            run.match("checkpoint count", len(native), 3)
            run.match("checkpoints", native, row["ethlib_and_wire_hashes"])
            run.match("native final", row["adapter_handshake_hash"], native[-1])
            run.match("EthLib final", row["ethlib_and_wire_hash"], native[-1])
            run.match("echoes", row["echo_bytes"], [6, 256, 4096])
            counts["passed"] += 1
        elif (
            row["status"] == "failed"
            and "NoiseError.identity" in row["error"]
            and row.get("identity_diagnostic", {}).get("expected_identity_key") is True
            and row["identity_diagnostic"].get("message")
            == (3 if role == "initiator" else 2)
        ):
            counts["ethlib_identity_rejections"] += 1
        else:
            counts["errors"] += 1
    return summary


async def collect(source, target):
    raw = source.read_bytes()
    ids = [run.base58(i) for i in run.records(run.ORACLE, "ids")]
    run.match("fixture IDs", len(ids), 2)
    (alternate,) = run.records(run.ORACLE, "alternate-id")
    expected = run.base58(alternate)
    if not all(ids) or ids[0] == ids[1] or not expected or expected in ids:
        raise ValueError("expected a distinct third fixture ID")
    live = json.loads(raw)
    summary = controls(live, ids)
    checks = fixtures(summary)
    ok = all(row["status"] != "failed" for row in checks.values())
    for name, roles in summary.items():
        for role, counts in roles.items():
            if counts["errors"] or counts["ethlib_identity_rejections"]:
                outcome = {
                    "status": "blocked",
                    "reason": "matching-ID sessions did not all succeed",
                }
            else:
                outcome = await policy(name, role, ids[0], expected)
            counts["different_expected_id"] = outcome
            print(name, role, outcome["status"], outcome.get("by", ""), flush=True)
            ok &= outcome["status"] == "rejected"
    result = {
        "utc": datetime.now(UTC).isoformat(),
        "versions": live["versions"],
        "suite": live["suite"],
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "source_utc": live["utc"],
        "ethlib_checks": run.COMPLETION_CHECKS,
        "reference_peer_id": ids[0],
        "adapter_peer_id": ids[1],
        "alternate_expected_id": expected,
        "identity_fixtures": checks,
        "live": summary,
    }
    target.write_text(json.dumps(result, indent=2) + "\n")
    return int(not ok)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--sessions",
        type=Path,
        required=True,
        help="fresh run.py report from the same builds",
    )
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if args.report.resolve() == args.sessions.resolve():
        parser.error("keep the two reports separate")
    raise SystemExit(asyncio.run(collect(args.sessions, args.report)))
