"""Print reproducible libp2p XX fixtures after all three backends agree."""

import hashlib
import itertools
import json

import run

# Public test inputs only. Field 2 of NoiseExtensions is repeated stream_muxers.
EXTENSIONS = {"omitted": None, "empty": "", "yamux": b"\x12\x0c/yamux/1.0.0".hex()}


def participant(name, role, extension):
    def key(kind):
        label = f"ethlib-conformance/xx/v1/{name}/{role}/{kind}"
        return hashlib.sha256(label.encode("ascii")).hexdigest()

    return {
        "static": key("static"),
        "ephemeral": key("ephemeral"),
        "extensions": EXTENSIONS[extension],
    }


def generate(init, resp):
    name = f"{init}-{resp}"
    case = {
        "name": name,
        "initiator": participant(name, "initiator", init),
        "responder": participant(name, "responder", resp),
        "transport_plaintexts": [
            b"ethlib".hex(),
            bytes(range(32)).hex(),
            b"noise-xx".hex(),
        ],
    }
    out = run.records(run.ORACLE, "auth-vector", run.authenticated_inputs(case))
    run.match("auth-vector output count", len(out), 16)
    case["handshake"] = [
        {"body": out[i].hex(), "hash": out[i + 1].hex()} for i in (0, 3, 6)
    ]
    for role, i in (("responder", 9), ("initiator", 11)):
        case[role]["payload"] = out[i].hex()
        case[role]["peer_id"] = run.base58(out[i + 1])
    case["transport_ciphertexts"] = [c.hex() for c in out[13:]]

    for backend in (run.ORACLE, run.PEERS["go"], run.PEERS["rust"]):
        run.authenticated_vector(backend, case)
    return case


if __name__ == "__main__":
    vectors = {
        "ethlib": run.REV,
        "suite": run.SUITE.decode(),
        "cases": [generate(a, b) for a, b in itertools.product(EXTENSIONS, repeat=2)],
    }
    print(json.dumps(vectors, indent=2))
