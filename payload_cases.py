"""Generate positive protobuf compatibility cases for Noise XX messages 2 and 3."""

import hashlib
from dataclasses import dataclass

import run

# Field 15 is outside the pinned NoiseHandshakePayload schema.
UNKNOWN = {
    "varint": bytes.fromhex("78 96 01"),
    "fixed64": bytes.fromhex("79 01 02 03 04 05 06 07 08"),
    "bytes": bytes.fromhex("7a 03 01 02 03"),
    "fixed32": bytes.fromhex("7d 01 02 03 04"),
}
POSITIONS = ("before-key", "before-signature", "before-extensions", "last")
SIZES = (127, 128, 255, 256, 16383, 16384, 32767, 32768)
# The role is always the adapter's. EthLib writes message 2 or 3 respectively.
MESSAGE = {"initiator": (2, 96), "responder": (3, 64)}


@dataclass(frozen=True)
class Case:
    static: bytes
    original: bytes
    payload: bytes
    extension_size: int | None

    def describe(self, role):
        message, overhead = MESSAGE[role]
        return {
            "message": message,
            "message_bytes": len(self.payload) + overhead,
            "payload_bytes": len(self.payload),
            "extension_bytes": self.extension_size,
            "payload_sha256": hashlib.sha256(self.payload).hexdigest(),
        }


def fixture(label):
    entry = next(c for c in run.signed_fixtures() if c["name"] == label)["initiator"]
    return bytes.fromhex(entry["static"]), bytes.fromhex(entry["payload"])


def fixture_fields(payload):
    """Split only the original signed fixtures, whose lengths fit one byte."""
    fields = {}
    while payload:
        if len(payload) < 2:
            raise ValueError("incomplete field header")
        tag, size = payload[:2]
        if tag not in (10, 18, 34) or size >= 128 or size + 2 > len(payload):
            raise ValueError("unexpected fixture field or length")
        number = tag >> 3
        if number in fields:
            raise ValueError("repeated fixture field")
        fields[number], payload = payload[: size + 2], payload[size + 2 :]
    if list(fields) not in ([1, 2], [1, 2, 4]):
        raise ValueError("expected the original fixture field order")
    return fields


def forward_cases():
    static, original = fixture("yamux-empty")
    parts = list(fixture_fields(original).values())
    size = len(parts[2]) - 2
    cases = {"control": Case(static, original, original, size)}
    for kind, field in UNKNOWN.items():
        for i, position in enumerate(POSITIONS):
            wire = b"".join([*parts[:i], field, *parts[i:]])
            cases[kind + "/" + position] = Case(static, original, wire, size)
    return cases


def varint(n):
    if n < 0:
        raise ValueError("negative length")
    encoded = bytearray()
    while n >= 128:
        encoded.append(128 | (n & 127))
        n >>= 7
    encoded.append(n)
    return bytes(encoded)


def value_size(total, tag):
    """Solve tag bytes + varint bytes + value bytes = total for a bounded field."""
    for width in (1, 2, 3):
        size = total - len(tag) - width
        if size >= 0 and len(varint(size)) == width:
            return size
    raise ValueError(f"unrepresentable field size {total}")


def extension(size):
    if size == 0:
        return b""
    # noise-libp2p reserves code points above 1024 for experiments.
    tag = varint((1025 << 3) | 2)
    length = value_size(size, tag)
    return tag + varint(length) + bytes(length)


def size_cases(role):
    static, base = fixture("omitted-omitted")
    _, overhead = MESSAGE[role]
    cases = {}

    def add(label, size):
        payload = base
        if size is not None:
            payload += b"\x22" + varint(size) + extension(size)
        cases[label] = Case(static, payload, payload, size)

    add("control/omitted", None)
    add("control/empty", 0)
    add("control/small", 8)
    for target in SIZES:
        add(f"extension/{target}", target)
        add(f"payload/{target}", value_size(target - len(base), b"\x22"))
        # Even without extensions the signed fixture exceeds 128 bytes on the wire.
        if target >= 255:
            size = value_size(target - overhead - len(base), b"\x22")
            add(f"message/{target}", size)
    return cases


def study_cases(study):
    if study == "forward":
        cases = forward_cases()
        variants = [label for label in cases if label != "control"]
        # Four control sessions interleaved with six rounds of all insertions.
        plan = (["control"] + variants * 3 + ["control"]) * 2
        by_role = dict.fromkeys(run.ROLES, cases)
    elif study == "sizes":
        by_role = {role: size_cases(role) for role in run.ROLES}
        plan = list(by_role["initiator"]) * 4
    else:
        raise ValueError(study)
    run.match("sessions per role", len(plan), 100)
    metadata = {
        role: {label: case.describe(role) for label, case in cases.items()}
        for role, cases in by_role.items()
    }
    return by_role, plan, metadata


async def session(name, role, ids, case):
    other = "responder" if role == "initiator" else "initiator"
    setup = [case.static, case.original]
    flag = "--fixture-payload"
    if case.payload != case.original:
        flag = "--unknown-payload"
        setup.append(case.payload)
    reference, adapter, sent, received = await run.pair(
        [run.ORACLE, other, flag],
        [run.PEERS[name], role, ids[0]],
        "EthLib",
        name,
        run.framed(setup),
    )
    if flag == "--unknown-payload":
        run.match(
            "outgoing payload",
            bytes(reference["variant_payload_digest"]),
            hashlib.sha256(case.payload).digest(),
        )
    row = run.validate_session(
        name, role, ids, reference, adapter, sent, received, [6, 256, 4096]
    )
    message, overhead = MESSAGE[role]
    lengths = row["handshake_message_bytes"]
    run.match(
        "signed XX message length", lengths[message - 1], len(case.payload) + overhead
    )
    return {
        "status": "pass",
        "hashes": row["ethlib_and_wire_hashes"],
        "handshake_bytes": lengths,
    }
