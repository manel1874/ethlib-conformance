"""Phase 7. Change only the boundaries of writes to each local input pipe."""

import asyncio
import fcntl
import os
import struct
import termios

import run
import transport

MODES = ("baseline", "prefix", "body", "tag", "coalesced", "mixed")
SIZES = (1, 257, 4096)
LIMIT = 128


def plan():
    return list(MODES) * 16 + ["mixed"] * 4


def settings(peers):
    return {
        "echo_bytes": list(SIZES),
        "ethlib_plaintext_limit": LIMIT,
        "adapter_splits_writes": sorted(transport.RECORD_APIS.intersection(peers)),
        "decoder": "Conformance.decodeStream",
        "boundary_observation": "FIONREAD on the receiving pipe before the next fragment",
    }


def chunks(mode, wire, tagged):
    """Split inside a frame. XX message 1 has no authentication tag."""
    if mode == "prefix":
        return [wire[:1], wire[1:]]
    if mode == "body":
        end = len(wire) - (transport.TAG if tagged else 0)
        # A one-byte ciphertext cannot be divided inside its body.
        if end > 3:
            at = 2 + (end - 2) // 2
            return [wire[:at], wire[at:]]
    if mode == "tag" and tagged:
        return [wire[: -transport.TAG], wire[-transport.TAG :]]
    return [wire]


def outgoing(mode):
    """Plan groups of up to three EthLib frames, never spanning two echo rounds."""
    result = []
    for size in SIZES:
        count = (size + LIMIT - 1) // LIMIT
        i = 0
        while i < count:
            style = (
                mode
                if mode != "mixed"
                else ("prefix", "body", "tag", "coalesced")[i % 4]
            )
            n = min(3, count - i) if style == "coalesced" else 1
            result.append((style, n))
            i += n
    return result


class Channel:
    """Hold a duplicate of the child's pipe reader for non-consuming queue checks."""

    def __init__(self, mode, sender_is_initiator, from_reference):
        self.mode = mode
        self.initiator = sender_is_initiator
        self.handshakes = 2 if self.initiator else 1
        self.groups = iter(outgoing(mode)) if from_reference else None
        self.bodies = []
        self.writes = []
        self.splits = 0
        self.drained = 0
        self.batches = 0

    def __enter__(self):
        self.reader, self.writer = os.pipe()
        os.set_blocking(self.writer, False)
        return self

    def close_writer(self):
        if self.writer is not None:
            os.close(self.writer)
            self.writer = None

    def __exit__(self, *exc):
        self.close_writer()
        os.close(self.reader)

    async def write(self, data):
        # A single successful system call establishes a batch at the pipe input.
        while True:
            try:
                written = os.write(self.writer, data)
                break
            except BlockingIOError:
                await asyncio.sleep(0.001)
        run.match("complete pipe write", written, len(data))
        self.writes.append(data)

    async def wait_for_read(self):
        # This observes the process boundary, not the library's internal buffers.
        self.splits += 1
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 1
        while True:
            (pending,) = struct.unpack(
                "I", fcntl.ioctl(self.reader, termios.FIONREAD, bytes(4))
            )
            if pending == 0:
                self.drained += 1
                return
            if loop.time() >= deadline:
                return
            await asyncio.sleep(0.001)

    def next_group(self):
        index = len(self.bodies)
        if index >= self.handshakes and self.groups is not None:
            group = next(self.groups, None)
            if group is None:
                raise ValueError("unexpected additional EthLib record")
            return group
        # The adapter's own echo record count varies. Never wait for another
        # frame when the sender could already be waiting for its next input.
        if self.mode == "mixed":
            return ("prefix", "body", "tag")[index % 3], 1
        return self.mode, 1

    async def relay(self, source, sent):
        try:
            while first := await source.read(1):
                tagged = not (self.initiator and not self.bodies)
                style, count = self.next_group()
                batch = []
                for i in range(count):
                    header = (
                        (first + await source.readexactly(1))
                        if not i
                        else await source.readexactly(2)
                    )
                    body = await source.readexactly(int.from_bytes(header, "big"))
                    sent.record(body)
                    self.bodies.append(body)
                    batch.append(header + body)
                self.batches += int(count > 1)
                parts = chunks(style, b"".join(batch), tagged)
                for i, part in enumerate(parts):
                    if i:
                        await self.wait_for_read()
                    await self.write(part)
            if self.groups is not None and next(self.groups, None) is not None:
                raise ValueError("incomplete EthLib record schedule")
        finally:
            self.close_writer()

    def evidence(self):
        return {
            "write_bytes": list(map(len, self.writes)),
            "split_points": self.splits,
            "confirmed_reads": self.drained,
            "multi_frame_writes": self.batches,
        }


def compare_streams(sent, received):
    """Replay the actual pipe writes through the proved Lean decoder."""
    inputs = []
    expected = []
    for channel in (sent, received):
        if b"".join(channel.writes) != run.framed(channel.bodies):
            raise ValueError("delivery changed bytes or order")
        inputs.extend([*channel.writes, b""])
        expected.extend([len(channel.bodies).to_bytes(4, "big"), *channel.bodies])
    if run.records(run.ORACLE, "stream-check", inputs) != expected:
        raise ValueError("Lean stream decoding differs from original frame bodies")


async def session(name, role, ids, mode):
    other = "responder" if role == "initiator" else "initiator"
    sizes = list(map(str, SIZES))
    with (
        Channel(mode, other == "initiator", True) as tx,
        Channel(mode, role == "initiator", False) as rx,
    ):
        ref, adapter, sent, received = await run.pair(
            [run.ORACLE, other, "--transport", "--frame-limit", str(LIMIT), *sizes],
            [run.PEERS[name], role, ids[0], "--transport", *sizes],
            "EthLib",
            name,
            channels=(rx, tx),
        )
    row = run.validate_session(
        name, role, ids, ref, adapter, sent, received, list(SIZES)
    )
    trace = transport.transport_lengths(role, sent.lengths, received.lengths)
    for field in ("send_nonces", "receive_nonces"):
        trace[field] = ref[field]
    transport.check_trace(SIZES, trace, LIMIT)
    await asyncio.to_thread(compare_streams, tx, rx)
    trace.update(to_adapter=tx.evidence(), to_ethlib=rx.evidence())
    if mode in ("mixed", "coalesced") and not tx.batches:
        raise ValueError("no multi-frame writes")
    if mode in ("prefix", "body", "tag", "mixed") and not (tx.splits and rx.splits):
        raise ValueError("no split in one direction")
    status = (
        "pass" if tx.splits + rx.splits == tx.drained + rx.drained else "unconfirmed"
    )
    return {
        "status": status,
        "hashes": row["ethlib_and_wire_hashes"],
        "handshake_bytes": row["handshake_message_bytes"],
        "trace": trace,
    }
