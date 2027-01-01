"""Run py-libp2p Noise over the runner's binary pipes."""

import argparse
import json
import sys
from unittest.mock import patch

import trio
from libp2p.crypto.secp256k1 import create_new_key_pair
from libp2p.crypto.x25519 import X25519PrivateKey
from libp2p.io.abc import ReadWriteCloser
from libp2p.network.connection.raw_connection import RawConnection
from libp2p.peer.id import ID
from libp2p.security.noise import patterns
from libp2p.security.noise.transport import Transport
from noise.connection import NoiseConnection


class Pipes(ReadWriteCloser):
    """Leave framing and encryption to the library."""

    def __init__(self):
        self.reader = trio.wrap_file(sys.stdin.buffer)
        self.writer = trio.wrap_file(sys.stdout.buffer)

    async def read(self, n=None):
        data = await self.reader.read1(-1 if n is None else n)
        if not data and n != 0:
            raise EOFError("unexpected EOF from the other peer")
        return data

    async def write(self, data):
        await self.writer.write(data)
        await self.writer.flush()

    async def close(self):
        await self.writer.aclose()
        await self.reader.aclose()

    def get_remote_address(self):
        return None


def transport_size(arg):
    n = int(arg)
    if not arg.isascii() or not arg.isdecimal() or not 1 <= n <= 131039:
        raise argparse.ArgumentTypeError("expected a size from 1 to 131039")
    return n


async def exchange(role, expected, control, sizes=None):
    # Only the public fixture's signing identity is fixed. Noise keys are fresh.
    scalar = 1 if control else 2
    identity = create_new_key_pair(scalar.to_bytes(32, "big"))
    transport = Transport(identity, X25519PrivateKey.new())
    raw = RawConnection(Pipes(), initiator=role == "initiator")
    hashes = []

    class ObservedNoise(NoiseConnection):
        def record(self):
            # noiseprotocol releases the symmetric state at completion.
            digest = (
                self.get_handshake_hash()
                if self.handshake_finished
                else self.noise_protocol.symmetric_state.get_handshake_hash()
            )
            hashes.append(digest.hex())

        def read_message(self, data):
            payload = super().read_message(data)
            self.record()
            return payload

        def write_message(self, payload=b""):
            message = super().write_message(payload)
            self.record()
            return message

    with patch.object(patterns, "NoiseState", ObservedNoise):
        if raw.is_initiator:
            session = await transport.secure_outbound(raw, expected)
        else:
            session = await transport.secure_inbound(raw)

    try:
        if len(hashes) != 3:
            raise ValueError("expected three Noise handshake hashes")
        remote = session.get_remote_peer()
        if remote != expected:
            raise ValueError(f"authenticated {remote}, expected {expected}")
        messages = (b"ethlib", bytes(range(256)), b"noise-xx" * 512)
        if sizes:
            messages = (bytes((i + n) % 251 for i in range(n)) for n in sizes)
        for i, want in enumerate(messages, 1):
            if control:
                await session.write(want)
            got = await session.read(len(want))
            if got != want:
                raise ValueError(f"round {i} plaintext mismatch")
            if not control:
                await session.write(got)
        return {
            "local_peer": session.get_local_peer().to_base58(),
            "remote_peer": remote.to_base58(),
            "handshake_hash": hashes[-1],
            "handshake_hashes": hashes,
        }
    finally:
        await session.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(prog="python-peer")
    parser.add_argument("role", choices=("initiator", "responder"))
    parser.add_argument("expected", type=ID.from_base58)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--control", action="store_true")
    mode.add_argument("--transport", nargs="+", type=transport_size, metavar="SIZE")
    args = parser.parse_args()
    if args.control and args.role != "initiator":
        parser.error("--control requires the initiator role")
    report = trio.run(exchange, args.role, args.expected, args.control, args.transport)
    print(json.dumps(report), file=sys.stderr)
