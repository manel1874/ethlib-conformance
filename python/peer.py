"""Run py-libp2p Noise over the runner's binary pipes."""

import argparse
import json
import sys

import trio
from libp2p.crypto.secp256k1 import create_new_key_pair
from libp2p.crypto.x25519 import X25519PrivateKey
from libp2p.io.abc import ReadWriteCloser
from libp2p.network.connection.raw_connection import RawConnection
from libp2p.peer.id import ID
from libp2p.security.noise.transport import Transport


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


async def exchange(role, expected, control):
    # Only the public fixture's signing identity is fixed. Noise keys are fresh.
    scalar = 1 if control else 2
    identity = create_new_key_pair(scalar.to_bytes(32, "big"))
    transport = Transport(identity, X25519PrivateKey.new())
    raw = RawConnection(Pipes(), initiator=role == "initiator")
    if raw.is_initiator:
        session = await transport.secure_outbound(raw, expected)
    else:
        session = await transport.secure_inbound(raw)

    try:
        remote = session.get_remote_peer()
        if remote != expected:
            raise ValueError(f"authenticated {remote}, expected {expected}")
        messages = (b"ethlib", bytes(range(256)), b"noise-xx" * 512)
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
        }
    finally:
        await session.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(prog="python-peer")
    parser.add_argument("role", choices=("initiator", "responder"))
    parser.add_argument("expected", type=ID.from_base58)
    parser.add_argument("--control", action="store_true")
    args = parser.parse_args()
    if args.control and args.role != "initiator":
        parser.error("--control requires the initiator role")
    report = trio.run(exchange, args.role, args.expected, args.control)
    print(json.dumps(report), file=sys.stderr)
