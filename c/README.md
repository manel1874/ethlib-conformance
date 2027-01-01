# C Noise adapter

Run `make test PEERS=c` from the repository root with Git, CMake, a C compiler and POSIX pipes.
The recorded build used CMake 3.31.10 and Apple Clang on macOS arm64.
[build.sh](build.sh) checks out the [pinned c-libp2p source](https://github.com/Pier-Two/c-libp2p/tree/c1584dce7807ab04ac796d2146e3c431b38c59da) and its required submodules.
[CMakeLists.txt](CMakeLists.txt) builds the upstream Noise and peer ID sources without the unrelated QUIC transport.
It gives two internal noise-c symbols distinct names to avoid collisions when linking static libraries.

[peer.c](peer.c) implements the byte stream with a `libp2p_conn_t` over standard input and output.
The upstream security interface performs the inbound or outbound handshake.
The runner first checks C against itself with two distinct test identities, then connects C to EthLib in both roles.
The C control must authenticate both peer IDs and complete all three encrypted round trips.

With `--transport SIZE ...`, the adapter reads and checks each complete payload before echoing it.
The [Noise connection](https://github.com/Pier-Two/c-libp2p/blob/c1584dce7807ab04ac796d2146e3c431b38c59da/src/protocol/noise/protocol_noise_conn.c#L248-L268) accepts one record per write.
The adapter splits the echo into writes of at most 65,519 plaintext bytes.

CMake redirects the libp2p handshake reads and writes to wrappers in [peer.c](peer.c).
Each wrapper calls the original noise-c operation and copies `state->symmetric->h` on success.
The C control checks all three hashes. A session rejected during authentication has no completed transcript comparison.

## Why the pinned sender fails against EthLib

The [libp2p signing rules](https://github.com/libp2p/specs/blob/c750236de43cd8b246a824b377dfdb26bae686db/peer-ids/peer-ids.md#secp256k1) select DER encoding for secp256k1.
The [C sender](https://github.com/Pier-Two/c-libp2p/blob/c1584dce7807ab04ac796d2146e3c431b38c59da/src/protocol/noise/protocol_noise.c#L122-L143) serializes a compact 64-byte signature and [writes it to field 2](https://github.com/Pier-Two/c-libp2p/blob/c1584dce7807ab04ac796d2146e3c431b38c59da/src/protocol/noise/protocol_noise.c#L257-L261).
The [C receiver](https://github.com/Pier-Two/c-libp2p/blob/c1584dce7807ab04ac796d2146e3c431b38c59da/src/protocol/noise/protocol_noise.c#L376-L393) accepts both DER and compact signatures.
This explains how two C endpoints can agree while [EthLib's strict decoder](https://github.com/ethereum/EthLib/blob/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782/EthLib/Networking/Libp2p/PeerId.lean#L64-L85) rejects the C identity.

After an identity rejection, [the Lean adapter](../Oracle.lean) replays the original Noise read using the pre-read state.
It records the message number, whether the sender used the expected identity key, the signature length and the strict decoder's result.
For a 64-byte signature it also interprets the two 32-byte halves as the big-endian integers `r` and `s`.
It encodes those same integers as DER and verifies them against the received static key with the libp2p signature prefix.
This distinguishes a representation difference from a different signing key or message.

The diagnostic never feeds a converted signature back into the connection.
The original handshake fails and the runner returns a nonzero status.
