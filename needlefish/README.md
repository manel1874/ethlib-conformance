# Needlefish Noise adapter

Run `make test PEERS=needlefish REPEAT=20` with Git, tar, patch and Zig 0.17.1.
Set `NEEDLEFISH_ZIG` to the compiler path if the other Zig adapter uses a different version.
The build script otherwise uses `ZIG`, then `zig` on your path.

[build.sh](build.sh) checks out the [Needlefish commit](https://github.com/refcell/needlefish/tree/24378a470697bc207ec3580a8be5c80a679f0fee) in [revision](revision) and compiles [peer.zig](peer.zig) with the libp2p modules in a build copy.
Needlefish's [Noise XX implementation](https://github.com/refcell/needlefish/blob/24378a470697bc207ec3580a8be5c80a679f0fee/src/consensus/p2p/libp2p/noise.zig) handles the handshake, identity payload, framing and encrypted transport.
Its [identity module](https://github.com/refcell/needlefish/blob/24378a470697bc207ec3580a8be5c80a679f0fee/src/consensus/p2p/libp2p/identity.zig#L48-L69) signs with secp256k1, normalizes to low-s and encodes the signature as DER.

Each session uses fresh X25519 static and ephemeral seeds.
The adapter checks the remote peer ID returned by `Handshake.finish()` against the expected ID and reports the final hash from the returned transport.
It also records the running hash in `Handshake.symmetric.hash` after each message.
When `receive` reads a message and emits the reply together, a [build-only patch](checkpoints.patch) saves the hash just before the reply.
Against EthLib it uses public test identity 2 in either role, checks each plaintext and echoes it.
In the Needlefish control, the initiator runs with `--control`, uses test identity 1 and checks the echoes from the responder using identity 2.

With `--transport SIZE...`, the adapter checks one application payload per size on the same connection.
Needlefish exposes `decrypt_frame` and `encrypt_frame`, which handle one frame per call.
The adapter collects and checks each full payload before splitting the echo into frames of up to 65,519 plaintext bytes.
