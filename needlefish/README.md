# Needlefish Noise adapter

Run `make test PEERS=needlefish REPEAT=20` with Git and Zig 0.17.1.
Set `NEEDLEFISH_ZIG` to the compiler path if the other Zig adapter uses a different version.
The build script otherwise uses `ZIG`, then `zig` on your path.

[build.sh](build.sh) checks out the [Needlefish commit](https://github.com/refcell/needlefish/tree/24378a470697bc207ec3580a8be5c80a679f0fee) in [revision](revision) and compiles [peer.zig](peer.zig) with its unmodified libp2p modules.
Needlefish's [Noise XX implementation](https://github.com/refcell/needlefish/blob/24378a470697bc207ec3580a8be5c80a679f0fee/src/consensus/p2p/libp2p/noise.zig) handles the handshake, identity payload, framing and encrypted transport.
Its [identity module](https://github.com/refcell/needlefish/blob/24378a470697bc207ec3580a8be5c80a679f0fee/src/consensus/p2p/libp2p/identity.zig#L48-L69) signs with secp256k1, normalizes to low-s and encodes the signature as DER.

Each session uses fresh X25519 static and ephemeral seeds.
The adapter checks the remote peer ID returned by `Handshake.finish()` against the expected ID and reports the native handshake hash.
Against EthLib it uses public test identity 2 in either role, checks each plaintext and echoes it.
In the Needlefish control, the initiator runs with `--control`, uses test identity 1 and checks the echoes from the responder using identity 2.
