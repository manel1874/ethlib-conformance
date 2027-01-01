# Zig Noise adapter

Run `make test PEERS=zig REPEAT=20` with Git, Python 3 and Zig 0.16.0.
Set `ZIG` to the compiler path if it is outside `PATH`.

[build.sh](build.sh) checks out [zig-libp2p 0.2.90](https://github.com/blockblaz/zig-libp2p/tree/c19d0c5a2e4f6636e029fa988d46fb39da75d67d) at the commit in [revision](revision).
[build.zig](build.zig) compiles a temporary copy of the Noise and identity modules with the same peer-ID dependency and vendored RSA code as the upstream build.
The build script adds a copy of `hs.sym.h` after each successful Noise read or write.
The handshake result carries the three hashes in message order to the adapter.

[peer.zig](peer.zig) connects the upstream [XX handshake and encrypted transport](https://github.com/blockblaz/zig-libp2p/blob/c19d0c5a2e4f6636e029fa988d46fb39da75d67d/src/security/noise/libp2p_noise.zig) to the runner's pipes.
Each session uses fresh Noise keys, an empty prologue and no configured stream multiplexers.
The upstream [identity code](https://github.com/blockblaz/zig-libp2p/blob/c19d0c5a2e4f6636e029fa988d46fb39da75d67d/src/security/noise/identity.zig#L65-L104) signs, encodes and verifies secp256k1 identities.
The adapter passes the expected peer ID to the handshake and checks the authenticated ID it returns.
The two receive buffers supplied to the handshake each hold 65,535 bytes. This lets the [size study](../STUDIES.md#phase-9-handshake-sizes) measure the library's own protobuf field limit.

For the Zig-to-Zig control, the initiator runs with `--control` and uses test identity 1.
It sends the three test messages and checks the echoes from the responder, which uses test identity 2.
Against EthLib, Zig uses identity 2 in both roles and echoes each message after checking its plaintext.

With `--transport SIZE ...`, the adapter calls `SecureChannel.readTransport` until it has the complete payload and checks its contents.
Each `SecureChannel.writeTransport` call writes one record, so the adapter splits the echo into chunks of at most 65,519 plaintext bytes.
