# Zig Noise adapter

Run `make test PEERS=zig REPEAT=20` with Git and Zig 0.16.0.
Set `ZIG` to the compiler path if it is outside `PATH`.

[build.sh](build.sh) checks out [zig-libp2p 0.2.90](https://github.com/blockblaz/zig-libp2p/tree/c19d0c5a2e4f6636e029fa988d46fb39da75d67d) at the commit in [revision](revision).
[build.zig](build.zig) compiles the upstream Noise and identity modules directly with the same peer-ID dependency and vendored RSA code as the upstream build.

[peer.zig](peer.zig) connects the upstream [XX handshake and encrypted transport](https://github.com/blockblaz/zig-libp2p/blob/c19d0c5a2e4f6636e029fa988d46fb39da75d67d/src/security/noise/libp2p_noise.zig) to the runner's pipes.
Each session uses fresh Noise keys, an empty prologue and no configured stream multiplexers.
The upstream [identity code](https://github.com/blockblaz/zig-libp2p/blob/c19d0c5a2e4f6636e029fa988d46fb39da75d67d/src/security/noise/identity.zig#L65-L104) signs, encodes and verifies secp256k1 identities.
The adapter passes the expected peer ID to the handshake and checks the authenticated ID it returns.

For the Zig-to-Zig control, the initiator runs with `--control` and uses test identity 1.
It sends the three test messages and checks the echoes from the responder, which uses test identity 2.
Against EthLib, Zig uses identity 2 in both roles and echoes each message after checking its plaintext.
