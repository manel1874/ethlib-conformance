# libp2p-rs Noise XX adapter

Run `make test PEERS=libp2p-rs REPEAT=3` from the repository root.
Install Git, tar, patch, stable Rust with Cargo, a C compiler and either `protoc` or `uv`.
If `protoc` is missing and `uv` is available, [build.sh](build.sh) installs `protoc-wheel-0==30.2` in a local virtual environment.

The build takes the core, multiaddr and Noise crates from [web3infra-foundation/libp2p-rs](https://github.com/web3infra-foundation/libp2p-rs/tree/95263110f15cca1cd42c88a599b05f4eaf00c515) at the commit in [revision](revision).
[Cargo.lock](Cargo.lock) pins their dependencies, including Snow 0.8.0.
The [adapter](src/main.rs) calls the library's [XX handshake](https://github.com/web3infra-foundation/libp2p-rs/blob/95263110f15cca1cd42c88a599b05f4eaf00c515/protocols/noise/src/lib.rs#L75-L113) over pipes.
It selects [`X25519Spec` for `/noise`](https://github.com/web3infra-foundation/libp2p-rs/blob/95263110f15cca1cd42c88a599b05f4eaf00c515/protocols/noise/src/upgrade.rs#L73-L87).
The library [signs and verifies the static key](https://github.com/web3infra-foundation/libp2p-rs/blob/95263110f15cca1cd42c88a599b05f4eaf00c515/protocols/noise/src/protocol/x25519_spec.rs#L129-L136) and handles the encrypted transport.

The library does not expose the final handshake hash through its transport API.
A [build-only patch](handshake-hash.patch) copies Snow's hash just before transport mode and exposes a read-only accessor on `NoiseOutput`.
The patch applies to an archive in `.build` and leaves the upstream checkout unchanged.
The adapter reports the hash in lowercase hexadecimal alongside the local and authenticated remote peer IDs on stderr.

Each process generates fresh Noise keys.
Against EthLib, either role uses secp256k1 fixture identity 2, checks the expected peer ID and echoes each of the three test messages after checking its plaintext.
For the same-library control, the initiator runs with `--control`, uses fixture identity 1, sends the messages and checks the echoes.
