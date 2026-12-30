# asm-libp2p Noise XX adapter

Run `make test PEERS=asm-libp2p REPEAT=3` from the repository root with Git and Clang.
The bridge supports the ARM64 and x86-64 calling conventions on macOS and Linux.
The recorded run used Apple Clang 21 on macOS ARM64.

[build.sh](build.sh) checks out [bitminetech/asm-libp2p](https://github.com/bitminetech/asm-libp2p/tree/a4d3ab8ef9fe5fac8f1a21897ca39cc17f1e576a) at [revision](revision) and builds the core with the [upstream pins](https://github.com/bitminetech/asm-libp2p/blob/a4d3ab8ef9fe5fac8f1a21897ca39cc17f1e576a/platform/deps.sh) for asm-crypto and asm-quic.
The core links both dependencies. The test only runs Noise over local pipes.

[bridge.S](bridge.S) includes the upstream core in the same object so the adapter can call its [local Noise functions](https://github.com/bitminetech/asm-libp2p/blob/a4d3ab8ef9fe5fac8f1a21897ca39cc17f1e576a/docs/reference/noise.md#function-libp2p_noise_begin).
It sets the state and scratch registers and exports [layout constants](https://github.com/bitminetech/asm-libp2p/blob/a4d3ab8ef9fe5fac8f1a21897ca39cc17f1e576a/include/state.inc) to [peer.c](peer.c).
The upstream sources stay unchanged.

The adapter calls `libp2p_init` with fresh OS entropy and the public secp256k1 fixture identity.
The assembly code generates the Noise keys, signs and verifies the payloads and derives both peer IDs.
The adapter checks the remote ID after message 3 and reports the final hash from `C_NS_H` on the same connection.
It uses `libp2p_noise_open` and `libp2p_noise_seal` to check and echo three encrypted messages.

In either role against EthLib the adapter uses identity 2.
In the same-library control the initiator uses identity 1, sends the three messages and checks the replies from identity 2.
