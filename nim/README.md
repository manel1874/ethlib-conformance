# Nim Noise adapter

Run `python3 nim/build.py` from the repository root with Git, Nim, and a C/C++ toolchain installed.
Set `NIM` to the compiler path if `nim` is outside your PATH.
The build was tested with Nim 2.4.4 and Apple Clang on macOS arm64.
The adapter uses POSIX pipes.

[deps.lock](deps.lock) lists the Git revisions from [Nimbus's vendor tree](https://github.com/status-im/nimbus-eth2/tree/0608140f37b2abf9ac3a3bbc1d5579fc0904e019/vendor) that the Noise adapter needs.
The script fetches these libraries and their submodules into `.deps/`.
It uses [nim-libp2p 2.5.4](https://github.com/iftech/nim-libp2p/blob/e2789e930055897d5e891d5e9ee8bc09c7ee9c65/libp2p/protocols/secure/noise.nim#L575-L666) with [Nimbus's secp256k1 build setting](https://github.com/status-im/nimbus-eth2/blob/0608140f37b2abf9ac3a3bbc1d5579fc0904e019/beacon_chain/networking/eth2_network.nim#L344-L345).

The runner starts `nim/nim-peer` as an initiator or responder.
The adapter wraps standard input and output in a libp2p connection.
It calls `Noise.secure` with the expected peer ID and echoes each test payload after checking its plaintext.
