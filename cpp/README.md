# C++ Noise XX adapter

Run `make test PEERS=cpp REPEAT=3` from the repository root.
Use Git, CMake 3.24 or later and a C++20 compiler. The recorded build used CMake 3.31.10, Ninja and Apple Clang 21 on macOS arm64.
The first build downloads and compiles dependencies, including Boost, BoringSSL and Protobuf.
Set `JOBS` to change the default of four parallel build jobs.

[build.sh](build.sh) checks out [cpp-libp2p](https://github.com/libp2p/cpp-libp2p/tree/87ae3d8b36bd51b753bad52c2f621f8a8479155c) at the commit in [revision](revision).
[CMakeLists.txt](CMakeLists.txt) builds the Noise, identity and transport sources with pinned dependencies.
It generates the protobuf bindings from the upstream schemas.

[peer.cpp](peer.cpp) connects the upstream [Handshake](https://github.com/libp2p/cpp-libp2p/blob/87ae3d8b36bd51b753bad52c2f621f8a8479155c/src/security/noise/handshake.cpp) to local pipes.
The library generates the Noise keys, signs and verifies the identity payloads and derives both peer IDs.
The adapter checks the remote ID and uses the resulting NoiseConnection for the three encrypted echoes.
The same-library control initiator uses public fixture identity 1 and sends the test messages.
All other instances use fixture identity 2 and verify the plaintext before echoing it.

The connection API hides the final transcript hash.
The build generates a copy of `handshake.hpp` with a read-only accessor that forwards [HandshakeState::channelBinding()](https://github.com/libp2p/cpp-libp2p/blob/87ae3d8b36bd51b753bad52c2f621f8a8479155c/src/security/noise/crypto/state.cpp#L620-L623).
The adapter reads the library's own hash after completion. The upstream checkout and protocol logic remain unchanged.
