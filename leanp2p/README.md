# leanp2p Noise XX adapter

Run `make test PEERS=leanp2p REPEAT=3` from the repository root.
Install Git, elan, a C compiler, pkg-config, OpenSSL 3 development headers and [just](https://just.systems).
The first build downloads the upstream packages and native sources.
On macOS, point `PKG_CONFIG_PATH` at the OpenSSL 3 pkg-config directory if `pkg-config --modversion libcrypto` selects another version.

[build.sh](build.sh) checks out [etheorem/leanp2p](https://github.com/etheorem/leanp2p/tree/f7ea7f1969a086f0ff0e77dc05e269d08cc42043) at the commit in [revision](revision).
It uses that project's Lean 4.34.0 toolchain, Lake manifest and [native dependency script](https://github.com/etheorem/leanp2p/blob/f7ea7f1969a086f0ff0e77dc05e269d08cc42043/scripts/hazmat-vendor.sh).
An extra Lake target in its build cache compiles [Peer.lean](Peer.lean).
No upstream protocol files change.

The library's [secure connection](https://github.com/etheorem/leanp2p/blob/f7ea7f1969a086f0ff0e77dc05e269d08cc42043/packages/libp2p/security/Libp2p/Security/Noise.lean#L177-L208) hides the final handshake hash.
The adapter drives the public [Noise state machine](https://github.com/etheorem/leanp2p/blob/f7ea7f1969a086f0ff0e77dc05e269d08cc42043/packages/libp2p/security/Libp2p/Security/Handshake.lean#L533-L545) over pipes and reports `State.sym.h` as lowercase hexadecimal.
It supplies each reply payload after the corresponding read so that each call to `step` processes at most one handshake message.
This exposes the hash between a read and a write.
It uses leanp2p's [payload builder and verifier](https://github.com/etheorem/leanp2p/blob/f7ea7f1969a086f0ff0e77dc05e269d08cc42043/packages/libp2p/security/Libp2p/Security/Payload.lean#L175-L194) and checks the expected peer ID before exchanging application data.
Each process draws fresh Noise static and ephemeral keys from the library's system random source.

Against EthLib the adapter uses secp256k1 fixture identity 2 in either handshake role.
The same-library control uses identity 1 on the initiating side and identity 2 on the responding side.
The control initiator sends the three test messages and checks each echo.
All other instances check each plaintext before echoing it.
The adapter uses [leanp2p transport framing](https://github.com/etheorem/leanp2p/blob/f7ea7f1969a086f0ff0e77dc05e269d08cc42043/packages/libp2p/security/Libp2p/Security/Transport.lean#L157-L197) to open successive frames until it has the complete application message.
In [transport tests](../TRANSPORT.md), it gives the entire echo to `Transport.sealFrames`, which splits the write into frames.
