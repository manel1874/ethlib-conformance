# JavaScript Noise peer

Run `make test PEERS=js REPEAT=20` at the repository root with Node.js 22 or later and npm.
The [adapter](js-peer) runs [ChainSafe's Noise 17.0.0](package.json) over local pipes.
The library handles framing, the XX handshake, identity verification and encrypted transport.
The adapter checks the authenticated peer ID and echoes three plaintexts by default.
With `--transport SIZE ...`, `byteStream` reads each requested number of bytes across record boundaries.
The adapter writes each checked plaintext once and lets ChainSafe's Noise transport split it into records.

The pinned library keeps its XX state inside the handshake.
In each single-session process, the adapter wraps the three synchronous `XXHandshakeState` methods for its role.
After each method returns successfully, the wrapper copies the running `ss.h` hash and returns the original result.
The files in `node_modules/` stay unchanged.
