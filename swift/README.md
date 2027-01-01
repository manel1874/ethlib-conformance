# Swift Noise XX before and after the crypto 0.3.0 release

In [400 sessions against EthLib](../results/swift.json), Swift completed 0 of 200 with `swift-libp2p-crypto` 0.2.7 and 200 of 200 with 0.3.0.
Two Swift peers using the same build authenticated each other and exchanged all three encrypted messages in both controls.

| Adapter | Identity library | Initiator passes | Responder passes |
| --- | --- | ---: | ---: |
| `swift-legacy` | [0.2.7](legacy/Package.resolved) | 0/100 | 0/100 |
| `swift` | [0.3.0](current/Package.resolved) | 100/100 | 100/100 |

## What changed

Both builds use the same [Noise XX handler](https://github.com/swift-libp2p/swift-libp2p-noise/blob/0d14e9605ae4a22abb1391b86c4e49489f9cce5e/Sources/LibP2PNoise/ChannelHandlers/HandshakeHandler.swift#L432-L442).
It asks PeerID to sign the prefix `noise-libp2p-static-key:` followed by the sender's 32-byte Noise static public key.

- Crypto 0.2.7 [hashes with Keccak-256](https://github.com/swift-libp2p/swift-libp2p-crypto/blob/522b676db4083869700bf7bcf6c4ec1f798ba71d/Sources/LibP2PCrypto/Keys/Types/Secp256k1/Secp256k1PrivateKey.swift#L228-L231) and [writes a recovery byte followed by the two signature integers](https://github.com/swift-libp2p/swift-libp2p-crypto/blob/522b676db4083869700bf7bcf6c4ec1f798ba71d/Sources/LibP2PCrypto/Keys/Types/Secp256k1/Secp256k1.swift#L109-L112). This gives 65 bytes.
- Crypto 0.3.0 [signs with SHA-256 and emits a low-s DER signature](https://github.com/swift-libp2p/swift-libp2p-crypto/blob/67ac1a69c21fa3071149ead9757656164ffb98b1/Sources/LibP2PCrypto/Keys/Types/Secp256k1/Secp256k1PrivateKey.swift#L142-L146). The Swift maintainers [document the change](https://github.com/swift-libp2p/swift-libp2p-crypto/blob/67ac1a69c21fa3071149ead9757656164ffb98b1/README.md#secp256k1-signatures).

With 0.2.7 as responder, EthLib decrypted message 2 and recognized the expected identity key in all 100 sessions.
It rejected each 65-byte signature.
With 0.2.7 as initiator, Swift received message 2 from EthLib and reported `signatureMalformed`.
Only two handshake messages crossed the pipes. Swift stopped before sending its own signature in message 3.

With 0.3.0, Swift sent 94 signatures of 70 bytes and 106 of 71 bytes.
Both sides authenticated the expected peer and completed 600 encrypted round trips.

## What the adapter builds

The version numbers refer to the signing library. [Noise 0.4.0, PeerID 0.2.3 and Core 0.6.1](revisions.json) stay fixed.
[PeerID 0.2.3](https://github.com/swift-libp2p/swift-peer-id/blob/cf8b8c41a47ac59fb113c3482e0f7863d05e5e8f/Package.swift#L33) normally resolves the 0.2.x crypto line.
The newer build is a controlled dependency override.

[prepare.py](prepare.py) exports the pinned sources and adjusts the local SwiftPM manifests to select the signing library and compatible macOS deployment targets.
The two lockfiles differ only in the crypto package and its secp256k1 dependency.
The app's disk key store uses APIs that changed in 0.3.0, so both builds omit the application layer.
Both compile the original encryption, decryption, protobuf and error sources.
In the build copy of the handshake handler, [prepare.py](prepare.py) adds an observation after each successful Noise read or write.
Swift's `Mirror` reads `symmetricState.h` for the first two messages. The completed handshake supplies the third hash through `channelBinding()`.

[main.swift](main.swift) runs the handler on a SwiftNIO embedded channel, as in the [upstream tests](https://github.com/swift-libp2p/swift-libp2p-noise/blob/0d14e9605ae4a22abb1391b86c4e49489f9cce5e/Tests/LibP2PNoiseTests/HandshakeHandlerTests.swift#L330-L375).
It supplies the `/noise` registration name, two public fixture identities for the controls and a pipe connection.
The handler generates fresh Noise keys and performs framing, authentication and encrypted transport.

With `--transport SIZE ...`, the adapter collects the inbound buffers for each payload and checks its contents.
It echoes the entire payload in a single SwiftNIO write. The Noise encryption handler splits large writes into records.

## Run locally

The recorded builds used Swift 6.3.3 on macOS arm64. SwiftPM needs Git and network access on the first build.
From the repository root, run

```sh
make build PEERS="swift-legacy swift"
python3 run.py --peers swift-legacy swift --repeat 100 --report swift-comparison.json
```

The runner writes both sets of results and exits with status 1 when a session fails.
Run `make test PEERS=swift` to check only 0.3.0.
