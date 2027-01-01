# Signed Noise XX vectors

[xx.json](xx.json) contains nine reproducible handshakes for the secp256k1 profile in
[EthLib at `5217a8d`](https://github.com/ethereum/EthLib/blob/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782/EthLib/Networking/Noise/Identity.lean).
All keys in these fixtures are public test data. Live sessions always generate fresh ephemeral keys.

## Reproduce the results

From the repository root, install the [Go, Rust and Lean prerequisites](../README.md#build-requirements) and run

```sh
make build
python3 run.py --vectors-only --report .cache/replay.json
python3 generate_vectors.py > .cache/generated.json
cmp vectors/xx.json .cache/generated.json
```

The runner reads the checked-in fixtures. It gives each backend just the keys, extension choices and transport plaintexts.
The [generator](../generate_vectors.py) takes the expected bytes from EthLib and prints the fixtures only after EthLib, Go and Rust all reproduce them.
These are project fixtures. The [noise-c reference vector](../README.md#noise-reference-vector) is a separate test with an external source.

## What stays fixed

The prologue is empty. The initiator uses secp256k1 fixture scalar 1 and the responder uses scalar 2.
Each side's X25519 static and ephemeral inputs are the SHA-256 digests of the ASCII labels
`ethlib-conformance/xx/v1/{case}/{role}/{kind}`. The [generator](../generate_vectors.py) defines these labels.
Each case name lists the initiator's extension choice first.

| Choice | Field 4 of the [handshake payload](https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/noise/README.md#the-libp2p-handshake-payload) |
| --- | --- |
| `omitted` | Absent |
| `empty` | Present with zero bytes |
| `yamux` | One stream multiplexer, `/yamux/1.0.0` |

For example, `empty-yamux` sends the Yamux advertisement in message 2 and a present empty extension in message 3.
Message 1 contains only the initiator's ephemeral public key. These tests cover the encoded extension bytes. They do not negotiate a multiplexer.

Each backend signs the Noise static public key with the libp2p domain prefix, authenticates the received payload against the remote static key and checks the expected peer ID.
The runner compares the exact handshake bodies, recovered payloads, authenticated peer IDs and three transport ciphertexts.
Each backend also checks the decrypted plaintexts. The responder sends the first and third transport records.
Byte equality here depends on the fixture's deterministic signatures and protobuf encoding. Live sessions can produce different valid encodings.

## Send signed payloads to live implementations

The [all-library run](../results/xx-all.json) adds nine sessions per role with `--fixture-payloads`.
Each uses the static key and exact signed payload from the fixture's `initiator` entry, which belongs to identity 1.
The [signature input](https://github.com/ethereum/EthLib/blob/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782/EthLib/Networking/Noise/Identity.lean#L32-L34) depends on the Noise static public key and a fixed prefix, so EthLib can use the same signed payload in either role.
The external implementation uses identity 2, its own Noise keys and its own extensions.

The runner supplies the public test static key and expected payload to the local Lean process before relaying any frames.
EthLib generates a fresh ephemeral key and produces a normal signed message with `writeLibp2p`.
Before sending it, the oracle checks that encrypting the fixture payload from the same pre-write state yields identical bytes.
Both peers then authenticate and exchange the same three encrypted round trips as in a fresh session.

For example, `empty-yamux` supplies the present empty extension from the first side of that fixture.
EthLib sends it in message 2 as responder or message 3 as initiator.
The other peer chooses what to send. This is a one-sided payload check.
Only the three deterministic backends above reproduce the complete fixed transcript.

The report keeps these attempts in `payload_sessions` and ordinary fresh sessions in `sessions`.
An identity rejection at message 2 can prevent the fixture in message 3 from ever being sent.
Only a completed session establishes that the peer accepted the payload.

## Which code runs

| Backend | Deterministic replay | Live observation |
| --- | --- | --- |
| [EthLib](../Oracle.lean) | `writeLibp2p`, `readLibp2p` and `complete` at both endpoints | The same functions, with a snapshot of `symmetric.hash` after each message |
| [Go](../go/auth_vector.go) | flynn/noise with go-libp2p's identity and protobuf packages | [Build script](../go/build.py) records the running hash in a temporary vendored copy. Only message 3 uses `ChannelBinding()`. |
| [Rust](../rust/src/vector/auth.rs) | Snow with libp2p-identity and a local Prost definition of the private payload schema | [Build script](../rust/build.py) verifies the crate archive against Cargo.lock, then observes `get_handshake_hash()` in a temporary copy of the libp2p-noise codec. |
| [Blood](../blood/README.md) | Live sessions only | [Build patch](../blood/handshake-hashes.patch) records each read and write, including both operations in a single call. |

Use the Make targets for the Go and Rust binaries. Ordinary `go build` and `cargo build` omit the live observation code.
The build scripts leave cached dependencies unchanged.

## How to read a comparison

The [runner](../run.py) reconstructs the running hash from the three messages, omitting the two-byte frame headers.
It follows [Noise revision 34, §§5.2, 5.3 and 7.5](https://noiseprotocol.org/noise.html) and includes the empty payload in message 1.
For each fixed message it checks the saved hash, the independent wire calculation and both endpoint observations.
For live sessions it requires all three native observations from every adapter and compares each against EthLib and the wire.
The [first checkpoint report](../results/xx-checkpoints.json) covered Go, Rust and Blood. The [full run](../results/xx-all.json) covers all 19 implementations.

The `auth-vector` mode uses two-byte big-endian lengths for its input and output records.
Each peer's three inputs are the static key, ephemeral key and a presence byte followed by the extension bytes.
The marker is 0 for absent or 1 for present. The initiator's inputs come first, then the responder's, then the three transport plaintexts.
Each of the three handshake steps emits its message body and the writer and reader hashes.
The next four records are the recovered payload and binary peer ID for message 2, then the same pair for message 3.
The last three records are the transport ciphertexts.
