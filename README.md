# EthLib Noise conformance

Run [EthLib PR #1645](https://github.com/ethereum/EthLib/pull/1645) as one end of a Noise XX connection and a libp2p implementation as the other.
In the [six-library run](results/extended.json), EthLib completed all 200 sessions with Go, Rust, Nim, JVM and JavaScript.
It rejected the C peer's signature in all 40 sessions.

| External peer | Initiator passes | Responder passes |
| --- | ---: | ---: |
| [c-libp2p](c/README.md) at `c1584dc` | 0/20 | 0/20 |
| [nim-libp2p](nim/README.md) at `e2789e9` | 20/20 | 20/20 |
| [jvm-libp2p](jvm/README.md) 1.4.2-RELEASE | 20/20 | 20/20 |
| [@chainsafe/libp2p-noise](js/package.json) 17.0.0 | 20/20 | 20/20 |
| [go-libp2p](go/go.mod) v0.55.0 | 20/20 | 20/20 |
| [rust-libp2p](rust/Cargo.toml) (libp2p-noise 0.47.0) | 20/20 | 20/20 |

The 200 successful sessions checked both peer IDs and completed 600 encrypted round trips.

## C signature encoding

The C peer sent a 64-byte compact secp256k1 signature in message 3 as initiator and message 2 as responder.
EthLib decrypted the payload and recognized the expected identity key, but its strict DER decoder rejected the signature.
In every case, a separate diagnostic verified the same signature values encoded as DER against the received Noise static key.
The runner kept the original failure.
The [C-to-C control and source analysis](c/README.md) explain why the C peers could authenticate each other.

## Optional extensions in the original pilot

The [original Go and Rust run](results/pilot.json) passed all 400 sessions and 1,200 encrypted round trips.
With no multiplexers configured, Go sent an empty extensions message in all 200 sessions.
Rust omitted the field in all 200 sessions.
EthLib distinguishes these cases as `some empty` and `none`.
The report records them as `adapter_extension_bytes` equal to `0` and `null`, respectively.

The [libp2p handshake schema](https://github.com/libp2p/specs/blob/c750236de43cd8b246a824b377dfdb26bae686db/noise/README.md#the-libp2p-handshake-payload) makes field 4 optional.
Encoding an empty message adds two bytes, the tag `22` and length `00` in hex.
For example, with a 70-byte signature the Go initiator sent a 177-byte third message and the Rust initiator sent 175 bytes.
EthLib accepted both encodings.
The signature lengths also varied across sessions, so comparing whole message lengths alone would be misleading.

## Run locally

Use Git, tar, Make, Python 3.11 or newer and [elan](https://github.com/leanprover/elan).
Install the tools for the peers you select.
The default pair uses Go 1.26 or newer and a recent stable Rust toolchain with Cargo.
The recorded runs used macOS arm64, Lean 4.35.0, Python 3.15.3, Go 1.27.5 and Rust 1.99.0.

```sh
git clone https://github.com/manel1874/ethlib-conformance.git
cd ethlib-conformance
make test
```

Select peers with `PEERS` to build only those adapters.
The additional builds used CMake 3.31 with Apple Clang for C, Nim 2.4.4 with a C++ linker, Gradle 8.13 with JDK 17, and Node 24 with npm.
The JavaScript adapter pins ChainSafe 17.0.0 to match [Lodestar's dependency range](https://github.com/ChainSafe/lodestar/blob/a18314a0b5a248c763bd0d9ad9f1ec5efa7aa88c/packages/beacon-node/package.json#L104).
npm marks this package as superseded by `@libp2p/noise`.

```sh
make test PEERS="nim jvm js"
make test PEERS=c
make test PEERS="go rust c nim jvm js" REPEAT=20
```

Commands that include the pinned C peer return a nonzero status because of the signature mismatch.
The runner continues with the remaining peers and writes `report.json`.
For a single repeat without rebuilding, run `python3 run.py --peers c nim jvm js`.

The first build downloads dependencies.
[prepare.py](prepare.py) fetches [the exact PR commit](https://github.com/ethereum/EthLib/commit/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782) and extracts its Lean sources, fixture and license notices into `.ethlib/`.
To reuse a local Git repository containing that commit, set `ETHLIB_REPO` to its path.
Lake builds the Noise dependency tree and its authentication proof.
The Python runner uses only the standard library.
All connections run over local pipes.

Run `make test REPEAT=100` to repeat the pilot.
After a build, `python3 run.py --repeat 100 --report report.json` runs the comparisons alone.
A failed check returns a nonzero exit status.
The report includes the pinned versions, adapter role, iteration and available diagnostics.
Each new session uses fresh Noise keys, so its transcript hash will change.

## What the checks cover

### Published vector

[The fixture](https://github.com/ethereum/EthLib/blob/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782/bindings/python/tests/noise/noise_xx_vector.json) comes from [noise-c](https://github.com/rweather/noise-c/blob/cfe25410979a87391bb9ac8d4d4bef64e9f268c6/tests/vector/noise-c-basic.txt).
It specifies fixed test keys, a nonempty prologue and six payloads for `Noise_XX_25519_ChaChaPoly_SHA256`.
EthLib, [flynn/noise v1.1.0](go/vector.go) and [snow 0.10.3](rust/src/vector.rs) each reproduced all three handshake messages, both endpoints' final handshake hash and three transport ciphertexts.
Each backend also recovered the six plaintexts.

This check calls the raw Noise backends directly.
The Rust fixture adapter supplies ring and x25519-dalek through snow's resolver interface because the libp2p resolver is private.
Only the vector code supplies fixed Noise keys.

### Live libp2p sessions

[Oracle.lean](Oracle.lean) calls the PR's libp2p state machine with an empty prologue.
The [Go](go/main.go), [Rust](rust/src/main.rs), [C](c/peer.c), [Nim](nim/peer.nim), [JVM](jvm/src/main/java/JvmPeer.java) and [JavaScript](js/js-peer) adapters use their libraries' Noise APIs.
The secp256k1 test identities use public fixture scalars 1 for EthLib and 2 for the adapter.
Never use these identities outside tests.

1. The endpoints exchange the three framed XX messages and check the authenticated peer IDs in both directions.
2. [The runner](run.py) recomputes the transcript hash from the handshake bytes using [Noise revision 34, §§5.2, 5.3 and 7.5](https://noiseprotocol.org/noise.html).
   It compares this value with EthLib's hash.
   The public libp2p APIs do not expose their live handshake hashes, so `adapter_handshake_hash` is null.
3. EthLib sends `ethlib`, all byte values from 0 to 255, then 512 copies of `noise-xx`.
   The adapter checks each plaintext and echoes it through the encrypted stream.
   EthLib verifies each reply before sending the next payload.

### Proof boundary

[complete_authenticates](https://github.com/ethereum/EthLib/blob/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782/EthLib/Networking/Proofs/Noise.lean#L17) shows that successful EthLib completion reached step three.
Replaying the stored read yields the remote static key against which the identity signature verifies, and the reported peer ID comes from the signing key.
[Check.lean](Check.lean) prints the theorem's axioms during `make test`.

The proof concerns the Lean definition.
The pilot observes successful interoperability for one identity profile and the cases above.
It does not prove equivalence of the external libraries or cover malformed inputs, multistream negotiation, stream multiplexer selection or side channels.
