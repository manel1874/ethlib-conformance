# EthLib Noise conformance

Run [EthLib PR #1645](https://github.com/ethereum/EthLib/pull/1645) as one end of a Noise XX connection and go-libp2p or rust-libp2p as the other.
The pilot also replays one published Noise vector with all three backends.

**Pilot result** — [400 of 400 sessions passed](results/pilot.json), with 100 sessions per cell.
The roles in the table are the roles of the external library.

| Library | Initiator | Responder |
| --- | ---: | ---: |
| go-libp2p v0.55.0 | 100/100 | 100/100 |
| rust-libp2p (libp2p-noise 0.47.0) | 100/100 | 100/100 |

All 1,200 encrypted round trips returned the expected plaintext.
Both endpoints identified the expected peer in every session.

## A difference in the encoding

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

Use Git, tar, Make, Python 3.11 or newer, [elan](https://github.com/leanprover/elan), Go 1.26 or newer and a recent stable Rust toolchain with Cargo.
The recorded run used macOS arm64, Lean 4.35.0, Python 3.15.3, Go 1.27.5 and Rust 1.99.0.

```sh
git clone https://github.com/manel1874/ethlib-conformance.git
cd ethlib-conformance
make test
```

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
The [Go](go/main.go) and [Rust](rust/src/main.rs) adapters use the libraries' public Noise upgrades.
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
