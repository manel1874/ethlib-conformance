# EthLib Noise conformance

[EthLib](https://github.com/ethereum/EthLib/blob/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782/EthLib/Networking/Noise/Identity.lean) provides an executable Lean reference for the libp2p Noise XX handshake.
This repository tests **10 libp2p implementations** with secp256k1 identities.
Each library initiates and responds to EthLib. Direct connections between libraries show which differences also prevent other peers from connecting.

The tested C version sends a compact signature. Swift crypto 0.2.7 uses a different hash and signature format. The .NET and Zig builds sometimes produce signatures that EthLib and five other libraries reject.

[Tests](#tests) · [Results by implementation](#results-against-ethlib) · [Findings and submissions](#findings-and-submissions) · [Peer comparisons](#interoperability-between-libp2p-implementations) · [Run locally](#run-locally)

## Tests

| Test | What it checks | Recorded result |
| --- | --- | --- |
| [Lean proof](#proof-boundary) | What successful completion guarantees about the remote identity | Lean checked the authentication theorem |
| Runner regression tests | [Transcript comparison and diagnostics](test_runner.py), [peer IDs, signature logging and archived results](test_direct.py) | 15/15 passed |
| [Noise reference vector](#noise-reference-vector) | Exact handshake bytes, transcript hash, ciphertexts and recovered plaintexts with fixed keys | All 3 backends matched |
| [Handshake and transport](#results-against-ethlib) | Each library initiates and responds to EthLib, authenticates the peer and exchanges encrypted messages | 1,185/1,640 sessions passed, with 3,555 encrypted round trips |
| [Same-library controls](#same-library-controls) | Two copies of one adapter authenticate different test identities | All 6 controls passed |
| [Optional extensions](#optional-extensions) | An empty extensions message versus an omitted field | EthLib accepted both forms |
| [C regression test](#c-signature-encoding) | Parse the response signature as DER and test the patched sender in both roles | 0/40 sessions with the pinned C build, 40/40 with the fix |
| [Swift dependency comparison](#swift-identity-signatures) | Hold the Noise handler fixed and select the identity library | 0/200 with crypto 0.2.7, 200/200 with 0.3.0 |
| [Direct peer tests](#interoperability-between-libp2p-implementations) | Connect libp2p libraries to each other and record which signatures other peers accept | 314/405 sessions with stock adapters and 369/560 with signature logging |

The 1,640 sessions include the Swift and optional extension comparisons. They exclude the patched C run, same-library controls and 965 direct sessions.

## Results against EthLib

The table shows passes over attempts for each role of the external library.
All four reports use [EthLib at `5217a8d`](https://github.com/ethereum/EthLib/commit/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782).

| Library and tested version | Initiator | Responder | Total |
| --- | ---: | ---: | ---: |
| [Go](go/main.go) · go-libp2p v0.55.0 | 120/120 | 120/120 | 240/240 |
| [Rust](rust/src/main.rs) · libp2p-noise 0.47.0 | 120/120 | 120/120 | 240/240 |
| [C](c/README.md) · `c1584dc` | 0/20 | 0/20 | 0/40 |
| [Nim](nim/README.md) · `e2789e9` | 20/20 | 20/20 | 40/40 |
| [JVM](jvm/README.md) · 1.4.2-RELEASE | 20/20 | 20/20 | 40/40 |
| [JavaScript](js/package.json) · @chainsafe/libp2p-noise 17.0.0 | 20/20 | 20/20 | 40/40 |
| [Python](python/README.md) · `f920d7f` | 100/100 | 100/100 | 200/200 |
| [Swift](swift/README.md) · crypto 0.2.7 | 0/100 | 0/100 | 0/200 |
| [Swift](swift/README.md) · crypto 0.3.0 | 100/100 | 100/100 | 200/200 |
| [.NET](dotnet/README.md) · `072d4a9` | 52/100 | 43/100 | 95/200 |
| [Zig](zig/README.md) · `c19d0c5` | 45/100 | 45/100 | 90/200 |

Go and Rust each have 100 attempts per role in the [Go and Rust report](results/pilot.json) and 20 per role in the [six-library report](results/extended.json).
The other reports cover [both Swift builds](results/swift.json) and [.NET, Zig and Python](results/dotnet-zig-python.json).

### What counts as a pass

[Oracle.lean](Oracle.lean) runs EthLib's libp2p state machine. Each session uses fresh Noise keys, an empty prologue and local pipes.
The secp256k1 identities use public fixture scalars 1 for EthLib and 2 for the adapter. Never use these identities outside tests.

1. The peers exchange the three framed XX messages. Both check the authenticated peer ID against the expected identity.
2. [The runner](run.py) recomputes the transcript hash from the handshake bytes using [Noise revision 34, §§5.2, 5.3 and 7.5](https://noiseprotocol.org/noise.html) and compares it with EthLib's hash.
   The adapter APIs do not expose the live hash, so `adapter_handshake_hash` is null.
3. EthLib sends `ethlib`, all byte values from 0 to 255, and 512 copies of `noise-xx`. The adapter checks each plaintext and echoes it through the encrypted stream. EthLib verifies all three replies.

## Findings and submissions

| Project | Change | Upstream submission |
| --- | --- | --- |
| EthLib | Reference handshake and authentication theorem | [#1645](https://github.com/ethereum/EthLib/pull/1645) contains the tested revision. [#1655](https://github.com/ethereum/EthLib/pull/1655) merged that work into EthLib. |
| C | Encode outgoing secp256k1 signatures as DER and test the bytes on the wire | [Pier-Two/c-libp2p#35](https://github.com/Pier-Two/c-libp2p/pull/35) is open. [@manel1874](https://github.com/manel1874) submitted the fix and regression test. |
| Swift | Use SHA-256 and DER for secp256k1 | [swift-libp2p-crypto#45](https://github.com/swift-libp2p/swift-libp2p-crypto/pull/45) was merged by the Swift project. We tested the released change. |
| .NET and Zig | Consistently emit low-s DER signatures | Recommended for both libraries. No PR submitted from this project. |
| libp2p specification | State the signing and verification requirements for low s separately | [Recommended clarification](direct/README.md#what-does-libp2p-require). No proposal submitted. |

### C signature encoding

The [pinned C sender](c/README.md#why-the-pinned-sender-fails-against-ethlib) concatenates two 32-byte signature integers.
The [libp2p signing rules](https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/peer-ids/peer-ids.md#secp256k1) call for Distinguished Encoding Rules (DER), which encode the integers as a sequence.
In all 40 rejected handshakes, EthLib recognized the expected identity. A separate diagnostic encoded the same integers as DER and verified them against the received Noise static key.
It left the failed session unchanged.

The [C regression test](https://github.com/manel1874/c-libp2p/commit/32de3e6c8b77c7cd223b188f9fb75548a4b00d0e) decrypts the responder's message 2 and passes the original `identity_sig` bytes directly to the DER parser.
This catches the compact format even though the C receiver accepts both formats.
The [patched run and reproduction steps](https://github.com/Pier-Two/c-libp2p/pull/35) cover 20 successful handshakes in each role.

### Swift identity signatures

Both [Swift builds](swift/README.md) use the same Noise handler. The 0.3.0 build overrides the crypto dependency.
Version 0.2.7 uses Keccak-256 and a 65-byte recoverable signature.
As responder it sent that signature in message 2, which EthLib rejected. As initiator it rejected EthLib's signature before sending message 3.
Version 0.3.0 uses SHA-256 and low-s DER signatures. All 200 sessions passed.

### Why some .NET and Zig sessions failed

A secp256k1 ECDSA signature contains two integers, `r` and `s`. DER specifies the byte encoding.
Low s means that `s` is at most half the curve order. A signature can use canonical DER and still have high s.

EthLib rejected 105 .NET signatures and 110 Zig signatures.
All 215 used canonical DER. Each passed a [separate ECDSA check](https://github.com/ethereum/EthLib/blob/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782/EthLib/Cryptography/Secp256k1/Ecdsa.lean#L54-L75) with the expected identity key.
Every one had high s. [EthLib's decoder](https://github.com/ethereum/EthLib/blob/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782/EthLib/Networking/Libp2p/PeerId.lean#L69-L85) requires low s.
The [diagnostic report](results/dotnet-zig-python.json) records the encoding, range and verification checks separately as `canonical_der_scalars`, `low_s` and `ecdsa_verified`.

## Interoperability between libp2p implementations

EthLib rejects high-s signatures. To check whether this affects connections between other peers, the [direct runner](direct.py) pairs .NET and Zig with seven libp2p libraries.
Each library verifies the remote identity using its own code. A pass requires both expected peer IDs and all three encrypted round trips.

The .NET and Zig columns show unmodified adapters. The low-s and high-s columns combine both senders and handshake roles in a separate run that records the signature range without changing the bytes.

| Peer verifying .NET or Zig | .NET initiator | Zig initiator | Low-s passes | High-s passes |
| --- | ---: | ---: | ---: | ---: |
| Go | 20/20 | 20/20 | 43/43 | 37/37 |
| JVM | 20/20 | 20/20 | 36/36 | 44/44 |
| Rust | 9/20 | 10/20 | 46/46 | 0/34 |
| JavaScript | 12/20 | 14/20 | 42/42 | 0/38 |
| Nim | 8/20 | 14/20 | 48/48 | 0/32 |
| Python | 12/20 | 14/20 | 36/36 | 0/44 |
| Swift with crypto 0.3.0 | 13/20 | 7/20 | 37/37 | 0/43 |

**All 288 low-s sessions passed.** Go and JVM accepted all 81 high-s signatures they received. The other five libraries reported signature errors in all 191 high-s sessions.
The .NET or Zig peer initiated 98 of those failed sessions and responded in 93.
Emitting low-s DER worked with all seven verifiers. The [libp2p signing rules](direct/README.md#what-does-libp2p-require) refer to BIP 62 but leave the receiver policy implicit. The results alone do not establish a violation by Go or JVM.

The [965 session records](results/noise-direct.csv) include 280 stock sessions in the table, 80 .NET and Zig pairings, 45 Python controls and 560 sessions with logging.
See the [method and per-role checks](direct/README.md) and [pinned versions](results/noise-direct.json).
Fresh keys change the distribution of signatures. These counts do not estimate a production failure rate.

## Additional checks

### Noise reference vector

[The fixture](https://github.com/ethereum/EthLib/blob/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782/bindings/python/tests/noise/noise_xx_vector.json) comes from [noise-c](https://github.com/rweather/noise-c/blob/cfe25410979a87391bb9ac8d4d4bef64e9f268c6/tests/vector/noise-c-basic.txt).
It specifies fixed keys, a nonempty prologue and six payloads for `Noise_XX_25519_ChaChaPoly_SHA256`.
EthLib, [flynn/noise v1.1.0](go/vector.go) and [snow 0.10.3](rust/src/vector.rs) each reproduced all three handshake messages, both endpoints' final handshake hash and three transport ciphertexts.
Each backend recovered all six plaintexts. The Rust fixture uses ring and x25519-dalek through snow's resolver interface because the libp2p resolver is private.

### Same-library controls

Two copies of the same adapter use distinct identities to check authentication and encrypted transport.
C, .NET, Zig, Python and both Swift builds passed. These controls can miss an incompatibility when both copies accept the same nonstandard encoding.

### Optional extensions

[Field 4 of the handshake payload](https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/noise/README.md#the-libp2p-handshake-payload) is optional.
Go sent an empty extensions message (`adapter_extension_bytes` is `0`). Rust omitted it (`null`).
With a 70-byte signature, message 3 measured 177 bytes for Go and 175 for Rust.
The two extra bytes encode the tag and zero length. Both forms passed.

### Proof boundary

The Lean theorem [`complete_authenticates`](https://github.com/ethereum/EthLib/blob/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782/EthLib/Networking/Proofs/Noise.lean#L17) shows that successful EthLib completion reached step three.
Replaying the stored read yields the remote static key against which the identity signature verifies. The reported peer ID comes from the signing key.
[Check.lean](Check.lean) reports the theorem's axioms during `make test`. For the pinned build, Lean reported `propext`, `Classical.choice` and `Quot.sound`.

The proof concerns the Lean definition. These tests cover the selected library APIs over local pipes.
They do not prove equivalence of the external libraries or cover malformed inputs, multistream negotiation, stream multiplexer selection or side channels.

## Run locally

Clone the repository and inspect the direct results with Make and Python 3.11 or later. These commands need no compiled adapters.

```sh
git clone https://github.com/manel1874/ethlib-conformance.git
cd ethlib-conformance
make direct-summary
python3 -m unittest -v test_direct
```

### Build requirements

EthLib tests also need tar and [elan](https://github.com/leanprover/elan). The recorded builds used macOS arm64, Lean 4.35.0 and Python 3.15.3.
[prepare.py](prepare.py) fetches the pinned EthLib sources, fixture and license notices into `.ethlib/`.
Set `ETHLIB_REPO` to reuse a local Git repository containing that commit.
The first build downloads dependencies. Install only the toolchains for the peers you select.

| Adapter | Toolchain |
| --- | --- |
| Go and Rust | Go 1.26 or later and stable Rust with Cargo. Recorded versions were Go 1.27.5 and Rust 1.99.0. |
| C and Nim | CMake 3.31 with Apple Clang for C. Nim 2.4.4 and a C++ linker for Nim. |
| JVM and JavaScript | Gradle 8.13 with JDK 17 for JVM. Node 24 with npm for JavaScript. |
| .NET and Zig | .NET 10 SDK and Zig 0.16.0 |
| Python and Swift | uv with Python 3.12 and Swift 6.3.3 |

The JavaScript adapter pins ChainSafe 17.0.0 to match [Lodestar's dependency range](https://github.com/ChainSafe/lodestar/blob/a18314a0b5a248c763bd0d9ad9f1ec5efa7aa88c/packages/beacon-node/package.json#L104).
npm marks this package as superseded by `@libp2p/noise`.

### EthLib tests

`make test` builds the selected peers and the Lean oracle, checks the proof, runs the Python tests and executes the vector and handshake comparisons.
The default peers are Go and Rust. `REPEAT` counts attempts per role. Run each command independently.

```sh
make test
make test REPEAT=100
make test PEERS="go rust c nim jvm js" REPEAT=20
make test PEERS="swift-legacy swift" REPEAT=100
make test PEERS="dotnet zig python" REPEAT=100
```

The default output is `report.json`. To keep separate reports after building, use `python3 run.py --peers dotnet zig python --repeat 100 --report other-peers.json`.
The runner records failures, continues with the remaining peers and returns a nonzero exit status if any vector, control or session fails.
The pinned C and legacy Swift builds consistently fail against EthLib. The .NET and Zig builds have mixed results.

### Direct peer tests

The full comparison uses all listed adapter toolchains except C. It runs independently of the Lean build.

```sh
make build-direct
python3 direct.py
```

[The direct runner](direct.py) writes fresh results to `.cache/direct-report/` and returns a nonzero exit status for failed sessions.
Use [the smaller Go and Rust comparison](direct/README.md#reproduce-the-experiment) to test both roles with fewer toolchains.
