# EthLib Noise conformance

[EthLib](https://github.com/ethereum/EthLib/blob/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782/EthLib/Networking/Noise/Identity.lean) provides an executable Lean reference for the libp2p Noise XX handshake.
This repository tests **19 libp2p implementations** with secp256k1 identities.
Each library initiates and responds to EthLib. Direct connections between libraries show which differences also prevent other peers from connecting.

[Alt Research’s eth-cl-blood](blood/README.md) passed [**200/200 sessions**](results/blood.json) against EthLib, 100 in each role.
In every session the library's [final transcript hash](#live-transcript-hashes) matched both EthLib and an independent calculation from the three handshake messages.

With the proposed low-s signing fixes, [.NET](https://github.com/NethermindEth/dotnet-libp2p/pull/538) went from **95/200 to 200/200** successful sessions against EthLib and [Zig](https://github.com/blockblaz/zig-libp2p/pull/302) went from **90/200 to 200/200**.
Both builds also passed every [direct peer test](#interoperability-between-libp2p-implementations).

The tested C version sends a compact signature. Swift crypto 0.2.7 uses a different hash and signature format.

[Tests](#tests) · [Results by implementation](#results-against-ethlib) · [Findings and submissions](#findings-and-submissions) · [Peer comparisons](#interoperability-between-libp2p-implementations) · [Run locally](#run-locally)

## Tests

| Test | What it checks | Recorded result |
| --- | --- | --- |
| [Lean proof](#proof-boundary) | What successful completion guarantees about the remote identity | Lean checked the authentication theorem |
| Runner regression tests | [Transcript comparison and diagnostics](test_runner.py), [peer IDs, signature logging and archived results](test_direct.py) | 23/23 passed |
| [Noise reference vector](#noise-reference-vector) | Exact handshake bytes, transcript hash, ciphertexts and recovered plaintexts with fixed keys | All 3 backends matched |
| [Handshake and transport](#results-against-ethlib) | Each library initiates and responds to EthLib, authenticates the peer and exchanges encrypted messages | 3,385/3,840 sessions passed, with 10,155 encrypted round trips |
| [Live transcript hashes](#live-transcript-hashes) | Compare each library's final hash with EthLib and the recorded messages | 1,800/1,800 matched across nine adapters |
| [Same-library controls](#same-library-controls) | Two copies of one adapter authenticate different test identities | All 17 controls passed |
| [Optional extensions](#optional-extensions) | Omitted, empty and nonempty extensions | EthLib accepted all three forms |
| [C regression test](#c-signature-encoding) | Parse the response signature as DER and test the patched sender in both roles | 0/40 sessions with the pinned C build, 40/40 with the fix |
| [Swift dependency comparison](#swift-identity-signatures) | Hold the Noise handler fixed and select the identity library | 0/200 with crypto 0.2.7, 200/200 with 0.3.0 |
| [.NET and Zig](#why-some-net-and-zig-sessions-failed) | Compare secp256k1 signing before and after the low-s fixes | 185/400 against EthLib before, 400/400 after |
| [Direct peer tests](#interoperability-between-libp2p-implementations) | Connect libp2p libraries to each other and record which signatures other peers accept | 683/965 before, 965/965 after |

The 3,840 EthLib sessions include both versions of Swift, .NET and Zig.
The patched C run, same-library controls and direct peer tests are counted separately.

## Results against EthLib

The table shows passes over attempts for each role of the external library.
All eight reports use [EthLib at `5217a8d`](https://github.com/ethereum/EthLib/commit/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782).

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
| [.NET](dotnet/README.md) before · [`072d4a9`](https://github.com/NethermindEth/dotnet-libp2p/commit/072d4a95a82596cf90135009120ec8f231077b45) | 52/100 | 43/100 | 95/200 |
| .NET after · [`a695b9e`](https://github.com/manel1874/dotnet-libp2p/commit/a695b9e0840ece17244608c2a6808cafa6127cb7) | 100/100 | 100/100 | **200/200** |
| [Zig](zig/README.md) before · [`c19d0c5`](https://github.com/blockblaz/zig-libp2p/commit/c19d0c5a2e4f6636e029fa988d46fb39da75d67d) | 45/100 | 45/100 | 90/200 |
| Zig after · [`4a48f08`](https://github.com/manel1874/zig-libp2p/commit/4a48f08432590e53b1e9f08736482fd95c20fb9f) | 100/100 | 100/100 | **200/200** |
| [C++](cpp/README.md) · cpp-libp2p `87ae3d8` | 100/100 | 100/100 | 200/200 |
| [Elixir](elixir/README.md) · libp2p-elixir `000c686` | 100/100 | 100/100 | 200/200 |
| [Needlefish](needlefish/README.md) · `24378a4` | 100/100 | 100/100 | 200/200 |
| [leanp2p](leanp2p/README.md) · `f7ea7f1` | 100/100 | 100/100 | 200/200 |
| [Kotlin](kotlin/README.md) · kotlin-libp2p `137c7ca` | 100/100 | 100/100 | 200/200 |
| [asm-libp2p](asm-libp2p/README.md) · `a4d3ab8` | 100/100 | 100/100 | 200/200 |
| [Sidewinder](sidewinder/README.md) · `af75be7` | 100/100 | 100/100 | 200/200 |
| [libp2p-rs](libp2p-rs/README.md) · `9526311` | 100/100 | 100/100 | 200/200 |
| [Blood](blood/README.md) · eth-cl-blood `c0f3a42` | 100/100 | 100/100 | 200/200 |

Go and Rust each have 100 attempts per role in the [Go and Rust report](results/pilot.json) and 20 per role in the [six-library report](results/extended.json).
The three transcript reports cover [C++, Elixir, Needlefish and leanp2p](results/transcripts.json), [Kotlin, asm-libp2p, Sidewinder and libp2p-rs](results/kotlin-asm-sidewinder-rs.json) and [Blood](results/blood.json).
The other reports cover [both Swift builds](results/swift.json), [the original .NET and Zig builds alongside Python](results/dotnet-zig-python.json) and [the patched .NET and Zig builds](results/low-s/ethlib.json).

### What counts as a pass

[Oracle.lean](Oracle.lean) runs EthLib's libp2p state machine. Each session uses fresh Noise keys, an empty prologue and local pipes.
The secp256k1 identities use public fixture scalars 1 for EthLib and 2 for the adapter. Never use these identities outside tests.

1. The peers exchange the three framed XX messages. Both check the authenticated peer ID against the expected identity.
2. [The runner](run.py) recomputes the transcript hash from the handshake bytes using [Noise revision 34, §§5.2, 5.3 and 7.5](https://noiseprotocol.org/noise.html) and compares it with EthLib's hash.
   For the nine adapters that report a live hash, the runner also requires it to match. The other adapters leave `adapter_handshake_hash` null.
3. EthLib sends `ethlib`, all byte values from 0 to 255, and 512 copies of `noise-xx`. The adapter checks each plaintext and echoes it through the encrypted stream. EthLib verifies all three replies.

## Findings and submissions

| Project | Change | Upstream submission |
| --- | --- | --- |
| EthLib | Reference handshake and authentication theorem | [#1645](https://github.com/ethereum/EthLib/pull/1645) contains the tested revision. [#1655](https://github.com/ethereum/EthLib/pull/1655) merged that work into EthLib. |
| C | Encode outgoing secp256k1 signatures as DER and test the bytes on the wire | [Pier-Two/c-libp2p#35](https://github.com/Pier-Two/c-libp2p/pull/35) is open. [@manel1874](https://github.com/manel1874) submitted the fix and regression test. |
| Swift | Use SHA-256 and DER for secp256k1 | [swift-libp2p-crypto#45](https://github.com/swift-libp2p/swift-libp2p-crypto/pull/45) was merged by the Swift project. We tested the released change. |
| .NET | Normalize `s` in the shared secp256k1 identity signer before DER encoding | [NethermindEth/dotnet-libp2p#538](https://github.com/NethermindEth/dotnet-libp2p/pull/538) |
| Zig | Reuse the TLS low-s signer for secp256k1 Noise payloads | [blockblaz/zig-libp2p#302](https://github.com/blockblaz/zig-libp2p/pull/302) |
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

Before the fixes, EthLib rejected 105 .NET signatures and 110 Zig signatures.
All 215 used canonical DER. Each passed a [separate ECDSA check](https://github.com/ethereum/EthLib/blob/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782/EthLib/Cryptography/Secp256k1/Ecdsa.lean#L54-L75) with the expected identity key.
Every one had high s. [EthLib's decoder](https://github.com/ethereum/EthLib/blob/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782/EthLib/Networking/Libp2p/PeerId.lean#L69-L85) requires low s.
The [diagnostic report](results/dotnet-zig-python.json) records the encoding, range and verification checks separately as `canonical_der_scalars`, `low_s` and `ecdsa_verified`.

Both fixes encode the smaller of `s` and `n - s`, where `n` is the secp256k1 group order. Neither changes verification.
In the [patched run](results/low-s/ethlib.json), each library completed 100 sessions per role. Together they completed 1,200 encrypted round trips.

## Interoperability between libp2p implementations

EthLib rejects high-s signatures. To check whether this affects connections between other peers, the [direct runner](direct.py) pairs .NET and Zig with seven libp2p libraries.
Each library verifies the remote identity using its own code. A pass requires both expected peer IDs and all three encrypted round trips.

The table shows the **original builds**. The .NET and Zig columns show sessions without logging.
The low-s and high-s columns combine both senders and handshake roles in a separate run that records the signature range without changing the bytes.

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

After the fixes, all 965 direct sessions passed. All 560 recorded signatures had low s.
Each run used the same seven peer builds and the same schedule, with fresh Noise keys.

| Direct sessions | [Before](results/noise-direct.csv) | [After](results/low-s/noise-direct.csv) |
| --- | ---: | ---: |
| .NET initiates against seven peers | 94/140 | 140/140 |
| Zig initiates against seven peers | 99/140 | 140/140 |
| .NET and Zig pairings, including self-tests | 80/80 | 80/80 |
| Python initiates control sessions | 41/45 | 45/45 |
| .NET with signature logging, both roles | 188/280 | 280/280 |
| Zig with signature logging, both roles | 181/280 | 280/280 |
| **Total** | **683/965** | **965/965** |

See the [method](direct/README.md) and the pinned versions [before](results/noise-direct.json) and [after](results/low-s/noise-direct.json).
Fresh keys change the distribution of signatures. These counts do not estimate a production failure rate.

## Additional checks

### Noise reference vector

[The fixture](https://github.com/ethereum/EthLib/blob/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782/bindings/python/tests/noise/noise_xx_vector.json) comes from [noise-c](https://github.com/rweather/noise-c/blob/cfe25410979a87391bb9ac8d4d4bef64e9f268c6/tests/vector/noise-c-basic.txt).
It specifies fixed keys, a nonempty prologue and six payloads for `Noise_XX_25519_ChaChaPoly_SHA256`.
EthLib, [flynn/noise v1.1.0](go/vector.go) and [snow 0.10.3](rust/src/vector.rs) each reproduced all three handshake messages, both endpoints' final handshake hash and three transport ciphertexts.
Each backend recovered all six plaintexts. The Rust fixture uses ring and x25519-dalek through snow's resolver interface because the libp2p resolver is private.

### Live transcript hashes

Each session uses fresh Noise keys. The runner compares the final hash for the same exchange at three points.

- EthLib returns its handshake hash after message 3.
- The runner hashes the XX tokens in wire order, excluding the two-byte frame headers.
- The adapter reports its own library's final hash. A missing or different hash fails the session for the adapters listed below.

| Adapter | Source of the library hash | Matches |
| --- | --- | ---: |
| [C++](cpp/README.md) | A read-only accessor in a build-only header forwards `HandshakeState::channelBinding()` | 200/200 |
| [Elixir](elixir/peer.ex) | `state.h` after the last handshake step | 200/200 |
| [Needlefish](needlefish/peer.zig) | `handshake_hash` on the transport returned by `Handshake.finish()` | 200/200 |
| [leanp2p](leanp2p/Peer.lean) | `State.sym.h` when the public Noise state machine completes | 200/200 |
| [Kotlin](kotlin/build.gradle) | A line in the build copy reads noise-java's `handshakeHash` immediately after `split()` | 200/200 |
| [asm-libp2p](asm-libp2p/bridge.S) | `C_NS_H` in the assembly connection state | 200/200 |
| [Sidewinder](sidewinder/peer.rs) | `Handshake::handshake_hash()` before converting to transport mode | 200/200 |
| [libp2p-rs](libp2p-rs/handshake-hash.patch) | A build-only patch saves Snow's `get_handshake_hash()` before transport mode | 200/200 |
| [Blood](blood/build.sh) | A read-only accessor in the build copy returns `opening.handshake.hash` after `Opening.receive` completes | 200/200 |

All three reports record the matching EthLib and wire values as `ethlib_and_wire_hash` and the library's value as `adapter_handshake_hash`.
All 1,800 sessions had distinct final hashes.

### Same-library controls

Two copies of the same adapter use distinct identities to check authentication and encrypted transport.
C, Python and both builds of .NET, Zig and Swift passed.
The [nine adapters that expose a hash](#live-transcript-hashes) also passed. Both copies reported the same hash as the runner.
These controls can miss an incompatibility when both copies accept the same signature.

### Optional extensions

[Field 4 of the handshake payload](https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/noise/README.md#the-libp2p-handshake-payload) is optional.
Go sent an empty extensions message (`adapter_extension_bytes` is `0`). Rust omitted it (`null`).
With a 70-byte signature, message 3 measured 177 bytes for Go and 175 for Rust.
The two extra bytes encode the tag and zero length. Both forms passed.

[Elixir](elixir/README.md) advertised `/yamux/1.0.0` and EthLib reported 14 extension bytes in each of the 200 sessions.
The runner records the field length. It does not interpret the extension or negotiate a multiplexer.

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
| [C++](cpp/README.md) | CMake 3.24 or later and a C++20 compiler |
| [Elixir](elixir/README.md) | Elixir 1.19.5 and Erlang/OTP 28.3 |
| [Needlefish](needlefish/README.md) | Zig 0.17.1. Set `NEEDLEFISH_ZIG` to select this compiler separately. |
| [leanp2p](leanp2p/README.md) | Lean 4.34.0 via elan, a C compiler, pkg-config, OpenSSL 3 and just |
| [Kotlin](kotlin/README.md) | JDK 21 and Gradle 8.13 |
| [asm-libp2p](asm-libp2p/README.md) | Clang on ARM64 or x86-64 macOS or Linux. The recorded run used macOS ARM64. |
| [Sidewinder](sidewinder/README.md) | Python 3 and stable Rust with Cargo on Unix |
| [libp2p-rs](libp2p-rs/README.md) | Stable Rust with Cargo, a C compiler, patch and either protoc or uv |
| [Blood](blood/README.md) | Blood 0.0.25, Clang and ar |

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
make test PEERS="cpp elixir needlefish leanp2p" REPEAT=100
make test PEERS="kotlin asm-libp2p sidewinder libp2p-rs" REPEAT=100
make test PEERS=blood REPEAT=100
```

The default output is `report.json`. To keep separate reports after building, use `python3 run.py --peers dotnet zig python --repeat 100 --report other-peers.json`.
The runner records failures, continues with the remaining peers and returns a nonzero exit status if any vector, control or session fails.
The pinned C and legacy Swift builds consistently fail against EthLib. The default .NET and Zig revisions are the original builds and have mixed results.
See [how to run the patched builds](#reproduce-the-low-s-fixes).

### Direct peer tests

The direct comparison uses Go, Rust, Nim, JVM, JavaScript, Python, Swift, .NET and zig-libp2p. It runs independently of the Lean build.

```sh
make build-direct
python3 direct.py
```

[The direct runner](direct.py) writes fresh results to `.cache/direct-report/` and returns a nonzero exit status for failed sessions.
Use [the smaller Go and Rust comparison](direct/README.md#reproduce-the-experiment) to test both roles with fewer toolchains.

### Reproduce the low-s fixes

Use a separate checkout to keep the original builds available.
The [comparison patch](results/low-s/conformance.patch) selects the tested .NET and Zig commits and adapts the signature logger to read the outgoing DER bytes.
The EthLib revision and pass criteria stay the same.

```sh
git worktree add --detach ../ethlib-low-s HEAD
cd ../ethlib-low-s
git apply results/low-s/conformance.patch
git clone https://github.com/manel1874/dotnet-libp2p.git dotnet/upstream
git clone https://github.com/manel1874/zig-libp2p.git zig/upstream
make test PEERS="dotnet zig" REPEAT=100
```

For the direct comparison, run `make build-direct` and `python3 direct.py` in the same checkout.
Use `make direct-summary` in either checkout to compare the archived runs without rebuilding any peers.
