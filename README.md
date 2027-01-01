# EthLib Noise conformance

[EthLib](https://github.com/ethereum/EthLib/blob/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782/EthLib/Networking/Noise/Identity.lean) provides an executable Lean reference for the libp2p Noise XX handshake.
This repository tests **19 libp2p implementations** with secp256k1 identities.
Each library initiates and responds to EthLib. Direct connections between libraries show which differences also prevent other peers from connecting.

In the [unknown-field study](STUDIES.md#phase-8-unknown-protobuf-fields), C and Elixir rejected different sets of valid protobuf fields.
The [handshake size study](STUDIES.md#phase-9-handshake-sizes) found size limits in four implementations. Kotlin also interpreted some handshake lengths as negative.

In the [protobuf field-order study](#c-protobuf-field-order), C completed **68/200** sessions before [c-libp2p PR #36](https://github.com/Pier-Two/c-libp2p/pull/36) and **200/200** with the fix.
The [rerun across all 19 implementations](results/studies/order-fixed.json) completed 3,800/3,800 sessions with **11,400 matching transcript hashes**.

All 19 implementations passed the [stream delivery study](STUDIES.md#phase-7-stream-delivery) in both roles.
The relay split frames across writes or sent several frames in one write. The Lean decoder recovered every frame in order across [3,800 sessions](results/studies/delivery.json).

All 19 implementations matched EthLib's transcript hash after each of the three Noise XX handshake messages in completed sessions.
The [original](results/xx-all.json) and [patched](results/xx-fixed.json) runs recorded **[13,071 matches](#per-message-hashes)** across 4,357 completed sessions.

All 19 integrations rejected a [different expected peer ID](#peer-authentication) in both roles.
The library reported 17 rejections and the adapter reported 21.

Kotlin completed [0/200](results/transport/kotlin-original.json) transport sessions before [Kotlin PR #13](https://github.com/erwin-kok/kotlin-libp2p/pull/13) and [200/200](results/transport/kotlin-fixed.json) with the fix.
Combining the 15 unchanged builds with the signing fixes for C, .NET and Zig and the Kotlin reader fix gives **3,800/3,800** completed [transport sessions](TRANSPORT.md) across all 19 implementations.

[Tests](#tests) · [Results by implementation](#results-against-ethlib) · [Findings and submissions](#findings-and-submissions) · [Peer comparisons](#interoperability-between-libp2p-implementations) · [Run locally](#run-locally)

## Results against EthLib

### Handshake transcripts

Each library ran 100 fresh sessions per role, plus nine [signed payloads](vectors/README.md#send-signed-payloads-to-live-implementations) per role.
The second test fixes EthLib's signed identity bytes and leaves the library's key generation and payload choices intact.
Both tests use [EthLib at `5217a8d`](https://github.com/ethereum/EthLib/commit/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782) and Swift crypto 0.3.0 for the Swift adapter.

| Build | Fresh as initiator | Fresh as responder | Fresh total | Fixed payloads, both roles |
| --- | ---: | ---: | ---: | ---: |
| 16 other implementations | 1,600/1,600 | 1,600/1,600 | 3,200/3,200 | 288/288 |
| [C](c/README.md) | 0/100 | 0/100 | 0/200 | 0/18 |
| [.NET](dotnet/README.md) | 43/100 | 48/100 | 91/200 | 9/18 |
| [Zig](zig/README.md) | 54/100 | 52/100 | 106/200 | 9/18 |
| **[All original builds](results/xx-all.json)** | **1,697/1,900** | **1,700/1,900** | **3,397/3,800** | **306/342** |
| [C with DER](https://github.com/manel1874/c-libp2p/commit/32de3e6c8b77c7cd223b188f9fb75548a4b00d0e) | 100/100 | 100/100 | 200/200 | 18/18 |
| [.NET with low s](https://github.com/NethermindEth/dotnet-libp2p/pull/538) | 100/100 | 100/100 | 200/200 | 18/18 |
| [Zig with low s](https://github.com/blockblaz/zig-libp2p/pull/302) | 100/100 | 100/100 | 200/200 | 18/18 |
| [Three patched builds](results/xx-fixed.json) | 300/300 | 300/300 | 600/600 | 54/54 |
| **Combined total with three fixes** | **1,900/1,900** | **1,900/1,900** | **3,800/3,800** | **342/342** |

The combined total uses the 16 unchanged builds and replaces the original C, .NET and Zig results with their reruns.

The 16 implementations that passed every attempt were [Go](go/build.py), [Rust](rust/build.py), [Nim](nim/README.md), [JVM](jvm/README.md),
[JavaScript](js/README.md), [Python](python/README.md), [Swift](swift/README.md), [C++](cpp/README.md),
[Elixir](elixir/README.md), [Needlefish](needlefish/README.md), [leanp2p](leanp2p/README.md), [Kotlin](kotlin/README.md),
[asm-libp2p](asm-libp2p/README.md), [Sidewinder](sidewinder/README.md), [libp2p-rs](libp2p-rs/README.md) and [Blood](blood/README.md).

The [report checks](test_all.py) account for every attempt. In all 403 fresh and 36 fixed-payload failures, EthLib rejected the external peer's signature.
An early rejection in message 2 can prevent delivery of the fixed payload in message 3.
The original C build sent compact signatures. The original .NET and Zig builds sometimes sent signatures with high `s`.
Only completed sessions count toward the hash comparisons.

### Peer authentication

The [authentication study](AUTHENTICATION.md) used fresh sessions separate from the transcript and transport runs.
In all **4,007 completed sessions** across the original and patched runs, EthLib reached the final handshake step and recovered the same remote static key on replay.
It verified the identity signature over the domain prefix and that static key, then derived the reported peer ID from the signing key.
The [Lean proof](Authentication.lean) covers EthLib's checks on received messages. It does not establish which checks a library performs internally.

| Build | Completed with the expected ID | Signatures rejected by EthLib | Different expected ID rejected |
| --- | ---: | ---: | ---: |
| [Original 19 builds](results/authentication/original.json) | [3,407/3,800](results/authentication/original-sessions.json) | 393 | 32/32 tested |
| [Patched C, .NET and Zig](results/authentication/fixed.json) | [600/600](results/authentication/fixed-sessions.json) | 0 | 6/6 tested |

For the [expected-ID test](AUTHENTICATION.md#expected-peer-id), the caller expected a third identity while both peers used their usual signing keys.
In this study, the runner tested each role with a different expected ID only after all 100 matching-ID sessions passed.
The signing fixes let C, .NET and Zig meet that requirement in both roles.
Across the 38 tests, the library rejected the mismatch in 17 cases. In the other 21, the adapter compared the returned identity with the intended peer and rejected the connection.

### Transport results

The [original transport runs](results/transport/original.json) used 100 sessions per role for each implementation.
Each session used one connection for all 12 payload sizes.
EthLib rejected 398 signatures before transport. Kotlin completed the handshake but stopped at the eighth payload in each role.
The [transport report](TRANSPORT.md) separates identity failures, transport failures and different choices of record size.

| Build | Completed as initiator | Completed as responder | Total |
| --- | ---: | ---: | ---: |
| 15 other original builds | 1,500/1,500 | 1,500/1,500 | 3,000/3,000 |
| [C](c/README.md) | 0/100 | 0/100 | 0/200 |
| [.NET](dotnet/README.md) | 46/100 | 44/100 | 90/200 |
| [Zig](zig/README.md) | 55/100 | 57/100 | 112/200 |
| [Kotlin](kotlin/README.md) | 0/100 | 0/100 | 0/200 |
| **[Original total](results/transport/original.json)** | **1,601/1,900** | **1,601/1,900** | **3,202/3,800** |
| [C, .NET and Zig with signing fixes](results/transport/fixed.json) | 300/300 | 300/300 | 600/600 |
| [Kotlin with unsigned lengths](results/transport/kotlin-fixed.json) | 100/100 | 100/100 | 200/200 |
| **Combined total with four fixes** | **1,900/1,900** | **1,900/1,900** | **3,800/3,800** |

The combined total replaces all 200 attempts for each of the four affected builds with its rerun.
It excludes the separate Kotlin baseline and the smaller-record control.

## Tests

| Test | What it checks | Recorded result |
| --- | --- | --- |
| [Lean proof](#proof-boundary) | What successful completion guarantees about the remote identity | Lean checked the authentication theorem |
| [Peer authentication](#peer-authentication) | Check four consequences of EthLib's theorem and identify who enforces the expected peer ID | All four held in 4,007/4,007 completed sessions. All 38 mismatches were rejected. |
| [Identity fixtures](AUTHENTICATION.md#identity-fixtures) | Check signed public keys and peer IDs offline in Lean, Go and Rust | All 54 valid associations passed. All 54 alternate static keys and 54 alternate identity keys were rejected. |
| [Authenticated transport](TRANSPORT.md) | Check identity before transport, both cipher directions, record sizes, nonce counts and echoed bytes | All 19 implementations passed all 12 sizes with the four fixes |
| [Protobuf field order](STUDIES.md#phase-6-field-order) | Authenticate equivalent signed payloads in both roles | [3,668/3,800 before](results/studies/order.json) and [3,800/3,800 after](results/studies/order-fixed.json) the C reader fix. |
| [Stream delivery](STUDIES.md#phase-7-stream-delivery) | Split and combine valid frames and replay the chunks through Lean | [3,800/3,800 completed](results/studies/delivery.json). All 11,400 checkpoints matched. |
| [Unknown protobuf fields](STUDIES.md#phase-8-unknown-protobuf-fields) | Insert one new field at each boundary of the three known fields | [3,608/3,800 completed](results/studies/forward.json). All 10,824 transcript comparisons matched. |
| [Handshake sizes](STUDIES.md#phase-9-handshake-sizes) | Check the extension, plaintext payload and encrypted message lengths separately | [3,464/3,800 completed](results/studies/sizes.json). All 10,392 transcript comparisons matched. |
| Runner regression tests | [Comparisons](test_runner.py), [signed vectors](test_vectors.py), [direct peers](test_direct.py), [all-library results](test_all.py), [authentication](test_authentication.py), [transport](test_transport.py) and [payload and delivery studies](test_studies.py) | 67/67 passed with the Lean oracle |
| [Noise reference vector](#noise-reference-vector) | Exact handshake bytes, transcript hash, ciphertexts and recovered plaintexts with fixed keys | All 3 backends matched |
| [Authenticated XX vectors](#authenticated-xx-vectors) | Reproduce both endpoints' signed payloads, peer IDs, handshake bytes, hashes and transport ciphertexts | 27/27 replays passed across three backends |
| [Per-message hashes](#per-message-hashes) | Compare native, Lean and wire hashes after each message | 13,071/13,071 matched across both transcript reports |
| [Same-library controls](#same-library-controls) | Two copies of one adapter authenticate different test identities | All 14 original and 3 patched controls passed |
| [C signature encoding](#c-signature-encoding) | Authenticate both roles before and after the DER fix | 0/200 fresh sessions before, 200/200 after |
| [.NET and Zig](#why-some-net-and-zig-sessions-failed) | Authenticate both roles before and after low-s signing | 197/400 fresh sessions before, 400/400 after |
| [Earlier Swift comparison](#swift-identity-signatures) | Hold the Noise handler fixed and select the identity library | 0/200 with crypto 0.2.7, 200/200 with 0.3.0 |
| [Earlier direct peer tests](#interoperability-between-libp2p-implementations) | Connect libraries directly and record which signatures other peers accept | 683/965 before, 965/965 after |

### Earlier results

<details>
<summary>Previous nine reports with 3,985/4,440 successful sessions</summary>

These totals exclude the separate studies above. They include both versions of Swift, .NET and Zig.
The earlier patched C run, same-library controls and direct peer tests are counted separately.

The table shows passes over attempts for each role of the external library.
All nine reports use [EthLib at `5217a8d`](https://github.com/ethereum/EthLib/commit/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782).

| Library and tested version | Initiator | Responder | Total |
| --- | ---: | ---: | ---: |
| [Go](go/main.go) · go-libp2p v0.55.0 | 220/220 | 220/220 | 440/440 |
| [Rust](rust/src/main.rs) · libp2p-noise 0.47.0 | 220/220 | 220/220 | 440/440 |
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
| [Blood](blood/README.md) · eth-cl-blood `c0f3a42` | 200/200 | 200/200 | 400/400 |

Go and Rust each have 100 attempts per role in the [Go and Rust report](results/pilot.json) and 20 per role in the [six-library report](results/extended.json).
The first three reports with native hashes cover [C++, Elixir, Needlefish and leanp2p](results/transcripts.json), [Kotlin, asm-libp2p, Sidewinder and libp2p-rs](results/kotlin-asm-sidewinder-rs.json) and [Blood](results/blood.json).
The [checkpoint report](results/xx-checkpoints.json) adds 100 attempts per role for each of Go, Rust and Blood.
The other reports cover [both Swift builds](results/swift.json), [the original .NET and Zig builds alongside Python](results/dotnet-zig-python.json) and [the patched .NET and Zig builds](results/low-s/ethlib.json).

</details>

### What counts as a pass

[Oracle.lean](Oracle.lean) runs EthLib's libp2p state machine. Ordinary sessions use fresh Noise keys, an empty prologue and local pipes. The extra signed-payload cases fix only EthLib’s Noise static key and payload.
The secp256k1 identities use public fixture scalars 1 for EthLib and 2 for the adapter. Never use these identities outside tests.

1. The peers exchange the three framed XX messages. Both check the authenticated peer ID against the expected identity.
2. [The runner](run.py) recomputes the transcript hash after each message using [Noise revision 34, §§5.2, 5.3 and 7.5](https://noiseprotocol.org/noise.html) and compares it with EthLib's hash.
   The current runner requires all three hashes from every adapter. Each must match both EthLib and the wire.
3. In the default test, EthLib sends `ethlib`, all byte values from 0 to 255, and 512 copies of `noise-xx`. The adapter checks each plaintext and echoes it through the encrypted stream. EthLib verifies all three replies.

## Findings and submissions

| Project | Change | Upstream submission |
| --- | --- | --- |
| EthLib | Reference handshake and authentication theorem | [#1645](https://github.com/ethereum/EthLib/pull/1645) contains the tested revision. [#1655](https://github.com/ethereum/EthLib/pull/1655) merged that work into EthLib. |
| C | Encode outgoing secp256k1 signatures as DER and test the bytes on the wire | [Pier-Two/c-libp2p#35](https://github.com/Pier-Two/c-libp2p/pull/35) is open. [@manel1874](https://github.com/manel1874) submitted the fix and regression test. |
| Swift | Use SHA-256 and DER for secp256k1 | [swift-libp2p-crypto#45](https://github.com/swift-libp2p/swift-libp2p-crypto/pull/45) was merged by the Swift project. We tested the released change. |
| .NET | Normalize `s` in the shared secp256k1 identity signer before DER encoding | [NethermindEth/dotnet-libp2p#538](https://github.com/NethermindEth/dotnet-libp2p/pull/538) |
| Zig | Reuse the TLS low-s signer for secp256k1 Noise payloads | [blockblaz/zig-libp2p#302](https://github.com/blockblaz/zig-libp2p/pull/302) |
| Kotlin | Read the encrypted record length as an unsigned 16-bit integer and check it against the receive buffer | [erwin-kok/kotlin-libp2p#13](https://github.com/erwin-kok/kotlin-libp2p/pull/13) |
| [C reader](#c-protobuf-field-order) | Accept the key, signature and optional extensions in any protobuf field order | [Pier-Two/c-libp2p#36](https://github.com/Pier-Two/c-libp2p/pull/36) |
| libp2p specification | State the signing and verification requirements for low s separately | [Recommended clarification](direct/README.md#what-does-libp2p-require). No proposal submitted. |

### Kotlin transport lengths

The [libp2p wire format](https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/noise/README.md#wire-format) counts the 16-byte authentication tag in the record length.
For 32,752 plaintext bytes the encrypted length is 32,768 (`80 00`). Kotlin read it as −32,768 and closed the connection in both roles.
With [the fix](kotlin/README.md#reproduce-the-kotlin-comparison), Kotlin read records up to 65,535 encrypted bytes and matched EthLib at all 600 handshake checkpoints in 200 transport sessions.
The [separate handshake run](results/transport/kotlin-handshakes.json) passed 200/200 fresh sessions and 18/18 signed-payload cases.

### C signature encoding

The [pinned C sender](c/README.md#why-the-pinned-sender-fails-against-ethlib) concatenates two 32-byte signature integers.
The [libp2p signing rules](https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/peer-ids/peer-ids.md#secp256k1) call for Distinguished Encoding Rules (DER), which encode the integers as a sequence.
In all 40 rejected handshakes in the [earlier report](results/extended.json), EthLib recognized the expected identity. A separate diagnostic encoded the same integers as DER and verified them against the received Noise static key.
It left the failed session unchanged.

The [C regression test](https://github.com/manel1874/c-libp2p/commit/32de3e6c8b77c7cd223b188f9fb75548a4b00d0e) decrypts the responder's message 2 and passes the original `identity_sig` bytes directly to the DER parser.
This catches the compact format even though the C receiver accepts both formats.
The [patched run and reproduction steps](https://github.com/Pier-Two/c-libp2p/pull/35) cover 20 successful handshakes in each role.

### C protobuf field order

[Protobuf allows any field order](https://protobuf.dev/programming-guides/encoding/#field-order). The C reader expected the identity key first, the signature second and any extensions last. It rejected every other order in the study.
[PR #36](https://github.com/Pier-Two/c-libp2p/pull/36) reads each field by its tag. Both builds below include the [DER sender fix](https://github.com/Pier-Two/c-libp2p/pull/35) to isolate the reader change.

| C build | As initiator | As responder | Completed | Matching transcript hashes |
| --- | ---: | ---: | ---: | ---: |
| [Before the reader fix](results/studies/c-order-before.json) | 34/100 | 34/100 | 68/200 | 204/204 |
| [After the reader fix](results/studies/c-order-after.json) | 100/100 | 100/100 | 200/200 | 600/600 |

In each role, C went from 0/66 to 66/66 on reordered payloads. All 34 other sessions passed on both builds.
The [reader-only control](results/studies/c-order-reader-only.json) completed 0/200 sessions because EthLib rejected the original sender's compact signatures.
See the [test cases](STUDIES.md#c-reader-result) and [reproduction steps](STUDIES.md#reproduce-the-c-comparison).

### Swift identity signatures

Both [Swift builds](swift/README.md) use the same Noise handler. The 0.3.0 build overrides the crypto dependency.
Version 0.2.7 uses Keccak-256 and a 65-byte recoverable signature.
As responder it sent that signature in message 2, which EthLib rejected. As initiator it rejected EthLib's signature before sending message 3.
Version 0.3.0 uses SHA-256 and low-s DER signatures. All 200 sessions passed.

### Why some .NET and Zig sessions failed

A secp256k1 ECDSA signature contains two integers, `r` and `s`. DER specifies the byte encoding.
Low s means that `s` is at most half the curve order. A signature can use canonical DER and still have high s.

In the earlier [baseline run](results/dotnet-zig-python.json), EthLib rejected 105 .NET signatures and 110 Zig signatures.
All 215 used canonical DER. Each passed a [separate ECDSA check](https://github.com/ethereum/EthLib/blob/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782/EthLib/Cryptography/Secp256k1/Ecdsa.lean#L54-L75) with the expected identity key.
Every one had high s. [EthLib's decoder](https://github.com/ethereum/EthLib/blob/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782/EthLib/Networking/Libp2p/PeerId.lean#L69-L85) requires low s.
The [diagnostic report](results/dotnet-zig-python.json) records the encoding, range and verification checks separately as `canonical_der_scalars`, `low_s` and `ecdsa_verified`.

Both fixes encode the smaller of `s` and `n - s`, where `n` is the secp256k1 group order. Neither changes verification.
In the [earlier patched run](results/low-s/ethlib.json), each library completed 100 sessions per role. Together they completed 1,200 encrypted round trips.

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

### Authenticated XX vectors

The [nine fixtures](vectors/xx.json) pair every initiator and responder choice of omitted, empty or nonempty extensions.
For each fixture both sides sign their Noise static public keys, verify the remote signatures and check the authenticated peer IDs.
The runner compares all three handshake messages, the sender and receiver hashes at every step, the two identity payloads and three encrypted transport records.

The [vector guide](vectors/README.md) explains the fixed inputs, backend APIs and how to reproduce the bytes.
The deterministic Go and Rust cases use their Noise and identity libraries directly. The live runs exercise the full libp2p Noise transports with fresh keys.

### Per-message hashes

The runner compares three values after each handshake message.

- The library reports its internal transcript hash in `adapter_handshake_hashes`.
- EthLib reports the corresponding [Lean state](Oracle.lean).
- The [runner](run.py) computes the hash independently from the observed message bodies, excluding the two-byte frame headers.

The report stores the matching EthLib and wire values as `ethlib_and_wire_hashes`.
A missing observation or a difference at any step fails the session, even if the final values agree.
Several adapters use build copies or local callbacks to read internal state. Their guides describe the observation points.

| Successful sessions | Fresh checkpoints | Fixed-payload checkpoints |
| --- | ---: | ---: |
| [Original builds](results/xx-all.json) | 10,191/10,191 | 918/918 |
| [Patched builds](results/xx-fixed.json) | 1,800/1,800 | 162/162 |

The two reports contain 4,357 completed sessions, including the reruns of C, .NET and Zig.
Each contributes three comparisons, for a total of 13,071. The [combined results](#handshake-transcripts) use one build per implementation.

### Live transcript hashes

Each report also keeps the final hash in `adapter_handshake_hash` and `ethlib_and_wire_hash` for comparison with older runs.
The final hash is the third checkpoint. Each session contributes three comparisons in total.
The [earlier checkpoint run](results/xx-checkpoints.json) covered Go, Rust and Blood. Across the nine earlier reports, 2,400 sessions included a native final hash.

### Same-library controls

Two copies of the same adapter use distinct identities to check authentication and encrypted transport.
The runner also compares both peers’ three hashes against the wire.
Fourteen adapters support this control. Go, Rust, Nim, JVM and JavaScript only participate in the cross-implementation runs here.
A control can miss an incompatibility when both copies accept the same signature.

### Optional extensions

[Field 4 of the handshake payload](https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/noise/README.md#the-libp2p-handshake-payload) is optional.
Go sent an empty extensions message (`adapter_extension_bytes` is `0`). Rust omitted it (`null`).
With a 70-byte signature, message 3 measured 177 bytes for Go and 175 for Rust.
The two extra bytes encode the tag and zero length. Both forms passed.

[Elixir](elixir/README.md) advertised `/yamux/1.0.0` and EthLib reported 14 extension bytes in each of the 200 sessions.
The runner records the field length. It does not interpret the extension or negotiate a multiplexer.

### Proof boundary

The Lean theorem [`complete_authenticates`](https://github.com/ethereum/EthLib/blob/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782/EthLib/Networking/Proofs/Noise.lean#L18) shows that successful EthLib completion reached step three.
Replaying the stored read yields the remote static key against which the identity signature verifies. The reported peer ID comes from the signing key.
[Authentication.lean](Authentication.lean) proves that a successful completion passes the four executable observations in `ethlib_checks`.
It also proves the phase error and the identity error under their stated conditions.
[Transport.lean](Transport.lean) links that identity to the expected peer and initial transport ciphers.
It proves that valid frame lengths round-trip and that each successful keyed operation advances its nonce once.
[PayloadOrder.lean](PayloadOrder.lean) proves that permuting the distinct known fields preserves decoding and authentication.
[Streaming.lean](Streaming.lean) proves that the incremental decoder recovers the same bodies from any partition of valid framed bytes.
[UnknownFields.lean](UnknownFields.lean) proves when inserting an unknown protobuf field preserves decoding and authentication.
[HandshakeSizes.lean](HandshakeSizes.lean) proves the payload round trip and the exact size of successful XX writes for messages 2 and 3 under the stated conditions.
[Check.lean](Check.lean) reports the axioms during `make test`. For the pinned build, Lean reported `propext`, `Classical.choice` and `Quot.sound`.

The proof concerns the Lean definition. These tests cover the selected library APIs over local pipes.
They do not prove equivalence of the external libraries or cover malformed inputs, multistream negotiation, stream multiplexer selection or side channels.

## Run locally

Check the archived results with Make and Python 3.11 or later. These commands need no compiled adapters. Run `make check-proof` first to include the offline Lean authentication test for phases 8 and 9.

```sh
git clone https://github.com/manel1874/ethlib-conformance.git
cd ethlib-conformance
make direct-summary
python3 -m unittest -q
```

### Build requirements

EthLib tests also need tar and [elan](https://github.com/leanprover/elan). The recorded builds used macOS arm64, Lean 4.35.0 and Python 3.15.3.
[prepare.py](prepare.py) fetches the pinned EthLib sources, fixture and license notices into `.ethlib/`.
Set `ETHLIB_REPO` to reuse a local Git repository containing that commit.
The first build downloads dependencies. Install only the toolchains for the peers you select.

| Adapter | Toolchain |
| --- | --- |
| Go and Rust | Go 1.26 or later and stable Rust with Cargo. The [observer builds](vectors/README.md) use Python 3.11.4 or later and Cargo's registry cache. |
| C and Nim | CMake 3.31 with Apple Clang for C. Nim 2.4.4 and a C++ linker for Nim. |
| JVM and JavaScript | Gradle 8.13 with JDK 17 for JVM. Node 24 with npm for JavaScript. |
| .NET and Zig | .NET 10 SDK and Zig 0.16.0 |
| Python and Swift | uv with Python 3.12 and Swift 6.3.3 |
| [C++](cpp/README.md) | CMake 3.24 or later and a C++20 compiler |
| [Elixir](elixir/README.md) | Elixir 1.19.5, Erlang/OTP 28.3, tar and patch |
| [Needlefish](needlefish/README.md) | Zig 0.17.1, tar and patch. Set `NEEDLEFISH_ZIG` to select this compiler separately. |
| [leanp2p](leanp2p/README.md) | Lean 4.34.0 via elan, a C compiler, pkg-config, OpenSSL 3 and just |
| [Kotlin](kotlin/README.md) | JDK 21 and Gradle 8.13 |
| [asm-libp2p](asm-libp2p/README.md) | Clang on ARM64 or x86-64 macOS or Linux. The recorded run used macOS ARM64. |
| [Sidewinder](sidewinder/README.md) | Python 3, patch and stable Rust with Cargo on Unix |
| [libp2p-rs](libp2p-rs/README.md) | Stable Rust with Cargo, a C compiler, patch and either protoc or uv |
| [Blood](blood/README.md) | Blood 0.0.25, patch, Clang and ar |

The JavaScript adapter pins ChainSafe 17.0.0 to match [Lodestar's dependency range](https://github.com/ChainSafe/lodestar/blob/a18314a0b5a248c763bd0d9ad9f1ec5efa7aa88c/packages/beacon-node/package.json#L104).
npm marks this package as superseded by `@libp2p/noise`.

### EthLib tests

To reproduce the [all-library report](results/xx-all.json), install the toolchains above and run

```sh
make build-all
make check-proof
python3 -m unittest -q
python3 run.py --all --repeat 100 --jobs 8 --fixture-payloads --report report.json
```

`--all` selects 19 implementations with Swift crypto 0.3.0. Use `--peers swift-legacy` for the older dependency.
`--jobs` limits the number of concurrent connections. The report retains the same order at any concurrency.
`--fixture-payloads` adds [nine signed payloads in each role](vectors/README.md#send-signed-payloads-to-live-implementations).
The original builds return a nonzero exit status for the recorded signature incompatibilities.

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
make test PEERS="go rust blood" REPEAT=100
```

After `make build`, use `python3 run.py --vectors-only` for the fixed Go, Rust and EthLib comparisons.
Use `make transport` for the Go and Rust [transport tests](TRANSPORT.md#reproduce-the-runs). After `make build-all`, use `python3 transport.py --all --repeat 100 --jobs 10 --report transport.json` for all 19 implementations.
Run `python3 authentication.py --sessions report.json --report .cache/authentication.json` after a fresh live report to check the [identity fixtures and expected peer ID](AUTHENTICATION.md#reproduce).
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

To reproduce the [three patched adapters](results/xx-fixed.json), add the C fix in that separate checkout and run

```sh
git clone https://github.com/manel1874/c-libp2p.git c/upstream
printf '%s\n' 32de3e6c8b77c7cd223b188f9fb75548a4b00d0e > c/revision
make build PEERS="c dotnet zig"
python3 run.py --peers c dotnet zig --repeat 100 --jobs 4 --fixture-payloads --report fixed.json
```
