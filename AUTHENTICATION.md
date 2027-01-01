# What does a successful Noise XX handshake authenticate?

All 19 integrations rejected a different expected peer ID in both roles.
The library reported **17** of the 38 rejections. Our adapter reported **21**.
A caller using an API that returns an authenticated identity should compare it with the intended peer before using the connection.

These results describe the tested entry points. A different layer of a full libp2p stack may enforce its own connection policy.

## From the Lean theorem to the test

The [libp2p handshake payload rules](https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/noise/README.md#the-libp2p-handshake-payload)
require signature validation against the received Noise static key.
[EthLib’s `complete_authenticates`](https://github.com/ethereum/EthLib/blob/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782/EthLib/Networking/Proofs/Noise.lean#L18-L27)
states what follows when `complete` succeeds.
[Authentication.lean](Authentication.lean) proves that this theorem implies all four results in the oracle's executable `observe` function.

| Field in `ethlib_checks` | What EthLib checks on the peer’s messages |
| --- | --- |
| `stepThree` | The state reached XX step 3. |
| `staticBound` | Replaying the saved read yields the same remote static key as both the final state and the completion result. |
| `signatureVerified` | The received identity key verifies the signature on the domain prefix and that static key. |
| `peerIdDerived` | The reported peer ID equals the ID derived from that identity key. |

The [oracle](Oracle.lean) reports these four checks for each completed session.
In the current runner, [`authenticatedTransport`](Transport.lean) first calls EthLib's `complete` and compares its result with the expected peer ID. The oracle then evaluates `observe` on the returned channel.
The [runner](run.py) requires all four values to be true and checks the IDs returned by both sides, the three transcript hashes and three encrypted echoes.
These observations concern **EthLib receiving the library's messages**. The theorem does not prove which internal checks the other library executed.

Two additional proofs describe errors. If the handshake step differs from 3, `complete` returns `wrongPhase`.
If the payload decodes and EthLib's signature check returns false, `authenticatePayload` returns `identity`.
The nine [signed vectors](vectors/README.md) check both endpoints at steps 0, 1 and 2, then require completion at step 3.

## Identity fixtures

Each of the nine fixtures provides two signed statements, one per identity.
For each statement the [Lean](Oracle.lean), [Go](go/auth_vector.go) and [Rust](rust/src/vector/auth.rs) backends check three associations offline.

| Identity public key | Noise static public key | Expected verification | Observed |
| --- | --- | --- | ---: |
| Signing identity | Signed static key | True | 54/54 |
| Signing identity | Other fixture endpoint's static key | False | 54/54 |
| Other fixture endpoint's identity | Signed static key | False | 54/54 |

All 54 derived peer IDs matched the fixtures. Lean also checked that the intact payload authenticated under the original static key and returned the specific identity error under the other key.
The Go and Rust checks exercise their identity APIs. They do not measure transport behaviour on invalid signatures.
The other 17 adapters report `unsupported` for this offline mode. They all participated in the live comparison.

## Expected peer ID

Suppose the caller asks for peer 3 and the handshake authenticates peer 1.
The signature can be valid while the caller has reached a different identity.
In the local test, EthLib signs as peer 1 and the external peer signs as peer 2.
Only the caller’s expected ID changes to the third public test identity. Both sides use their normal Noise messages and fresh keys.

The [Go adapter](go/main.go) passes the expectation to the secure transport, which reports a peer ID mismatch.
The [Rust adapter](rust/src/main.rs) receives the authenticated identity from the upgrade and compares it before exchanging application messages.
Both integrations refuse the connection for the intended purpose.

| Tested adapters | Expected ID supplied to library | Initiator rejection | Responder rejection |
| --- | --- | --- | --- |
| [Go](go/main.go), [Nim](nim/peer.nim), [JavaScript](js/js-peer), [Kotlin](kotlin/src/main/kotlin/Peer.kt), [.NET](dotnet/Program.cs), [Zig](zig/peer.zig) | Both roles | Library | Library |
| [JVM](jvm/src/main/java/JvmPeer.java), [Swift](swift/main.swift) | Both roles | Library | Adapter |
| [C++](cpp/peer.cpp), [Python](python/peer.py), [Blood](blood/peer.blood) | Initiator | Library | Adapter |
| [Rust](rust/src/main.rs), [C](c/peer.c), [Elixir](elixir/peer.ex), [Needlefish](needlefish/peer.zig), [leanp2p](leanp2p/Peer.lean), [asm-libp2p](asm-libp2p/peer.c), [Sidewinder](sidewinder/peer.rs), [libp2p-rs](libp2p-rs/src/main.rs) | Neither role | Adapter | Adapter |

The table uses the patched C, .NET and Zig builds and Swift crypto 0.3.0.
An adapter rejection means the adapter made the observed comparison. It does not imply a specification violation.
A library may check the expected ID before verifying a signature. An ID rejection alone says nothing about whether signature verification ran.

[authentication.py](authentication.py) requires a specific diagnostic from the pinned implementation or adapter.
Timeouts, generic failures and ambiguous diagnostics are inconclusive. The C++ and Blood observers identify the native comparison explicitly.
The [regression tests](test_authentication.py) check these distinctions and the link from each summary to its source report.

## Recorded runs

The [original report](results/authentication/original.json) and [fixed report](results/authentication/fixed.json) cover a separate sample from the earlier [transcript study](README.md#handshake-transcripts).
Each build ran 100 ordinary sessions per role.
The expected-ID test ran once per role with a full set of successful matching-ID sessions.

| Matching-ID sessions | Successful | EthLib identity rejections | Other failures |
| --- | ---: | ---: | ---: |
| [Original 19 builds](results/authentication/original-sessions.json) | 3,407/3,800 | 393 | 0 |
| [Patched C, .NET and Zig](results/authentication/fixed-sessions.json) | 600/600 | 0 | 0 |

All 4,007 successful sessions recorded the four checks.
The original C build sent 200 compact signatures. EthLib rejected 107 high-s signatures from .NET and 86 from Zig.
The policy comparison marks these six original build and role combinations as `blocked` so an unrelated signature rejection cannot count as a successful expected-ID test.
The fixed builds supplied the six replacement observations. Fresh keys change the distribution of signature lengths and high-s values.

## Reproduce

Install the [toolchains](README.md#build-requirements). Start with Go and Rust.

```sh
make build check-proof
python3 -m unittest -q
python3 run.py --peers go rust --repeat 1 --report report.json
python3 authentication.py --sessions report.json --report .cache/authentication.json
```

For the original 19 builds, run the following commands separately.
The original signatures cause the first comparison to return a nonzero status after writing its report.
The second command also returns a nonzero status because six comparisons are blocked.

```sh
make build-all
python3 run.py --all --repeat 100 --jobs 8 --report report.json
python3 authentication.py --sessions report.json --report .cache/authentication.json
```

In a [separate checkout with all three fixes](README.md#reproduce-the-low-s-fixes), run

```sh
python3 run.py --peers c dotnet zig --repeat 100 --jobs 4 --report fixed.json
python3 authentication.py --sessions fixed.json --report .cache/fixed-authentication.json
```

Keep each session report with the same adapter builds. The second command reads those results and starts new local processes for the identity and policy checks.
