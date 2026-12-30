# Direct Noise XX sessions between libp2p implementations

[EthLib's signature checks](../README.md#why-some-net-and-zig-sessions-failed) identified high-s signatures from the original .NET and Zig signers.
These tests connect each sender directly to seven other libp2p implementations over local pipes.
The receiving library decides whether to accept the signature.

Before the fixes, the peer's verification policy mattered in both directions. All 288 observed low-s sessions passed.
Go and JVM accepted all 81 high-s signatures they received. Rust, JavaScript, Nim, Python and Swift reported a signature error in all 191 high-s sessions.
The .NET or Zig peer initiated 98 of those failed connections and responded in 93.
With the [two signing fixes](../README.md#findings-and-submissions), all 965 direct sessions passed and all 560 recorded signatures had low s.

## Read the results

| Builds | Without logging | With logging | Total | Evidence |
| --- | ---: | ---: | ---: | --- |
| Original | 314/405 | 369/560 | 683/965 | [Sessions](../results/noise-direct.csv) · [Versions](../results/noise-direct.json) |
| Patched | 405/405 | 560/560 | 965/965 | [Sessions](../results/low-s/noise-direct.csv) · [Versions](../results/low-s/noise-direct.json) |

Each cell counts completed sessions over attempts. The table below shows the original builds.
The .NET and Zig columns use unmodified binaries.
The last two come from a separate run that recorded the original signature range on the .NET or Zig side, combining both senders and roles.

| Other peer | .NET initiator | Zig initiator | Observed low-s | Observed high-s |
| --- | ---: | ---: | ---: | ---: |
| Go | 20/20 | 20/20 | 43/43 | 37/37 |
| JVM | 20/20 | 20/20 | 36/36 | 44/44 |
| Rust | 9/20 | 10/20 | 46/46 | 0/34 |
| JavaScript | 12/20 | 14/20 | 42/42 | 0/38 |
| Nim | 8/20 | 14/20 | 48/48 | 0/32 |
| Python | 12/20 | 14/20 | 36/36 | 0/44 |
| Swift with crypto 0.3.0 | 13/20 | 7/20 | 37/37 | 0/43 |

For example, in the first observed .NET-to-Rust session, .NET sent a high-s signature in message 3 and Rust reported `BadSignature`.
In their second session .NET sent a low-s signature and both peers completed all three encrypted round trips.
Go accepted a high-s signature from .NET in its own second session.
Each pairing generated fresh keys and signatures. These were separate connections.

### Accounting for the 965 sessions in each run

The [original adapters](https://github.com/manel1874/ethlib-conformance/tree/3555353f4393d79c30745c9c54647e1b221199a5) produced the following results.

- **Stock, 314/405 passed.** The first two columns cover 193/280. Four more pairings used .NET and Zig as both source and other peer, including self-tests. All 80 passed.
  Python initiated five controls against each of the nine adapters. All 35 controls against the seven peers in the table passed. Three of five passed against each of .NET and Zig. The stock run did not record signature ranges, so we cannot assign individual failures to high s from these rows.
- **Observed, 369/560 passed.** Two sources × two handshake roles × seven other peers × 20 repetitions gave 560 attempts. Each of the 191 failures includes the other peer's signature error.

The [patched run](../README.md#interoperability-between-libp2p-implementations) used the same schedule and seven peer builds.
The [comparison patch](../results/low-s/conformance.patch) applies to [the runner at `55b1387`](https://github.com/manel1874/ethlib-conformance/tree/55b1387390b12472ca80865ddc1ce414851a1dd4).
It selects the patched library commits and updates the logging code to read `s` from the DER bytes each signer returns.

`source` identifies the peer using public test identity 1. It sends the application test messages even when it responds to the handshake.
`other` uses public test identity 2. Both identities use secp256k1. Never use these keys outside tests.
In the observed run, the other peer verifies the source's identity signature in message 2 for a responding source and message 3 for an initiating source.
The two processes exchange framed `Noise_XX_25519_ChaChaPoly_SHA256` messages over pipes.
A pass requires both processes to succeed, each to report the expected local and remote peer IDs, and the three plaintexts of 6, 256 and 4,096 bytes to survive encrypted round trips.

The [build script](build.py) checks out the pinned .NET and Zig revisions in temporary directories.
The [observation patch](observe.patch) enables the control role for responders and records a single boolean on standard error during signing.
.NET reads the second integer from its generated DER signature. Zig reads the same integer from the signature it just encoded.
Both send the original bytes. The other seven peers use their stock builds, including the [Swift crypto dependency override](../swift/README.md#what-the-adapter-builds).

The CSV records `source_signature_s` as `low`, `high` or `unobserved`. Only the observed run collects `other_signature_error`.
The runner copies a known error label only when the other process exits unsuccessfully and reports that error.
An empty error label alone cannot establish success. `status` and `completed_all_echoes` record the outcome.
The CSV omits local paths and stack traces. The JSON file records the Noise suite, repository revision, dependency pins and start time for each phase.

## Reproduce the experiment

From the repository root, summarize and check both archived runs with Python 3.11 or later. These steps require no peer builds.

```sh
make direct-summary
python3 -m unittest -v test_direct
```

For a live comparison, install the [adapter toolchains](../README.md#run-locally). This experiment needs neither Lean nor the C adapter.
The commands below use the original revisions by default.
To test the fixes, first follow the [patched checkout instructions](../README.md#reproduce-the-low-s-fixes) through the two `git clone` commands.
For a smaller comparison with Go and Rust, use Git, Make, Python, the .NET 10 SDK, Zig 0.16.0, Go and Cargo.

```sh
make build-observers build-go build-rust
python3 direct.py --phase observed --others go rust --repeat 3
```

For the complete experiment, add the JavaScript, Nim, JVM, Python and Swift toolchains.
The recorded builds ran on macOS arm64. The first build needs network access.

```sh
make build-direct
python3 direct.py
```

[The runner](../direct.py) defaults to both phases, 20 repetitions and five concurrent sessions.
Python initiates up to five stock controls per other peer. Setting `--others` restricts both phases to the peers listed.
Use `--phase stock` to run only the unmodified adapters or `--jobs 1` to run sequentially.
New reports go to `.cache/direct-report/` unless you select another directory with `--output`.

The live command writes its report before returning 1 if any connection failed. Failures are expected for the original revisions.
It returns 2 for runner errors such as a timeout, a missing observation or unexpected peer IDs, and 0 if all sessions passed.
To inspect the latest local results, run `python3 direct.py --summarize .cache/direct-report/noise-direct.csv`.
Fresh keys change the distribution of low-s and high-s signatures. Compare the outcomes by signature range. The exact counts will vary.

## What does libp2p require?

Two different rules apply to the ECDSA signature integers `(r, s)`.
DER specifies how to encode the two integers. The low-s rule restricts the value of `s` to at most half the secp256k1 group order.
A signature can use canonical DER and still have high s.

1. [Noise](https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/noise/README.md#L236-L248) delegates signature production to the peer ID signing rules. It requires the receiver to verify the signature over the prescribed prefix and Noise static public key and to close the connection on an invalid signature.
2. The [secp256k1 signing rules](https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/peer-ids/peer-ids.md#L168-L176) specify SHA-256 and refer to BIP 62 for both the signing algorithm and the encoding.
3. [BIP 62](https://github.com/bitcoin/bips/blob/24e96e870fffaa257b465ce1f0370c14aac588e8/bip-0062.mediawiki#L49-L53) separates strict DER (rule 1) from low s (rule 5). It is a [closed Bitcoin proposal](https://github.com/bitcoin/bips/blob/24e96e870fffaa257b465ce1f0370c14aac588e8/bip-0062.mediawiki#L1-L13). The relevant question is which rules libp2p incorporates.

**Sending.** The reference to BIP 62 in the signing instructions supports producing low-s DER signatures.
The original [.NET](https://github.com/NethermindEth/dotnet-libp2p/blob/072d4a95a82596cf90135009120ec8f231077b45/libp2p/Libp2p.Core/Identity.cs#L273-L286) and [Zig](https://github.com/blockblaz/zig-libp2p/blob/c19d0c5a2e4f6636e029fa988d46fb39da75d67d/src/security/noise/identity.zig#L78-L87) signing paths emitted both ranges.
The patched signers emitted low-s DER and interoperated with all seven verifiers in these tests.

**Receiving.** The cited libp2p text does not explicitly say whether an otherwise valid high-s signature counts as invalid.
A verifier that treats rule 5 as part of validity rejects it, as EthLib and five peers did.
A verifier that treats low s as a signing requirement can accept it after ECDSA verification.
[Go](https://github.com/libp2p/go-libp2p/blob/v0.55.0/core/crypto/secp256k1.go#L75-L126) uses a [serializer that normalizes s](https://github.com/decred/dcrd/blob/76c0dc4f362b89331ff3bd46a3527f904181b8e0/dcrec/secp256k1/ecdsa/signature.go#L78-L105).
[JVM](https://github.com/libp2p/jvm-libp2p/blob/f5705e9f82d05d6f2ab084ef228472d1f2a29c84/libp2p/src/main/kotlin/io/libp2p/crypto/keys/Secp256k1.kt#L57-L118) normalizes s when signing. Both accepted high-s signatures in these tests.
We recommend that the specification state separately what signers must emit and whether verifiers must reject high s.
The evidence alone does not establish a conformance violation by Go or JVM.

**Scope.** These are handshake failures with secp256k1 identity signatures. The Ed25519 identity path and the X25519 key exchange are separate.
The tests establish neither an authentication bypass nor a deployment-wide failure rate.
Full nodes may reuse keys or signatures. The experiment covers the selected library APIs and encrypted transport over pipes, without discovery, stream multiplexer negotiation or live network connections.
The [EthLib proof](../README.md#proof-boundary) concerns the Lean model. These measurements provide independent interoperability evidence.
