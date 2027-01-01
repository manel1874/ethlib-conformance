# Authenticated Noise XX transport

Among the original builds, only Kotlin failed to read a valid transport record after authentication.
It echoed 32,751 plaintext bytes but closed the connection at 32,752 in both handshake roles.
With [Kotlin PR #13](https://github.com/erwin-kok/kotlin-libp2p/pull/13), all 200 sessions completed at the same record limit.

## Where Kotlin diverges

The [libp2p wire format](https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/noise/README.md#wire-format) puts an unsigned two-byte big-endian length before each [Noise message](https://noiseprotocol.org/noise.html#message-format).
The length counts the encrypted body, including a 16-byte authentication tag. It excludes the prefix itself.
A record can therefore carry up to 65,519 plaintext bytes.

| Plaintext bytes | Encrypted body | Prefix | Kotlin as initiator | Kotlin as responder |
| ---: | ---: | --- | --- | --- |
| [32,751](results/transport/kotlin-32751.json) | 32,767 | `7f ff` | Pass | Pass |
| [32,752](results/transport/kotlin-32752.json) | 32,768 | `80 00` | Closed | Closed |
| [65,519](results/transport/kotlin-65519.json) | 65,535 | `ff ff` | Closed | Closed |

Each row used a fresh connection per role and a single record from EthLib.
The pinned [Kotlin reader](https://github.com/erwin-kok/kotlin-libp2p/blob/137c7ca5e42bd8a0332a7d1de5980cf55c332d05/libp2p-security-noise/src/main/kotlin/org/erwinkok/libp2p/security/noise/NoiseSecureConnection.kt#L37-L43) calls `readShort().toInt()`.
It interprets `80 00` as −32,768. That value passes the upper bound check and the input loop fails.
The check also compares the encrypted length against a plaintext limit.
The [patched reader](https://github.com/manel1874/kotlin-libp2p/commit/7be3b2cc4da1b132257a69d1e4b496a77266fcb8) converts the length with `readShort().toUShort().toInt()`.
It accepts lengths from the receiver's tag size through the full 65,535-byte buffer.

The [dedicated comparison](kotlin/README.md#reproduce-the-kotlin-comparison) kept EthLib, the two peer identities, the 12 application sizes and the 65,519-byte plaintext limit fixed.

| Kotlin revision | As initiator | As responder | Total completed |
| --- | ---: | ---: | ---: |
| [Original `137c7ca`](results/transport/kotlin-original.json) | 0/100 | 0/100 | 0/200 |
| [Patched `7be3b2c`](results/transport/kotlin-fixed.json) | 100/100 | 100/100 | 200/200 |

Every patched session received encrypted records of both 32,768 and 65,535 bytes.
Kotlin's three handshake hashes matched EthLib and the wire in each session.
The [additional handshake tests](results/transport/kotlin-handshakes.json) passed all 200 fresh sessions and 18 signed-payload cases.

In the [smaller-record control](results/transport/kotlin-split.json), EthLib sent 32,752 bytes as 32,751 plus one.
All 12 application sizes passed in both roles without changing Kotlin.
These observations establish an interoperability issue on the tested revision. They provide no evidence of a failure of signature verification or of plaintext disclosure.

## Phase 4. What Lean proves

[Transport.lean](Transport.lean) adds `authenticatedTransport` to the conformance project.
It calls EthLib’s [libp2p completion function](https://github.com/ethereum/EthLib/blob/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782/EthLib/Networking/Noise/Identity.lean), checks the expected peer ID and obtains both [transport ciphers](https://github.com/ethereum/EthLib/blob/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782/EthLib/Networking/Noise.lean#L243-L247) from that same state.
The [oracle](Oracle.lean) now uses the wrapper in ordinary live sessions, signed vectors and transport tests.

| Theorems | Guarantee |
| --- | --- |
| `incomplete_transport`, `unexpected_peer`, `expected_peer_starts_transport` | A step other than three fails. After successful completion, a different expected ID fails and the correct one yields a channel. |
| `channel_result`, `authenticated_transport_sound` | The peer ID derives from the public key that verifies the signature on the stored remote static key. Both ciphers start keyed at nonce zero. |
| `complementary_directions` | If two successful endpoints have opposite roles and equal final chaining keys, each send cipher equals the other receive cipher. The proof assumes equality of the chaining keys. |
| `encrypt_keyed_step`, `decrypt_keyed_step` | A successful keyed operation preserves its key, starts below the reserved nonce, advances by one and satisfies the input size bounds. |
| `frame_size`, `frame_roundtrip` | Framing adds exactly two bytes. Every body of at most 65,535 bytes survives framing and unframing, including lengths above 32,767. |

The [signed vector tests](vectors/README.md) also try the wrapper before each handshake message and with a different expected ID after completion.
They compare the directional keys in memory and use the returned ciphers for the signed fixtures.
`make check-proof` builds the Lean definitions and [prints the axioms](Check.lean). These proofs apply to the pinned reference and wrapper.
The library results below are observations of their selected APIs over local pipes.

## Phase 5. What the adapters did

Each build ran 100 fresh connections as initiator and 100 as responder.
Each connection used the same 12 application sizes in this order.

```text
1 255 256 257 4096 16384 32751 32752 65518 65519 65520 131039
```

For size `n`, byte `i` is `(i + n) % 251`, starting at index zero.
EthLib sends a complete application payload. The adapter checks every byte before echoing it and EthLib checks the recovered bytes.
The peers keep their transport state across all 12 round trips.
EthLib splits 65,520 bytes into 65,519 plus one and 131,039 into two full records plus one byte.

The [runner](transport.py) checks the expected identities and all three [transcript hashes](README.md#per-message-hashes) against both endpoints and the wire.
It records the length of every encrypted body, removes the tag length per record and checks the total for each round.
It checks each of EthLib’s cumulative nonce counts against the records in that direction.
It does not inspect the external library’s internal counter. Different record sizes are allowed.

| Build and EthLib plaintext limit | All 12 as initiator | All 12 as responder | Identity rejected | Transport failed |
| --- | ---: | ---: | ---: | ---: |
| 15 other original builds, 65,519 | 1,500/1,500 | 1,500/1,500 | 0 | 0 |
| C original, 65,519 | 0/100 | 0/100 | 200 | 0 |
| .NET original, 65,519 | 46/100 | 44/100 | 110 | 0 |
| Zig original, 65,519 | 55/100 | 57/100 | 88 | 0 |
| Kotlin original, 65,519 | 0/100 | 0/100 | 0 | 200 |
| **Original total** | **1,601/1,900** | **1,601/1,900** | **398** | **200** |
| C, .NET and Zig with signing fixes, 65,519 | 300/300 | 300/300 | 0 | 0 |
| Kotlin with unsigned lengths, 65,519 | 100/100 | 100/100 | 0 | 0 |
| **Combined total with four fixes** | **1,900/1,900** | **1,900/1,900** | **0** | **0** |
| Kotlin control, 32,751 | 100/100 | 100/100 | 0 | 0 |

The [original builds](results/transport/original.json) completed 3,202 of 3,800 attempts. EthLib rejected 200 compact C signatures and 198 high-s signatures from .NET and Zig before transport.
The original Kotlin build stopped at the eighth payload in all 200 sessions.
The combined total uses 3,000 sessions from the 15 unchanged builds, [600 with the signing fixes](results/transport/fixed.json) and [200 with the Kotlin fix](results/transport/kotlin-fixed.json).
All 3,800 completed. The separate Kotlin baseline and smaller-record control are excluded.

A failed session only records the available frame lengths and error.
A successful session stores the three common hashes and an index into `traces`, which holds the lengths and nonce counts.
`sent` and `received` use EthLib’s perspective.

### How the echoes were split

EthLib sent 15 records per completed session at the default limit. The echo sizes below are observations from the 12 test payloads.
A smaller outgoing record can still carry the same application data across more writes.

| Implementations | Who split the echo | Largest plaintext per record observed | Records per session |
| --- | --- | ---: | ---: |
| Go, C++, JVM, JavaScript, Python, Swift, leanp2p, Sidewinder, Blood, .NET | Library | 65,519 | 15 |
| Rust, libp2p-rs | Library | 64,511 | 17 |
| Nim | Library | 65,487 | 17 |
| C, Elixir, Needlefish, asm-libp2p, Zig | Adapter using a single-record API | 65,519 | 15 |
| Kotlin with unsigned lengths and original Kotlin in the smaller-record control | Library | 8,192 | 55 |

For example, Rust received a single 65,519-byte plaintext and echoed it as 64,511 plus 1,008 bytes.
EthLib advanced its send nonce once and its receive nonce twice for that round.
The Kotlin control used 23 outgoing EthLib records for the same 12 payloads.
For the five adapters that split writes themselves, the test establishes interoperability at the record API. It does not test a single large write to a native stream.

## Reproduce the runs

Follow the [toolchain instructions](README.md#build-requirements). For Go and Rust alone, run `make transport`.
Use the [Kotlin comparison instructions](kotlin/README.md#reproduce-the-kotlin-comparison) to run both revisions at the default limit.
For the complete original matrix, run these commands independently.
The runner writes the report and returns a nonzero status if any attempt fails or stops during authentication.

```sh
make build-all
make check-proof
python3 -m unittest -q
python3 transport.py --all --repeat 100 --jobs 10 --report original.json
python3 transport.py --peers kotlin --frame-limit 32751 --repeat 100 --jobs 2 --report kotlin-split.json
python3 transport.py --peers kotlin --sizes 32751 --jobs 2 --report kotlin-32751.json
python3 transport.py --peers kotlin --sizes 32752 --jobs 2 --report kotlin-32752.json
python3 transport.py --peers kotlin --sizes 65519 --jobs 2 --report kotlin-65519.json
```

In a separate checkout with [the three signing fixes](README.md#reproduce-the-low-s-fixes), run the same transport suite.

```sh
python3 transport.py --peers c dotnet zig --repeat 100 --jobs 3 --report fixed.json
```

`--frame-limit` sets the number of plaintext bytes EthLib puts into a single record. It leaves the adapter’s own write sizes unchanged.
`--sizes` accepts application payloads from 1 through 131,039 bytes for this test.
Before starting, the runner checks the Lean frame encoder and decoder locally, including an empty body and a full body.
It checks that the reference rejects an oversized body and an oversized single-record plaintext locally.
