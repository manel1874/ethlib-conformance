# Noise XX payload and stream studies

The C reader rejected 132 valid Noise XX handshakes when EthLib changed the order of the protobuf fields.
With [c-libp2p PR #36](https://github.com/Pier-Two/c-libp2p/pull/36), all 19 implementations completed every field-order case in both roles.
All 19 integrations passed the six stream delivery tests.
In the next two studies, two implementations rejected some [unknown fields](#phase-8-unknown-protobuf-fields) and four rejected some [larger handshakes](#phase-9-handshake-sizes).

| Study | Adapter as initiator | Adapter as responder | Completed | Matching transcript hashes |
| --- | ---: | ---: | ---: | ---: |
| [Phase 6 before the C reader fix](results/studies/order.json) | 1,834/1,900 | 1,834/1,900 | 3,668/3,800 | 11,004/11,004 |
| [Phase 6 after the C reader fix](results/studies/order-fixed.json) | 1,900/1,900 | 1,900/1,900 | 3,800/3,800 | 11,400/11,400 |
| [Phase 7. Stream delivery](results/studies/delivery.json) | 1,900/1,900 | 1,900/1,900 | 3,800/3,800 | 11,400/11,400 |
| [Phase 8. Unknown fields](results/studies/forward.json) | 1,804/1,900 | 1,804/1,900 | 3,608/3,800 | 10,824/10,824 |
| [Phase 9. Handshake sizes](results/studies/sizes.json) | 1,732/1,900 | 1,732/1,900 | 3,464/3,800 | 10,392/10,392 |

Each run used 100 independent sessions per role for each implementation and [EthLib at `5217a8d`](https://github.com/ethereum/EthLib/commit/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782).
All runs included the [signing fixes for C, .NET and Zig and the unsigned length fix for Kotlin](README.md#transport-results).
Phases 8 and 9 used the same library revisions as the phase 6 rerun, including the C reader fix.
The reports record the exact revisions. The default revision files still select the original builds.

The [runner](run.py) requires the expected IDs at both ends, [four checks on EthLib's completion](AUTHENTICATION.md#from-the-lean-theorem-to-the-test) and exact plaintext echoes.
After each of the three handshake messages it compares EthLib's hash, the adapter's hash and a hash computed independently from the observed message bodies.
The report stores one copy of each agreed hash. Incomplete handshakes contribute no comparisons. Fresh ephemeral keys and different wire encodings can change hashes across sessions.

## Phase 6. Field order

The [libp2p handshake payload](https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/noise/README.md#the-libp2p-handshake-payload) uses protobuf field 1 for the identity key, 2 for the identity signature and 4 for optional extensions.
[Protobuf requires parsers to accept fields in any order](https://protobuf.dev/programming-guides/encoding/#field-order).
The sender signs a domain prefix and its static Noise key. Reordering whole fields leaves these signed bytes unchanged.

[The study runner](studies.py) uses the identity 1 side of each of the [nine signed fixtures](vectors/README.md#send-signed-payloads-to-live-implementations).
It rearranges intact encoded fields. Each fixture keeps its own key, signature and extension contents.

| Extension | Fixtures | Orders per fixture | Encodings |
| --- | ---: | --- | ---: |
| Omitted | 3 | `12`, `21` | 6 |
| Present and empty | 3 | `124`, `142`, `214`, `241`, `412`, `421` | 18 |
| Yamux | 3 | Same six orders | 18 |

Each role ran all 42 encodings twice, then 16 ordinary handshakes with fresh static keys.
For example, `yamux-empty/421` uses the Yamux extension from the first side of that fixture, followed by the signature and then the key.
The [Lean oracle](Oracle.lean) checks that the bytes belong to the proved orders, re-encodes the fields in the usual order and reproduces the original signature for its static key.
It authenticates the proposed payload locally and uses EthLib's `writeMessage` to encrypt those exact bytes.
EthLib sends the payload in message 2 as responder or message 3 as initiator. The other peer uses its ordinary sender.
The three echo sizes are 6, 256 and 4,096 bytes.

### C reader result

C had the same results as initiator and responder. The C columns show counts per role. The last column combines both roles for the other 18 implementations, whose totals stayed the same.

| Case | [C before](results/studies/c-order-before.json) | [C after](results/studies/c-order-after.json) | Other 18, both roles |
| --- | ---: | ---: | ---: |
| Ordinary handshakes | 16/16 | 16/16 | 576/576 |
| Usual fixture orders `12` and `124` | 18/18 | 18/18 | 648/648 |
| All other fixture orders | 0/66 | 66/66 | 2,376/2,376 |
| **Total** | **34/100** | **100/100** | **3,600/3,600** |

The [original C reader](https://github.com/manel1874/c-libp2p/blob/32de3e6c8b77c7cd223b188f9fb75548a4b00d0e/src/protocol/noise/protocol_noise.c#L291-L335) checks for tag `0x0a` first and `0x12` second.
For example, `142` begins with the expected key but puts the extension second. The reader rejects it even though the same fields in order `124` pass.
C returned handshake error `-2` in 132 attempts. The relay saw two messages when C initiated and three when it responded.
The [reader fix](https://github.com/manel1874/c-libp2p/commit/8b015dbc9a0cca1aeb1071d578029d7004c28f42) identifies fields by tag and keeps each field's length separate.
Both C builds use the [DER sender fix](https://github.com/manel1874/c-libp2p/commit/32de3e6c8b77c7cd223b188f9fb75548a4b00d0e).
With the [reader fix alone](results/studies/c-order-reader-only.json), EthLib rejected all 200 compact signatures. A separate diagnostic verified the same signature integers after encoding them as DER.

### What Lean proves about payloads

[PayloadOrder.lean](PayloadOrder.lean) covers one key, one signature and at most one extension, each encoded with EthLib's `payloadField`.
The encoded payload must fit in 65,535 bytes. The live handshake also has to fit its Noise framing limits.

- `encode_payload_order` places every successful normal encoding in the enumerated orders.
- `decode_payload_order` proves that every such order decodes to the original payload.
- `authenticate_payload_order` proves equal authentication results for two such orders at the same static key.
- `remote_info_order` proves that a verified signature yields the same public key, derived peer ID, signature and extensions.

The proof covers multibyte field lengths. The [live fixture parser](studies.py) accepts only the one-byte lengths present in this corpus.

## Phase 7. Stream delivery

Phase 7 used the same builds as the first phase 6 run. The C build included the [DER sender fix](https://github.com/Pier-Two/c-libp2p/pull/35) and used the original protobuf reader.
In each session the [relay](delivery.py) preserves the bytes and their order while changing where each pipe write ends.
Every session carries the full handshake and three echo rounds with 1, 257 and 4,096 plaintext bytes.
EthLib limits each record to 128 plaintext bytes, so it sends 1, 3 and 32 records respectively. The adapters each returned one record per round.

| Delivery | Change | Per role per implementation | Completed |
| --- | --- | ---: | ---: |
| Baseline | One write per frame | 16 | 608/608 |
| Prefix | Send the two length bytes in different writes | 16 | 608/608 |
| Body | Divide the body before the tag when at least two bytes are available | 16 | 608/608 |
| Tag | Deliver the final 16 bytes separately for tagged messages | 16 | 608/608 |
| Coalesced | Write up to three consecutive EthLib transport frames together within one echo round | 16 | 608/608 |
| Mixed | Alternate split points and include batches | 20 | 760/760 |

For example, a 1-byte plaintext produces a 17-byte encrypted body including the tag. The frame starts with the two length bytes `00 11`.
In the prefix test, the relay writes `00`, waits for the receiver to read it, then writes `11` and the body together.

At each split, the relay checks that the receiving process has drained the previous bytes from the pipe before sending the next fragment.
It confirmed all 78,660 split points toward the adapters and 10,336 toward EthLib.
It delivered 12,616 batches of multiple frames to the adapters in individual writes.
An unobserved split would be marked `unconfirmed`.
The measurements concern process I/O. Libraries and adapters can buffer or reassemble these bytes internally. A single pipe write can also be read in several calls.

The runner verifies that concatenating the writes recovers the original frame bytes.
It replays the actual chunks from each direction through the Lean decoder and compares every resulting body with the original, in order.
It also checks [directional record sizes and EthLib nonce counts](TRANSPORT.md#phase-5-what-the-adapters-did).
The `traces` array shares identical observations. Each session indexes its own trace.

[Streaming.lean](Streaming.lean) defines an incremental decoder for the [two-byte length prefix](https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/noise/README.md#wire-format).
`stream_partition` proves that equal byte streams give the same decoder state, including partial frames.
`feed_frame` proves that feeding one complete EthLib frame adds exactly its body at a frame boundary.
`stream_roundtrip` proves that any partition of a sequence of successfully framed bodies decodes to exactly those bodies, in order, without a remainder.
These proofs apply to the Lean definitions. The adapter results are experimental observations.

## Phase 8. Unknown protobuf fields

Can a peer still authenticate a signed handshake when a newer sender adds one field?
The [libp2p schema](https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/noise/README.md#the-libp2p-handshake-payload) defines fields 1, 2 and 4.
A [protobuf parser](https://protobuf.dev/programming-guides/encoding/#message-structure) can skip an unrecognized field by using its wire type to find the next field.

The [fixture generator](payload_cases.py) starts with the `yamux-empty` initiator payload, which has a key, a signature and a Yamux extension.
It inserts one extra field numbered 15, using four independent encodings. Each encoding represents a separate hypothetical addition to the schema.
The four positions are before the key, before the signature, before the extensions and after all known fields.
For example, the bytes `78 96 01` encode field 15 as the integer 150. None of the three known fields change.

Each adapter ran all 16 variants six times and the unmodified control four times per role. The table combines both roles.

| [Phase 8 cases](results/studies/forward.json) | C | Elixir | Other 17 |
| --- | ---: | ---: | ---: |
| Unmodified | 8/8 | 8/8 | 136/136 |
| Varint | 24/48 | 48/48 | 816/816 |
| Fixed 64-bit | 24/48 | 0/48 | 816/816 |
| Length-delimited bytes | 24/48 | 48/48 | 816/816 |
| Fixed 32-bit | 24/48 | 0/48 | 816/816 |
| **Completed** | **104/200** | **104/200** | **3,400/3,400** |

The [C reader from PR #36](https://github.com/manel1874/c-libp2p/blob/8b015dbc9a0cca1aeb1071d578029d7004c28f42/src/protocol/noise/protocol_noise.c#L304-L346) accepts known fields in any order.
It returned `-2` for every insertion before the key or before the signature. After both fields, the reader can treat additional bytes as early data.
Completion establishes the authenticated identity and the encrypted echoes. It does not show whether the library retained the extension.

The [Elixir decoder](https://github.com/timjp87/libp2p-elixir/blob/000c686d4c5654eb011449d7847bae331ceca697/lib/libp2p/protobuf.ex#L41-L59) accepts wire types 0 and 2.
It reported an unsupported wire type for every fixed-width field, regardless of position.

[UnknownFields.lean](UnknownFields.lean) proves that a non-group field with an unknown number preserves decoding and authentication when its tag and value parsers leave the following bytes intact.
The payload must contain one of each known field in the usual order, and the result must fit in 65,535 bytes.
Lean proves the parser condition for all four samples. The [oracle](Oracle.lean) checks membership in the 16 variants, reproduces the original signed payload, authenticates the variant and sends the exact bytes with EthLib's `writeMessage`.

## Phase 9. Handshake sizes

A protobuf field, the complete plaintext payload and the encrypted Noise message have different lengths.
The [payload generator](payload_cases.py) varies one target length at a time using a 112-byte signed payload from `omitted-omitted`.
It puts an experimental bytes field numbered 1025 inside `NoiseExtensions`. The [extension registry](https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/noise/README.md#noise-extensions) permits experiments above 1024.
The extension data consists of zero bytes and makes no multiplexer offer.

| Target | Lengths in bytes | Cases per role |
| --- | --- | ---: |
| Controls | Omitted, empty, 8-byte experimental extension | 3 |
| Field 4 value | 127, 128, 255, 256, 16,383, 16,384, 32,767, 32,768 | 8 |
| Signed plaintext payload | Same eight lengths | 8 |
| Encrypted message, excluding the two-byte prefix | 255, 256, 16,383, 16,384, 32,767, 32,768 | 6 |

Each role ran all 25 cases four times. Message 2 adds 96 bytes and message 3 adds 64.
With this signed fixture even the shortest messages are 208 and 176 bytes, so 127 and 128 apply only to the first two length measurements.
To produce a 256-byte message, EthLib sends a 160-byte payload as responder or a 192-byte payload as initiator.
The [oracle](Oracle.lean) checks that the normal `writeLibp2p` result matches the encrypted fixture byte for byte.

| [Phase 9 results](results/studies/sizes.json) | As initiator | As responder | Completed | Observation |
| --- | ---: | ---: | ---: | --- |
| Needlefish | 52/100 | 52/100 | 104/200 | [2,048-byte handshake message limit](https://github.com/refcell/needlefish/blob/24378a470697bc207ec3580a8be5c80a679f0fee/src/consensus/p2p/libp2p/noise.zig#L37-L42) |
| leanp2p | 52/100 | 52/100 | 104/200 | [8,192-byte payload limit](https://github.com/etheorem/leanp2p/blob/f7ea7f1969a086f0ff0e77dc05e269d08cc42043/packages/libp2p/security/Libp2p/Security/Constants.lean#L37-L40) |
| Kotlin | 52/100 | 52/100 | 104/200 | [8,192-byte payload buffer and signed message length](https://github.com/manel1874/kotlin-libp2p/blob/7be3b2cc4da1b132257a69d1e4b496a77266fcb8/libp2p-security-noise/src/main/kotlin/org/erwinkok/libp2p/security/noise/NoiseHandshaker.kt#L174-L217) |
| Zig | 76/100 | 76/100 | 152/200 | [16,384-byte limit](https://github.com/manel1874/zig-libp2p/blob/4a48f08432590e53b1e9f08736482fd95c20fb9f/src/security/noise/libp2p_noise.zig#L77-L80) on each [length-delimited field](https://github.com/manel1874/zig-libp2p/blob/4a48f08432590e53b1e9f08736482fd95c20fb9f/src/security/noise/payload.zig#L76-L85) |
| Other 15 | 1,500/1,500 | 1,500/1,500 | 3,000/3,000 | All cases completed |

All 19 passed all controls and the smaller cases. The limits above come from the tested source revisions. The schedule samples selected lengths and does not determine every cutoff experimentally.
The [wire format](https://github.com/libp2p/specs/blob/d017f46a3a526d13a6f15fcec023176b77bb0ee8/noise/README.md#wire-format) allows Noise messages up to 65,535 bytes. Smaller local limits can affect interoperability.

Kotlin reported 56 read errors below 32,768 bytes and 40 negative array lengths at or above that size.
For the 32,768-byte message it interpreted `80 00` as −32,768. The existing [Kotlin PR #13](https://github.com/erwin-kok/kotlin-libp2p/pull/13) changes the transport reader. The handshake uses a separate reader.
The [Zig adapter](zig/peer.zig) supplies 65,535-byte receive buffers for the handshake. Its former 8,192-byte buffers masked the library's field limit.

[HandshakeSizes.lean](HandshakeSizes.lean) proves the encoding and decoding round trip, the authenticated remote information given a valid signature, and the exact size of a tagged field.
The protobuf length gains a byte at 128 and 16,384. Its width stays the same at 256 and 32,768.
For successful XX writes at the corresponding step it proves the 96-byte and 64-byte overheads and the upper bound on the resulting message. The message 3 theorem assumes that the handshake cipher already has a key.

## Reproduce

Run `make check-proof` to build the Lean oracle and print the theorem dependencies.
Then run `python3 -m unittest -q test_studies` to check the archived reports, including the schedule and observed message length of every attempt.
The offline identity test asks EthLib to authenticate the 17 phase 8 cases and 25 phase 9 cases for each role. Without the oracle this test skips.
The live stream tests require POSIX pipes with `FIONREAD`. The recorded runs used macOS.
For a quick check after building the Go and Rust adapters, run all six delivery modes once per role.

```sh
python3 studies.py delivery --peers go rust --cases baseline prefix body tag coalesced mixed --report delivery-sample.json
```

### Reproduce the C comparison

Start in a fresh checkout with the [C build requirements](README.md#build-requirements). First select the DER sender from [PR #35](https://github.com/Pier-Two/c-libp2p/pull/35).

```sh
git clone --no-checkout https://github.com/manel1874/c-libp2p.git c/upstream
git -C c/upstream checkout --detach 32de3e6c8b77c7cd223b188f9fb75548a4b00d0e
git -C c/upstream rev-parse HEAD > c/revision
make build PEERS=c
python3 studies.py order --peers c --jobs 4 --report before.json
```

The first run writes its report and exits with status 1 because the reader rejects 132 sessions.
Apply the reader change from [PR #36](https://github.com/Pier-Two/c-libp2p/pull/36) to the same sender and repeat the schedule.

```sh
git -C c/upstream merge --no-ff 8b015dbc9a0cca1aeb1071d578029d7004c28f42 -m 'Combine sender and reader for local testing'
git -C c/upstream rev-parse HEAD > c/revision
git -C c/upstream rev-parse 'HEAD^{tree}'
make build PEERS=c
python3 studies.py order --peers c --jobs 4 --report after.json
```

The reports identify the local merge as `3931ff3a575031dafdae6f9223f7a11e199771fb`. A new merge can have a different commit ID.
The source tree should be `55390b8160f1a846e578217bca222c30a65450e5`.
For the reader-only control, check out `8b015dbc9a0cca1aeb1071d578029d7004c28f42` in `c/upstream`, update `c/revision`, rebuild and run the same schedule with `--report reader-only.json`.

### Reproduce the full runs

For all 19 implementations, use the [build requirements](README.md#build-requirements) and a separate checkout.
Select the [three signing fixes](README.md#reproduce-the-low-s-fixes), including the C revision at the end of those instructions.
In that same checkout, select the [Kotlin revision](kotlin/README.md#reproduce-the-kotlin-comparison) before building all adapters.

```sh
git clone --no-checkout https://github.com/manel1874/kotlin-libp2p.git kotlin/upstream
printf '%s\n' 7be3b2cc4da1b132257a69d1e4b496a77266fcb8 > kotlin/revision
make build-all
make check-proof
python3 studies.py order --all --jobs 10 --report order.json
python3 studies.py delivery --all --jobs 10 --report delivery.json
```

Run the study commands independently. Each writes its report before returning a nonzero exit status for any failed or unconfirmed session.
The initial field-order run returns nonzero because of the C results.
For the phase 6 rerun and phases 8 and 9, follow the C merge and rebuild steps above in this checkout.
Keep the same 19 builds for all three commands.

```sh
python3 studies.py order --all --jobs 10 --report order-fixed.json
python3 studies.py forward --all --jobs 10 --report forward.json
python3 studies.py sizes --all --jobs 10 --report sizes.json
```

The last two commands return status 1 when they reproduce the recorded rejections.
The reports store a digest and the expected lengths for each role and case. A case counts as completed only after authentication, three matching transcript hashes and all three echoes.
The reported lengths exclude the two-byte frame prefix.

To compare two orders on the selected C build, run

```sh
python3 studies.py order --peers c --cases omitted-omitted/12 omitted-omitted/21 --report c-order.json
```
