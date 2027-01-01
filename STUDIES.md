# Noise XX field order and stream delivery

The C reader rejected 132 valid Noise XX handshakes when EthLib changed the order of the protobuf fields.
With [c-libp2p PR #36](https://github.com/Pier-Two/c-libp2p/pull/36), all 19 implementations completed every field-order case in both roles.
All 19 integrations passed the six stream delivery tests.

| Study | Adapter as initiator | Adapter as responder | Completed | Matching transcript hashes |
| --- | ---: | ---: | ---: | ---: |
| [Phase 6 before the C reader fix](results/studies/order.json) | 1,834/1,900 | 1,834/1,900 | 3,668/3,800 | 11,004/11,004 |
| [Phase 6 after the C reader fix](results/studies/order-fixed.json) | 1,900/1,900 | 1,900/1,900 | 3,800/3,800 | 11,400/11,400 |
| [Phase 7. Stream delivery](results/studies/delivery.json) | 1,900/1,900 | 1,900/1,900 | 3,800/3,800 | 11,400/11,400 |

Each run used 100 independent sessions per role for each implementation and [EthLib at `5217a8d`](https://github.com/ethereum/EthLib/commit/5217a8d6513cfa2f4da0a205bd1d4e9d68a01782).
All runs included the [signing fixes for C, .NET and Zig and the unsigned length fix for Kotlin](README.md#transport-results).
Only the C revision changed in the field-order rerun. The reports record the exact revisions. The default revision files still select the original builds.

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

## Reproduce

Check the archived reports with `python3 -m unittest -q test_studies`. Run `make check-proof` to build the Lean oracle and print the theorem dependencies.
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
For the full rerun, follow the merge and rebuild steps above in this checkout, then run `python3 studies.py order --all --jobs 10 --report order-fixed.json`.

To compare two orders on the selected C build, run

```sh
python3 studies.py order --peers c --cases omitted-omitted/12 omitted-omitted/21 --report c-order.json
```
