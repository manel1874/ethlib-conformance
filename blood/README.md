# Alt Research Blood Noise peer

The [adapter](peer.blood) runs the libp2p Noise XX state machine from
[eth-cl-blood at `c0f3a42`](https://github.com/alt-research/eth-cl-blood/blob/c0f3a42a1b82f51702302faf39c2d62ca20dd75e/pkg/libp2p/noise.blood#L197-L347).
The [build script](build.sh) extracts the upstream `libp2p` and `secp256k1` packages into an isolated Blood workspace.
It uses the client's [build script for libsecp256k1 v0.8.0](https://github.com/alt-research/eth-cl-blood/blob/c0f3a42a1b82f51702302faf39c2d62ca20dd75e/tools/get_secp256k1.sh).

## Reproduce the run

Install Git, tar, patch, Clang, ar and [Blood 0.0.25](https://github.com/anomalyco/blood/releases/tag/v0.0.25).
Keep the compiler's standard library next to its executable.
Use `blood` on PATH, set `BLOOD` to an absolute path or unpack the release into `blood/build/toolchain/`.
The recorded run used macOS arm64 and built only the packages needed by the adapter.

From the repository root, with the [EthLib prerequisites](../README.md#build-requirements) installed, run

```sh
make build PEERS=blood
python3 run.py --peers blood --repeat 100 --report blood/build/report.json
```

The [initial run](../results/blood.json) recorded final hashes. The [transport run](../results/transport/original.json) also recorded the first two hashes.
Fresh Noise keys change the hashes in every session.

## What the adapter checks

The runner starts `blood/blood-peer <initiator|responder> <expected-peer-id>` over local pipes.
The peer uses fixture identity 2 and fresh static and ephemeral X25519 keys.
The Blood-to-Blood control passes `--control` to the initiator, which uses fixture identity 1 and sends the three requests.
Both roles compare the authenticated peer ID with the expected ID and check the plaintexts of 6, 256 and 4,096 bytes.

With `--transport SIZE...`, the adapter checks one application payload per size on the same connection.
The adapter calls `Session.open` until it has the full payload, verifies the bytes and passes the echo to `Session.seal` in one call.
Blood splits the echo into frames of up to 65,519 plaintext bytes.

## Native transcript hashes

Blood's [`Opening.receive`](https://github.com/alt-research/eth-cl-blood/blob/c0f3a42a1b82f51702302faf39c2d62ca20dd75e/pkg/libp2p/noise.blood#L284-L306) can read a message and write the reply in one call.
The [build-only patch](handshake-hashes.patch) saves `handshake.hash` immediately after each successful `Handshake.read` and `Handshake.write`.
This captures both steps in wire order without copying any keys or changing the messages.

The adapter reads all three hashes through a read-only accessor and reports them as lowercase hexadecimal strings in the JSON array `handshake_hashes` on stderr.
It reads `handshake_hash` separately from the live state after [`Handshake.split`](https://github.com/alt-research/eth-cl-blood/blob/c0f3a42a1b82f51702302faf39c2d62ca20dd75e/pkg/libp2p/noise.blood#L166-L181), which preserves the final hash.

## Expected peer ID

Only the initiator passes an expected ID to `Opening`.
The adapter prints `EXPECTED_PEER_MISMATCH` for [`NoiseError.Stranger`](https://github.com/alt-research/eth-cl-blood/blob/c0f3a42a1b82f51702302faf39c2d62ca20dd75e/pkg/libp2p/noise.blood#L299-L301)
and propagates that error. Blood compares the ID after verifying the payload.
Both roles also check the peer ID on the returned channel.
