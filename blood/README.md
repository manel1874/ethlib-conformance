# Alt Research Blood Noise peer

The [adapter](peer.blood) runs the libp2p Noise XX state machine from
[eth-cl-blood at `c0f3a42`](https://github.com/alt-research/eth-cl-blood/blob/c0f3a42a1b82f51702302faf39c2d62ca20dd75e/pkg/libp2p/noise.blood#L197-L347).
The [build script](build.sh) extracts the upstream `libp2p` and `secp256k1` packages into an isolated Blood workspace.
It uses the client's [build script for libsecp256k1 v0.8.0](https://github.com/alt-research/eth-cl-blood/blob/c0f3a42a1b82f51702302faf39c2d62ca20dd75e/tools/get_secp256k1.sh).

## Reproduce the run

Install Git, tar, Clang, ar and [Blood 0.0.25](https://github.com/anomalyco/blood/releases/tag/v0.0.25).
Keep the compiler's standard library next to its executable.
Use `blood` on PATH, set `BLOOD` to an absolute path or unpack the release into `blood/build/toolchain/`.
The recorded run used macOS arm64 and built only the packages needed by the adapter.

From the repository root, with the [EthLib prerequisites](../README.md#build-requirements) installed, run

```sh
make build PEERS=blood
python3 run.py --peers blood --repeat 100 --report blood/build/report.json
```

Compare the output with the [recorded sessions](../results/blood.json). Fresh Noise keys change the hash in every session.

## What the adapter checks

The runner starts `blood/blood-peer <initiator|responder> <expected-peer-id>` over local pipes.
The peer uses fixture identity 2 and fresh static and ephemeral X25519 keys.
The Blood-to-Blood control passes `--control` to the initiator, which uses fixture identity 1 and sends the three requests.
Both roles compare the authenticated peer ID with the expected ID and check the plaintexts of 6, 256 and 4,096 bytes.

Blood's `Opening.receive` authenticates the remote key and calls `Handshake.split` to create the transport ciphers.
[The split preserves the final hash](https://github.com/alt-research/eth-cl-blood/blob/c0f3a42a1b82f51702302faf39c2d62ca20dd75e/pkg/libp2p/noise.blood#L166-L181).
A read-only accessor added to the build copy returns `opening.handshake.hash` after completion.
The runner compares it with EthLib's hash and a separate calculation from the three messages.
