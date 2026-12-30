# Sidewinder Noise adapter

Run `make test PEERS=sidewinder REPEAT=20` with Git, Python 3 and stable Rust with Cargo on a Unix system with `/dev/urandom`.

[build.sh](build.sh) checks out the [Sidewinder commit](https://github.com/BrianBland/sidewinder/tree/af75be70b762a8e898c14e83619f55d9f6e4d547) in [revision](revision).
Sidewinder's [Rust build tool](https://github.com/BrianBland/sidewinder/blob/af75be70b762a8e898c14e83619f55d9f6e4d547/tools/rustc_check.py) generates a local Cargo workspace from its Rattle sources and runs the upstream Noise tests in release mode.
The build script adds [peer.rs](peer.rs) as a binary target in the generated Noise manifest.
The upstream checkout stays unchanged.
The build uses rustc and does not run the Rattle verifier.

The adapter follows [Sidewinder's connection code](https://github.com/BrianBland/sidewinder/blob/af75be70b762a8e898c14e83619f55d9f6e4d547/crates/clnet/src/connection.rt#L380-L465) after protocol selection.
It supplies fresh X25519 static and ephemeral secrets to the [XX handshake](https://github.com/BrianBland/sidewinder/blob/af75be70b762a8e898c14e83619f55d9f6e4d547/crates/noise/src/lib.rt#L218-L385).
Sidewinder [signs and verifies the secp256k1 identity payloads](https://github.com/BrianBland/sidewinder/blob/af75be70b762a8e898c14e83619f55d9f6e4d547/crates/noise/src/identity.rt#L8-L75).
The adapter checks the authenticated peer ID, reports the native handshake hash and uses Sidewinder's encrypted transport for all three messages.

Against EthLib the adapter uses public test identity 2 in either role and echoes each message after checking its plaintext.
For the Sidewinder control the initiator runs with `--control`, uses test identity 1 and checks the echoes from the responder using identity 2.
