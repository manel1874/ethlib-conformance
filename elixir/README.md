# Elixir Noise adapter

Run `make test PEERS=elixir REPEAT=3` from the repository root with Git, Elixir and Erlang/OTP.
The tested versions are Elixir 1.19.5 and OTP 28.3.
The scripts look for local binaries under `elixir/.toolchain/elixir/bin` and `elixir/.toolchain/otp/bin` before using the system PATH.
[build.sh](build.sh) checks out [libp2p-elixir 0.9.9](https://github.com/timjp87/libp2p-elixir/tree/000c686d4c5654eb011449d7847bae331ceca697) at the commit in [revision](revision) and compiles it with `elixirc`.

[peer.ex](peer.ex) drives [Libp2p.Noise](https://github.com/timjp87/libp2p-elixir/blob/000c686d4c5654eb011449d7847bae331ceca697/lib/libp2p/noise.ex) over binary pipes.
The library generates fresh X25519 keys, signs and verifies the handshake payloads, and encrypts and decrypts transport messages.
The peer uses secp256k1 fixture identity 2 and checks the authenticated remote ID before echoing the three test messages.
It reports the library's final handshake hash from `state.h` for comparison with EthLib and the recorded messages.

This revision [advertises Yamux](https://github.com/timjp87/libp2p-elixir/blob/000c686d4c5654eb011449d7847bae331ceca697/lib/libp2p/noise.ex#L526-L533) in the Noise payload.
The encoded extension occupies 14 bytes, including the field tag and length.
The test exercises the Noise exchange without starting a Yamux session.

In the Elixir-to-Elixir control, the initiator runs with `--control`, signs with fixture identity 1 and sends the three messages.
The responder uses identity 2 and echoes them. Both peers verify the plaintexts and report their own handshake hashes.
