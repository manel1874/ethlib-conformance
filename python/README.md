# Python Noise adapter

Run `make test PEERS=python REPEAT=20` at the repository root with Git and [uv](https://docs.astral.sh/uv/).
[build.sh](build.sh) uses Python 3.12 in a local virtual environment and installs the [locked dependencies](requirements.lock), including [py-libp2p](https://github.com/libp2p/py-libp2p/tree/f920d7f48398136f3a89adc95350ed2696a26e12) and noiseprotocol 0.3.1.

[peer.py](peer.py) wraps standard input and output in py-libp2p's `RawConnection`.
The [Noise transport](https://github.com/libp2p/py-libp2p/blob/f920d7f48398136f3a89adc95350ed2696a26e12/libp2p/security/noise/transport.py#L86-L135) performs the XX handshake, verifies the identity signature and handles encrypted frames.
Only the secp256k1 test identity is fixed. Each process creates a fresh X25519 Noise key.
The adapter checks the remote peer ID and echoes three plaintexts by default.
With `--transport SIZE ...`, the adapter checks each requested payload with one `SecureSession.read` and echoes it with one `write`.
py-libp2p assembles the plaintext on receipt and splits large writes into records.
The runner checks both IDs and compares EthLib's transcript hash after each message with the library and the recorded bytes.

During the handshake, a subclass of noiseprotocol's `NoiseConnection` records the hash after each successful `read_message` or `write_message`.
The first two hashes come from the symmetric state. After noiseprotocol releases that state, `get_handshake_hash()` returns the final hash.
The adapter restores py-libp2p's original connection class before exchanging transport messages.

The Python-to-Python control uses two copies of the adapter.
The initiator runs with `--control`, signs with test identity 1 and sends each plaintext.
The responder uses identity 2 and echoes each message. Both peers check the authenticated identity and the plaintext.
