# Python Noise adapter

Run `make test PEERS=python REPEAT=20` at the repository root with Git and [uv](https://docs.astral.sh/uv/).
[build.sh](build.sh) uses Python 3.12 in a local virtual environment and installs the [locked dependencies](requirements.lock), including [py-libp2p](https://github.com/libp2p/py-libp2p/tree/f920d7f48398136f3a89adc95350ed2696a26e12) and noiseprotocol 0.3.1.

[peer.py](peer.py) wraps standard input and output in py-libp2p's `RawConnection`.
The [Noise transport](https://github.com/libp2p/py-libp2p/blob/f920d7f48398136f3a89adc95350ed2696a26e12/libp2p/security/noise/transport.py#L86-L135) performs the XX handshake, verifies the identity signature and handles encrypted frames.
Only the secp256k1 test identity is fixed. Each process creates a fresh X25519 Noise key.
The adapter checks the remote peer ID and each of the three plaintexts before echoing them.
The runner checks both IDs and compares EthLib's handshake hash with the recorded messages.

The Python-to-Python control uses two copies of the adapter.
The initiator runs with `--control`, signs with test identity 1 and sends each plaintext.
The responder uses identity 2 and echoes each message. Both peers check the authenticated identity and the plaintext.
