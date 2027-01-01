# Kotlin Noise adapter

Run `make test PEERS=kotlin REPEAT=3` from the repository root with Git, JDK 21 and Gradle 8.13.
Set `GRADLE` to the Gradle executable if it is outside your PATH.
Both scripts use `kotlin/.jdk` when it contains a local JDK.

[build.sh](build.sh) checks out [erwin-kok/kotlin-libp2p](https://github.com/erwin-kok/kotlin-libp2p/tree/137c7ca5e42bd8a0332a7d1de5980cf55c332d05) at the commit in [revision](revision).
[Gradle](build.gradle) compiles its crypto library, Noise implementation and relevant core classes.
The [dependency lock](gradle.lockfile) includes Kotlin 2.2.20 and Signal's noise-java 0.1.1.

[Peer.kt](src/main/kotlin/Peer.kt) connects the runner's pipes to the library's [NoiseTransport](https://github.com/erwin-kok/kotlin-libp2p/blob/137c7ca5e42bd8a0332a7d1de5980cf55c332d05/libp2p-security-noise/src/main/kotlin/org/erwinkok/libp2p/security/noise/NoiseTransport.kt).
The library generates fresh Noise keys, authenticates the expected peer and handles encryption and framing.
By default, the adapter uses secp256k1 fixture identity 2 and checks three plaintexts before echoing them.
In the Kotlin-to-Kotlin control, the initiator runs with `--control`, signs with identity 1 and sends the messages.

[NoiseHandshaker](https://github.com/erwin-kok/kotlin-libp2p/blob/137c7ca5e42bd8a0332a7d1de5980cf55c332d05/libp2p-security-noise/src/main/kotlin/org/erwinkok/libp2p/security/noise/NoiseHandshaker.kt#L195-L206) returns the remote identity and two ciphers.
The build instruments a copy under `build/noiseSources` and leaves the upstream checkout unchanged.
After each successful read or write, the adapter uses reflection to call `SymmetricState.getHandshakeHash()` in the pinned noise-java library.
The public `HandshakeState` getter requires a completed handshake, so the adapter uses it after `split()` to check the final hash separately.

Each process reports its hashes and peer IDs on standard error.
The runner compares the three checkpoints with EthLib's hashes and an independent calculation from the recorded messages.

With `--transport SIZE ...`, the adapter reads each payload with `readFully` and echoes it with `writeFully`.
The Kotlin library chooses the record sizes.
When EthLib sent one record, both Kotlin roles echoed 32,751 plaintext bytes but failed to read 32,752.
The 16-byte tag brings the second ciphertext length to 32,768.
[NoiseSecureConnection](https://github.com/erwin-kok/kotlin-libp2p/blob/137c7ca5e42bd8a0332a7d1de5980cf55c332d05/libp2p-security-noise/src/main/kotlin/org/erwinkok/libp2p/security/noise/NoiseSecureConnection.kt#L39-L42) reads this length as a signed short, so `0x8000` becomes `-32768`.
The length passes the upper bound check and `decryptWithAd` throws `IllegalArgumentException`.
