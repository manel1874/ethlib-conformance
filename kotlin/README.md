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
When EthLib sent one record, both roles of the original Kotlin build echoed 32,751 plaintext bytes but failed to read 32,752.
The 16-byte tag brings the second ciphertext length to 32,768.
[NoiseSecureConnection](https://github.com/erwin-kok/kotlin-libp2p/blob/137c7ca5e42bd8a0332a7d1de5980cf55c332d05/libp2p-security-noise/src/main/kotlin/org/erwinkok/libp2p/security/noise/NoiseSecureConnection.kt#L39-L42) reads this length as a signed short, so `0x8000` becomes `-32768`.
The length passes the upper bound check and `decryptWithAd` throws `IllegalArgumentException`.

## Reproduce the Kotlin comparison

[PR #13](https://github.com/erwin-kok/kotlin-libp2p/pull/13) reads the length as unsigned and checks it against the authentication tag size and the 65,535-byte receive buffer.
Both runs used the [same 12 payload sizes](../TRANSPORT.md#phase-5-what-the-adapters-did) and the default 65,519-byte plaintext limit.

From the repository root, build the original revision. The transport command writes a report and exits with a failure because [all 200 sessions](../results/transport/kotlin-original.json) stop at the eighth payload.

```sh
make build PEERS=kotlin
python3 transport.py --peers kotlin --repeat 100 --jobs 4 --report kotlin-original.json
```

In a separate worktree, select the [tested commit](https://github.com/manel1874/kotlin-libp2p/commit/7be3b2cc4da1b132257a69d1e4b496a77266fcb8).
Make JDK 21 and Gradle 8.13 available in that worktree as well.

```sh
git worktree add --detach ../ethlib-kotlin-fixed HEAD
cd ../ethlib-kotlin-fixed
git clone --no-checkout https://github.com/manel1874/kotlin-libp2p.git kotlin/upstream
printf '%s\n' 7be3b2cc4da1b132257a69d1e4b496a77266fcb8 > kotlin/revision
make build PEERS=kotlin
python3 transport.py --peers kotlin --repeat 100 --jobs 4 --report kotlin-fixed.json
python3 run.py --peers kotlin --repeat 100 --jobs 4 --fixture-payloads --report kotlin-handshakes.json
```

The [patched transport run](../results/transport/kotlin-fixed.json) completed 100 sessions per role, including the maximum encrypted length of 65,535 bytes.
All 600 handshake checkpoints matched. The [separate handshake run](../results/transport/kotlin-handshakes.json) passed 200 fresh sessions and 18 signed-payload cases.
