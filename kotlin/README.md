# Kotlin Noise adapter

Run `make test PEERS=kotlin REPEAT=3` from the repository root with Git, JDK 21 and Gradle 8.13.
Set `GRADLE` to the Gradle executable if it is outside your PATH.
Both scripts use `kotlin/.jdk` when it contains a local JDK.

[build.sh](build.sh) checks out [erwin-kok/kotlin-libp2p](https://github.com/erwin-kok/kotlin-libp2p/tree/137c7ca5e42bd8a0332a7d1de5980cf55c332d05) at the commit in [revision](revision).
[Gradle](build.gradle) compiles its crypto library, Noise implementation and relevant core classes.
The [dependency lock](gradle.lockfile) includes Kotlin 2.2.20 and Signal's noise-java 0.1.1.

[Peer.kt](src/main/kotlin/Peer.kt) connects the runner's pipes to the library's [NoiseTransport](https://github.com/erwin-kok/kotlin-libp2p/blob/137c7ca5e42bd8a0332a7d1de5980cf55c332d05/libp2p-security-noise/src/main/kotlin/org/erwinkok/libp2p/security/noise/NoiseTransport.kt).
The library generates fresh Noise keys, authenticates the expected peer and handles encryption and framing.
The adapter uses secp256k1 fixture identity 2 and checks the three plaintexts before echoing them.
In the Kotlin-to-Kotlin control, the initiator runs with `--control`, signs with identity 1 and sends the messages.

[NoiseHandshaker](https://github.com/erwin-kok/kotlin-libp2p/blob/137c7ca5e42bd8a0332a7d1de5980cf55c332d05/libp2p-security-noise/src/main/kotlin/org/erwinkok/libp2p/security/noise/NoiseHandshaker.kt#L195-L206) returns the remote identity and two ciphers.
To expose the final transcript hash, the build adds one line to a copy under `build/noiseSources` immediately after `handshakeState.split()`.

```kotlin
Transcript.hash = handshakeState.handshakeHash.copyOf()
```

Each process reports that hash with its peer IDs on standard error.
The runner compares it with EthLib's hash and the hash computed from the three recorded messages.
The upstream checkout stays unchanged.
