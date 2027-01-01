# JVM Noise peer

From the repository root, build with `gradle -p jvm installDist`.
The adapter was tested with JDK 17 and Gradle 8.13.
The first build needs network access to the repositories in [build.gradle](build.gradle).
[gradle.lockfile](gradle.lockfile) pins jvm-libp2p 1.4.2-RELEASE and noise-java 22.1.0.

The runner invokes `jvm/jvm-peer <initiator|responder> <remote-peer-id>`.
Each session starts a JVM with fresh Noise keys and a fixed public test identity.
The adapter passes the pipe stream to [NoiseXXSecureChannel](https://github.com/libp2p/jvm-libp2p/blob/1.4.2/libp2p/src/main/kotlin/io/libp2p/security/noise/NoiseXXSecureChannel.kt#L49-L85) through Netty's EmbeddedChannel.
The library handles framing, authentication and encrypted transport.
The adapter checks the remote peer ID and echoes three payloads by default.
With `--transport SIZE ...`, it collects decrypted Netty buffers until it has the requested number of bytes.
It writes one buffer per checked payload and lets jvm-libp2p split it into records.

Netty can read a handshake message and write a reply in the same callback.
To observe both hashes, the [build](build.gradle) uses ASM 9.7.1 to copy noise-java's `HandshakeState` into the adapter jar with two extra calls.
Each successful return from `readMessage` or `writeMessage` records `SymmetricState.getHandshakeHash()` in [JvmPeer](src/main/java/JvmPeer.java).
The installed launcher loads the adapter jar first. The cached noise-java jar stays unchanged.

The JVM library sends empty fields 3 and 4 in [its handshake payload](https://github.com/libp2p/jvm-libp2p/blob/1.4.2/libp2p/src/main/proto/spipe.proto).
EthLib skips field 3 and reads field 4 as an empty extensions message.
