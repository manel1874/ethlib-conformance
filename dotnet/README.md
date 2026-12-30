# .NET Noise adapter

Run `make test PEERS=dotnet REPEAT=20` from the repository root with Git and the .NET 10 SDK.
The recorded build used SDK 10.0.405 on macOS arm64.
[build.sh](build.sh) checks out the [pinned Nethermind source](https://github.com/NethermindEth/dotnet-libp2p/tree/072d4a95a82596cf90135009120ec8f231077b45) and restores the adapter's [locked dependencies](packages.lock.json).

[Program.cs](Program.cs) calls [NoiseProtocol.DialAsync and ListenAsync](https://github.com/NethermindEth/dotnet-libp2p/blob/072d4a95a82596cf90135009120ec8f231077b45/libp2p/Libp2p.Protocols.Noise/NoiseProtocol.cs#L55-L219) over in-memory channels.
The connection context supplies the fixture identity, the expected remote peer ID and a channel for plaintext.
Nethermind signs with its [secp256k1 identity implementation](https://github.com/NethermindEth/dotnet-libp2p/blob/072d4a95a82596cf90135009120ec8f231077b45/libp2p/Libp2p.Core/Identity.cs#L273-L286) and verifies the remote identity.
The adapter forwards each complete frame unchanged, including the two-byte length prefix.

The control pairs two .NET processes. The initiator uses `--control` and fixture identity 1 to send each test message and check the echo.
The responder uses identity 2. Against EthLib, .NET uses identity 2 in both roles and echoes each message after checking its contents.
The test assumes one encrypted record per write for the 6, 256 and 4,096 byte messages.
