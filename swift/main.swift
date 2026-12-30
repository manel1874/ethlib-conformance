import Foundation
import LibP2PCore
import Logging
import NIOConcurrencyHelpers
import NIOCore
import NIOEmbedded
import PeerID

// The handler refers to this protocol name and the upstream Errors.swift extension.
// The application registration and its on-disk key store are outside this test.
enum NoiseUpgrader {
    static let key = "/noise"
}

enum AdapterError: Error {
    case usage, unexpectedEOF, identityMismatch, plaintextMismatch
}

// The same two public test identities as Oracle.lean, encoded as libp2p PrivateKey.
func fixture(_ scalar: UInt8) throws -> PeerID {
    var key = Data([0x08, 0x02, 0x12, 0x20])
    key.append(Data(repeating: 0, count: 31))
    key.append(scalar)
    return try PeerID(marshaledPrivateKey: key)
}

func exchange(_ args: [String]) throws {
    let control = args.count == 3 && args[2] == "--control" && args[0] == "initiator"
    guard (args.count == 2 || control), ["initiator", "responder"].contains(args[0]) else {
        throw AdapterError.usage
    }
    let local = try fixture(control ? 1 : 2)
    let expected = try PeerID(cid: args[1])
    let channel = EmbeddedChannel()
    try channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 0)).wait()
    defer { _ = try? channel.finish() }

    let outcome = NIOLockedValueBox<Result<Connection.SecuredResult, Error>?>(nil)
    let promise = channel.eventLoop.makePromise(of: Connection.SecuredResult.self)
    promise.futureResult.whenComplete { result in outcome.withLockedValue { $0 = result } }
    let handler = InboundNoiseHandshakeHandler(
        peerID: local,
        mode: args[0] == "initiator" ? .initiator : .listener,
        logger: Logger(label: "conformance") { _ in SwiftLogNoOpLogHandler() },
        secured: promise,
        expectedRemotePeerID: expected
    )
    try channel.pipeline.addHandler(handler).wait()

    // NIO handles both the two-byte wire framing and plaintext delivery.
    func flush() throws {
        while let buffer = try channel.readOutbound(as: ByteBuffer.self) {
            try FileHandle.standardOutput.write(contentsOf: Data(buffer.readableBytesView))
        }
    }

    func receive() throws {
        let bytes = FileHandle.standardInput.availableData
        guard !bytes.isEmpty else { throw AdapterError.unexpectedEOF }
        try channel.writeInbound(ByteBuffer(bytes: bytes))
        try flush()
    }

    try flush()
    while outcome.withLockedValue({ $0 == nil }) { try receive() }
    let secured = try promise.futureResult.wait()
    guard let remote = secured.remotePeer, remote.b58String == args[1] else {
        throw AdapterError.identityMismatch
    }

    let payloads = [Array("ethlib".utf8), Array(UInt8.min...UInt8.max),
                    Array(String(repeating: "noise-xx", count: 512).utf8)]
    for payload in payloads {
        if control {
            try channel.writeOutbound(ByteBuffer(bytes: payload))
            try flush()
        }
        var plaintext = [UInt8]()
        while plaintext.count < payload.count {
            if let part = try channel.readInbound(as: ByteBuffer.self) {
                plaintext.append(contentsOf: part.readableBytesView)
            } else {
                try receive()
            }
        }
        guard plaintext == payload else { throw AdapterError.plaintextMismatch }
        if !control {
            try channel.writeOutbound(ByteBuffer(bytes: plaintext))
            try flush()
        }
    }
    let report = ["local_peer": local.b58String, "remote_peer": remote.b58String]
    try FileHandle.standardError.write(contentsOf: JSONEncoder().encode(report))
}

do {
    try exchange(Array(CommandLine.arguments.dropFirst()))
} catch {
    FileHandle.standardError.write(Data("Swift Noise: \(error)\n".utf8))
    exit(1)
}
