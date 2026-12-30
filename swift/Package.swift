// swift-tools-version:6.1
import PackageDescription

// The two builds compile the same upstream handlers and the same pipe adapter.
let package = Package(
    name: "NoiseConformance",
    platforms: [.macOS(.v14)],
    dependencies: [
        .package(path: "deps/swift-libp2p-core"),
        .package(path: "deps/swift-peer-id"),
        .package(url: "https://github.com/swift-libp2p/swift-noise.git", exact: "0.1.1"),
        .package(url: "https://github.com/apple/swift-crypto.git", from: "4.3.0"),
        .package(url: "https://github.com/apple/swift-nio.git", from: "2.87.0"),
        .package(url: "https://github.com/apple/swift-nio-extras.git", from: "1.25.0"),
        .package(url: "https://github.com/apple/swift-log.git", from: "1.6.0"),
        .package(url: "https://github.com/apple/swift-protobuf.git", from: "1.33.3"),
    ],
    targets: [
        .executableTarget(
            name: "SwiftPeer",
            dependencies: [
                .product(name: "LibP2PCore", package: "swift-libp2p-core"),
                .product(name: "PeerID", package: "swift-peer-id"),
                .product(name: "Noise", package: "swift-noise"),
                .product(name: "Crypto", package: "swift-crypto"),
                .product(name: "NIOCore", package: "swift-nio"),
                .product(name: "NIOEmbedded", package: "swift-nio"),
                .product(name: "NIOConcurrencyHelpers", package: "swift-nio"),
                .product(name: "NIOExtras", package: "swift-nio-extras"),
                .product(name: "Logging", package: "swift-log"),
                .product(name: "SwiftProtobuf", package: "swift-protobuf"),
            ], path: "Sources"
        )
    ]
)
