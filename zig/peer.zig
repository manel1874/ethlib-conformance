const std = @import("std");
const PeerId = @import("peer_id").PeerId;
const keypair = @import("upstream/src/keypair.zig");
const noise = @import("upstream/src/security/noise/libp2p_noise.zig");

const max_record = 65535 - 16;
const max_payload = 2 * max_record + 1;

fn transport(
    channel: *noise.SecureChannel,
    reader: *std.Io.Reader,
    writer: *std.Io.Writer,
    sizes: []const usize,
) !void {
    var ciphertext: [65535]u8 = undefined;
    var payload: [max_payload]u8 = undefined;
    for (sizes) |size| {
        var offset: usize = 0;
        while (offset < size) {
            const part = try channel.readTransport(reader, &ciphertext, payload[offset..size]);
            if (part.len == 0) return error.EmptyRecord;
            offset += part.len;
        }
        for (payload[0..size], 0..) |byte, i| {
            if (byte != (i + size) % 251) return error.PlaintextMismatch;
        }
        // SecureChannel writes exactly one Noise record per call.
        var records = std.mem.window(u8, payload[0..size], max_record, max_record);
        while (records.next()) |record| try channel.writeTransport(writer, record, &ciphertext);
    }
}

fn exchange(
    channel: *noise.SecureChannel,
    reader: *std.Io.Reader,
    writer: *std.Io.Writer,
    control: bool,
) !void {
    var octets: [256]u8 = undefined;
    for (&octets, 0..) |*byte, i| byte.* = @intCast(i);
    const messages = [_][]const u8{ "ethlib", &octets, "noise-xx" ** 512 };
    var ciphertext: [4096 + 16]u8 = undefined;
    var plaintext: [4096]u8 = undefined;
    for (messages) |expected| {
        if (control) try channel.writeTransport(writer, expected, &ciphertext);
        const got = try channel.readTransport(reader, &ciphertext, &plaintext);
        if (!std.mem.eql(u8, got, expected)) return error.PlaintextMismatch;
        if (!control) try channel.writeTransport(writer, got, &ciphertext);
    }
}

pub fn main(init: std.process.Init) void {
    run(init) catch |err| {
        std.debug.print("zig-peer: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
}

fn run(init: std.process.Init) !void {
    const allocator = init.arena.allocator();
    const args = try init.minimal.args.toSlice(allocator);
    const control = args.len == 4 and std.mem.eql(u8, args[3], "--control");
    const custom = args.len > 4 and std.mem.eql(u8, args[3], "--transport");
    if (args.len != 3 and !control and !custom) return error.ExpectedRoleAndPeerId;
    const handshake: *const @TypeOf(noise.handshakeInitiator) = if (std.mem.eql(u8, args[1], "initiator"))
        noise.handshakeInitiator
    else if (!control and std.mem.eql(u8, args[1], "responder"))
        noise.handshakeResponder
    else
        return error.InvalidRole;
    const expected = try PeerId.fromBase58(allocator, args[2]);

    // Only the Zig-to-Zig control initiator takes EthLib’s public test identity.
    const Secp = std.crypto.sign.ecdsa.EcdsaSecp256k1Sha256;
    var bytes = [_]u8{0} ** 32;
    bytes[31] = if (control) 1 else 2;
    const secret = try Secp.SecretKey.fromBytes(bytes);
    const host = keypair.KeyPair{ .secp256k1 = try Secp.KeyPair.fromSecretKey(secret) };
    const local = try keypair.peerIdFromKeyPair(allocator, host);
    const static = std.crypto.dh.X25519.KeyPair.generate(init.io);

    const sizes = try allocator.alloc(usize, if (custom) args.len - 4 else 0);
    for (sizes, 0..) |*size, i| {
        const arg = args[4 + i];
        for (arg) |c| if (!std.ascii.isDigit(c)) return error.InvalidSize;
        size.* = try std.fmt.parseUnsigned(usize, arg, 10);
        if (size.* == 0 or size.* > max_payload) return error.InvalidSize;
    }

    var input_buf: [8192]u8 = undefined;
    var output_buf: [8192]u8 = undefined;
    var input = std.Io.File.stdin().readerStreaming(init.io, &input_buf);
    var output = std.Io.File.stdout().writerStreaming(init.io, &output_buf);
    // The caller supplies both receive buffers for the handshake.
    var scratch: [std.math.maxInt(u16)]u8 = undefined;
    var payload: [std.math.maxInt(u16)]u8 = undefined;
    var muxers: std.ArrayList([]const u8) = .empty;
    var connection = try handshake(
        allocator,
        init.io,
        "",
        &input.interface,
        &output.interface,
        host,
        static,
        &.{},
        expected,
        &scratch,
        &payload,
        &muxers,
    );
    if (!connection.remote_peer_id.eql(&expected)) return error.AdapterPeerIdMismatch;
    if (custom)
        try transport(&connection.channel, &input.interface, &output.interface, sizes)
    else
        try exchange(&connection.channel, &input.interface, &output.interface, control);

    var local_buf: [128]u8 = undefined;
    var remote_buf: [128]u8 = undefined;
    const hashes = connection.hashes;
    std.debug.print("{{\"local_peer\":\"{s}\",\"remote_peer\":\"{s}\"," ++
        "\"handshake_hash\":\"{x}\",\"handshake_hashes\":[\"{x}\",\"{x}\",\"{x}\"]}}\n", .{
        try local.toBase58(&local_buf),
        try connection.remote_peer_id.toBase58(&remote_buf),
        hashes[2],
        hashes[0],
        hashes[1],
        hashes[2],
    });
}
