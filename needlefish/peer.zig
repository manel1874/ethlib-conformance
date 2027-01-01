const std = @import("std");
const noise = @import(".build/src/consensus/p2p/libp2p/noise.zig");
const peer_id = @import(".build/src/consensus/p2p/peers/peer_id.zig");
const secp256k1 = @import(".build/src/consensus/p2p/peers/secp256k1.zig");

// Leave the length prefix on the frame for Needlefish's own decoders.
fn readFrame(input: *std.Io.Reader) ![]const u8 {
    const size: usize = std.mem.readInt(u16, try input.peekArray(noise.prefix_length), .big);
    if (size + noise.prefix_length > input.buffer.len) return error.FrameTooLarge;
    return input.take(size + noise.prefix_length);
}

const Checkpoints = [3][32]u8;

fn handshake(io: std.Io, input: *std.Io.Reader, role: noise.Role, secret: secp256k1.SecretKey, hashes: *Checkpoints) !noise.Transport {
    var config = noise.Config{ .identity_secret = secret, .static_seed = undefined, .ephemeral_seed = undefined };
    try io.randomSecure(&config.static_seed);
    try io.randomSecure(&config.ephemeral_seed);
    var state = try noise.Handshake.init(role, config);
    var output: [noise.handshake_output_length_max]u8 = undefined;
    const stdout = std.Io.File.stdout();
    try stdout.writeStreamingAll(io, try state.start(&output));
    if (role == .initiator) hashes[0] = state.symmetric.hash;
    while (true) {
        const frame = try readFrame(input);
        const step = try state.receive(frame, &output);
        if (step.consumed != frame.len) return error.PartialHandshakeFrame;
        try stdout.writeStreamingAll(io, step.output);
        if (role == .responder and !step.done) {
            hashes[0] = state.before_reply;
            hashes[1] = state.symmetric.hash;
        }
        if (step.done) {
            if (role == .initiator) hashes[1] = state.before_reply;
            hashes[2] = state.symmetric.hash;
            return state.finish();
        }
    }
}

const max_payload = 131039;

fn send(io: std.Io, channel: *noise.Transport, data: []const u8) !void {
    var output: [noise.prefix_length + noise.message_length_max]u8 = undefined;
    var remaining = data;
    while (remaining.len != 0) {
        const n = @min(remaining.len, noise.plaintext_length_max);
        const frame = try channel.encrypt_frame(remaining[0..n], &output);
        try std.Io.File.stdout().writeStreamingAll(io, frame);
        remaining = remaining[n..];
    }
}

fn exchange(io: std.Io, input: *std.Io.Reader, channel: *noise.Transport, control: bool, expected: []const u8) !void {
    if (control) try send(io, channel, expected);
    var plaintext: [max_payload]u8 = undefined;
    const received = plaintext[0..expected.len];
    var at: usize = 0;
    while (at < received.len) {
        const frame = try readFrame(input);
        const opened = try channel.decrypt_frame(frame, received[at..]) orelse return error.IncompleteFrame;
        if (opened.consumed != frame.len or opened.plaintext.len == 0) return error.InvalidFrame;
        at += opened.plaintext.len;
    }
    if (!std.mem.eql(u8, received, expected)) return error.PlaintextMismatch;
    if (!control) try send(io, channel, received);
}

fn defaultExchange(io: std.Io, input: *std.Io.Reader, channel: *noise.Transport, control: bool) !void {
    var octets: [256]u8 = undefined;
    for (&octets, 0..) |*byte, i| byte.* = @intCast(i);
    var large: [4096]u8 = undefined;
    for (&large, 0..) |*byte, i| byte.* = "noise-xx"[i % "noise-xx".len];
    const messages = [_][]const u8{ "ethlib", &octets, &large };
    for (messages) |expected| try exchange(io, input, channel, control, expected);
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const control = args.len == 4 and std.mem.eql(u8, args[3], "--control");
    const transport = args.len >= 5 and std.mem.eql(u8, args[3], "--transport");
    if (args.len != 3 and !control and !transport) return error.ExpectedRoleAndPeerId;
    const sizes = try init.arena.allocator().alloc(usize, if (transport) args.len - 4 else 0);
    for (sizes, 4..) |*size, i| {
        for (args[i]) |c| if (!std.ascii.isDigit(c)) return error.InvalidTransportSize;
        size.* = try std.fmt.parseInt(usize, args[i], 10);
        if (size.* == 0 or size.* > max_payload) return error.InvalidTransportSize;
    }
    const role = std.meta.stringToEnum(noise.Role, args[1]) orelse return error.InvalidRole;
    if (control and role != .initiator) return error.InvalidRole;
    const expected = try peer_id.parse(args[2]);

    // Only the Needlefish control initiator uses the runner's public test identity 1.
    var secret: secp256k1.SecretKey = @splat(0);
    secret[31] = if (control) 1 else 2;
    const local = peer_id.from_public_key(try secp256k1.public_key(secret));
    var buffer: [noise.prefix_length + noise.message_length_max]u8 = undefined;
    var input = std.Io.File.stdin().readerStreaming(init.io, &buffer);
    var hashes: Checkpoints = undefined;
    var channel = try handshake(init.io, &input.interface, role, secret, &hashes);
    if (!channel.remote_peer.eql(&expected)) return error.PeerIdMismatch;
    if (transport) {
        var payload: [max_payload]u8 = undefined;
        for (sizes) |size| {
            for (payload[0..size], 0..) |*byte, i| byte.* = @intCast((i + size) % 251);
            try exchange(init.io, &input.interface, &channel, false, payload[0..size]);
        }
    } else {
        try defaultExchange(init.io, &input.interface, &channel, control);
    }

    var local_buf: [peer_id.text_length_max]u8 = undefined;
    var remote_buf: [peer_id.text_length_max]u8 = undefined;
    std.debug.print("{{\"local_peer\":\"{s}\",\"remote_peer\":\"{s}\",\"handshake_hash\":\"{s}\",\"handshake_hashes\":[\"{s}\",\"{s}\",\"{s}\"]}}\n", .{
        local.format(&local_buf),
        channel.remote_peer.format(&remote_buf),
        std.fmt.bytesToHex(channel.handshake_hash, .lower),
        std.fmt.bytesToHex(hashes[0], .lower),
        std.fmt.bytesToHex(hashes[1], .lower),
        std.fmt.bytesToHex(hashes[2], .lower),
    });
}
