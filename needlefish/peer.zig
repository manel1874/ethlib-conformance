const std = @import("std");
const noise = @import("upstream/src/consensus/p2p/libp2p/noise.zig");
const peer_id = @import("upstream/src/consensus/p2p/peers/peer_id.zig");
const secp256k1 = @import("upstream/src/consensus/p2p/peers/secp256k1.zig");

// Leave the length prefix on the frame for Needlefish's own decoders.
fn readFrame(input: *std.Io.Reader) ![]const u8 {
    const size: usize = std.mem.readInt(u16, try input.peekArray(noise.prefix_length), .big);
    if (size + noise.prefix_length > input.buffer.len) return error.FrameTooLarge;
    return input.take(size + noise.prefix_length);
}

fn handshake(io: std.Io, input: *std.Io.Reader, role: noise.Role, secret: secp256k1.SecretKey) !noise.Transport {
    var config = noise.Config{ .identity_secret = secret, .static_seed = undefined, .ephemeral_seed = undefined };
    try io.randomSecure(&config.static_seed);
    try io.randomSecure(&config.ephemeral_seed);
    var state = try noise.Handshake.init(role, config);
    var output: [noise.handshake_output_length_max]u8 = undefined;
    const stdout = std.Io.File.stdout();
    try stdout.writeStreamingAll(io, try state.start(&output));
    while (true) {
        const frame = try readFrame(input);
        const step = try state.receive(frame, &output);
        if (step.consumed != frame.len) return error.PartialHandshakeFrame;
        try stdout.writeStreamingAll(io, step.output);
        if (step.done) return state.finish();
    }
}

fn exchange(io: std.Io, input: *std.Io.Reader, channel: *noise.Transport, control: bool) !void {
    var octets: [256]u8 = undefined;
    for (&octets, 0..) |*byte, i| byte.* = @intCast(i);
    var large: [4096]u8 = undefined;
    for (&large, 0..) |*byte, i| byte.* = "noise-xx"[i % "noise-xx".len];
    const messages = [_][]const u8{ "ethlib", &octets, &large };
    var plaintext: [4096]u8 = undefined;
    var output: [noise.prefix_length + plaintext.len + noise.tag_length]u8 = undefined;
    const stdout = std.Io.File.stdout();
    for (messages) |expected| {
        if (control) try stdout.writeStreamingAll(io, try channel.encrypt_frame(expected, &output));
        const frame = try readFrame(input);
        const opened = try channel.decrypt_frame(frame, &plaintext) orelse return error.IncompleteFrame;
        if (opened.consumed != frame.len or !std.mem.eql(u8, opened.plaintext, expected))
            return error.PlaintextMismatch;
        if (!control) try stdout.writeStreamingAll(io, try channel.encrypt_frame(opened.plaintext, &output));
    }
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const control = args.len == 4 and std.mem.eql(u8, args[3], "--control");
    if (args.len != 3 and !control) return error.ExpectedRoleAndPeerId;
    const role = std.meta.stringToEnum(noise.Role, args[1]) orelse return error.InvalidRole;
    if (control and role != .initiator) return error.InvalidRole;
    const expected = try peer_id.parse(args[2]);

    // Only the Needlefish control initiator uses the runner's public test identity 1.
    var secret: secp256k1.SecretKey = @splat(0);
    secret[31] = if (control) 1 else 2;
    const local = peer_id.from_public_key(try secp256k1.public_key(secret));
    var buffer: [noise.prefix_length + noise.message_length_max]u8 = undefined;
    var input = std.Io.File.stdin().readerStreaming(init.io, &buffer);
    var channel = try handshake(init.io, &input.interface, role, secret);
    if (!channel.remote_peer.eql(&expected)) return error.PeerIdMismatch;
    try exchange(init.io, &input.interface, &channel, control);

    var local_buf: [peer_id.text_length_max]u8 = undefined;
    var remote_buf: [peer_id.text_length_max]u8 = undefined;
    std.debug.print("{{\"local_peer\":\"{s}\",\"remote_peer\":\"{s}\",\"handshake_hash\":\"{s}\"}}\n", .{
        local.format(&local_buf),
        channel.remote_peer.format(&remote_buf),
        std.fmt.bytesToHex(channel.handshake_hash, .lower),
    });
}
