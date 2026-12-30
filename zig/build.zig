const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .ReleaseSafe });
    const peer_id = b.dependency("peer_id", .{ .target = target, .optimize = optimize });
    const module = b.createModule(.{
        .root_source_file = b.path("peer.zig"),
        .target = target,
        .optimize = optimize,
    });
    module.addImport("peer_id", peer_id.module("peer-id"));
    module.addImport("zquic_rsa", b.createModule(.{
        .root_source_file = b.path("upstream/vendor/zquic_rsa/rsa.zig"),
        .target = target,
        .optimize = optimize,
    }));
    b.installArtifact(b.addExecutable(.{ .name = "zig-peer", .root_module = module }));
}
