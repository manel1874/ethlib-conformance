import io.libp2p.core.PeerId;
import io.libp2p.core.security.SecureChannel;
import io.libp2p.crypto.keys.Secp256k1Kt;
import io.libp2p.etc.AttributesKt;
import io.libp2p.security.noise.NoiseXXSecureChannel;
import io.libp2p.transport.implementation.P2PChannelOverNetty;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.embedded.EmbeddedChannel;
import java.io.EOFException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

public final class JvmPeer {
    // One session per process. Copy the running hash before noise-java updates it.
    private static final List<String> hashes = new ArrayList<>();

    public static void recordHash(byte[] digest) {
        hashes.add(HexFormat.of().formatHex(digest));
    }

    // The library supplies the framing, handshake and transport codecs.
    private final EmbeddedChannel wire = new EmbeddedChannel();

    private void flush() throws IOException {
        wire.runPendingTasks();
        wire.checkException();
        ByteBuf chunk;
        while ((chunk = wire.readOutbound()) != null) {
            try {
                chunk.readBytes(System.out, chunk.readableBytes());
            } finally {
                chunk.release();
            }
        }
        if (System.out.checkError()) {
            throw new IOException("writing Noise stream");
        }
    }

    private void receive() throws IOException {
        byte[] chunk = new byte[8192];
        int n = System.in.read(chunk);
        if (n < 0) {
            throw new EOFException("reading Noise stream");
        }
        wire.writeInbound(Unpooled.wrappedBuffer(chunk, 0, n));
        flush();
    }

    private void echo(byte[] expected) throws IOException {
        byte[] actual = new byte[expected.length];
        int offset = 0;
        while (offset < actual.length) {
            ByteBuf plaintext = wire.readInbound();
            if (plaintext == null) {
                receive();
                continue;
            }
            try {
                int n = plaintext.readableBytes();
                plaintext.readBytes(actual, offset, n);
                offset += n;
            } finally {
                plaintext.release();
            }
        }
        if (!Arrays.equals(actual, expected)) {
            throw new IOException("echo payload differs for " + expected.length + " bytes");
        }
        wire.writeOutbound(Unpooled.wrappedBuffer(actual));
        flush();
    }

    private SecureChannel.Session exchange(boolean initiator, PeerId expected, int[] sizes) throws IOException {
        // Only this test identity is fixed. Each JVM generates fresh Noise keys.
        byte[] secret = new byte[32];
        secret[31] = 2;
        var key = Secp256k1Kt.unmarshalSecp256k1PrivateKey(secret);
        var noise = new NoiseXXSecureChannel(key);
        var channel = new P2PChannelOverNetty(wire, initiator) {};
        wire.attr(AttributesKt.getREMOTE_PEER_ID()).set(expected);
        var handshake = noise.initChannel(channel, NoiseXXSecureChannel.announce);
        wire.pipeline().fireChannelActive();
        flush();
        while (!handshake.isDone()) {
            receive();
        }

        var session = handshake.join();
        if (!expected.equals(session.getRemoteId())) {
            throw new IOException("unexpected remote peer " + session.getRemoteId());
        }
        if (sizes.length != 0) {
            for (int n : sizes) {
                byte[] plain = new byte[n];
                for (int i = 0; i < n; i++) {
                    plain[i] = (byte) ((i + n) % 251);
                }
                echo(plain);
            }
            return session;
        }
        byte[] octets = new byte[256];
        for (int i = 0; i < octets.length; i++) {
            octets[i] = (byte) i;
        }
        echo("ethlib".getBytes(StandardCharsets.US_ASCII));
        echo(octets);
        echo("noise-xx".repeat(512).getBytes(StandardCharsets.US_ASCII));
        return session;
    }

    public static void main(String[] args) throws IOException {
        boolean transport = args.length >= 4 && args[2].equals("--transport");
        if ((args.length != 2 && !transport) || !(args[0].equals("initiator") || args[0].equals("responder"))) {
            throw new IllegalArgumentException("usage: jvm-peer <initiator|responder> <remote-peer-id> [--transport SIZE ...]");
        }
        int[] sizes = new int[transport ? args.length - 3 : 0];
        for (int i = 0; i < sizes.length; i++) {
            String arg = args[i + 3];
            sizes[i] = Integer.parseInt(arg);
            if (!arg.matches("[0-9]+") || sizes[i] < 1 || sizes[i] > 131039) {
                throw new IllegalArgumentException("expected a size from 1 to 131039");
            }
        }
        var peer = new JvmPeer();
        try {
            var session = peer.exchange(args[0].equals("initiator"), PeerId.fromBase58(args[1]), sizes);
            if (hashes.size() != 3) {
                throw new IOException("expected three Noise handshake hashes");
            }
            System.err.printf("{\"local_peer\":\"%s\",\"remote_peer\":\"%s\","
                + "\"handshake_hash\":\"%s\",\"handshake_hashes\":[\"%s\"]}%n",
                session.getLocalId().toBase58(), session.getRemoteId().toBase58(),
                hashes.get(2), String.join("\",\"", hashes));
        } finally {
            peer.wire.finishAndReleaseAll();
        }
    }
}
