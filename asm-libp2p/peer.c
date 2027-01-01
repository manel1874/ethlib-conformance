#include "libp2p.h"
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

// Pinned assembly layout constants from bridge.S.
extern const struct offsets {
    uint64_t conn_off, local_len, local;
    uint64_t flags, outbound, transport, hash, remote_len, remote;
    uint64_t out_len, out, out_cap, raw;
    uint64_t plain_len, plain;
} peer_layout;

typedef uint8_t byte;
typedef uint64_t noise_call(byte *conn, const byte *input, size_t size, byte *output, byte *state,
                            byte *scratch);
extern noise_call peer_message, peer_open;
extern void peer_begin(byte *, const byte *, size_t, byte *, byte *, byte *);
extern byte *peer_seal(byte *, const byte *, size_t, byte *, byte *, byte *);

static byte *state, *conn;
static byte inbound[32], hashes[3][32];

// Called from the build copy before an inbound message triggers a reply.
void peer_capture(void) { memcpy(inbound, conn + peer_layout.hash, sizeof(inbound)); }
static _Alignas(16) byte scratch[LIBP2P_SCRATCH_SIZE];
enum { MAX_PLAIN = UINT16_MAX - 16, MAX_PAYLOAD = 131039 };
static _Alignas(16) byte frame[2 + UINT16_MAX];

static void check(bool ok, const char *what) {
    if (!ok) {
        fprintf(stderr, "asm-libp2p: %s\n", what);
        exit(1);
    }
}

static uint64_t word(const byte *ptr) {
    uint64_t value;
    memcpy(&value, ptr, sizeof(value));
    return value;
}

static void store(byte *ptr, uint64_t value) { memcpy(ptr, &value, sizeof(value)); }

static void init(bool initiator, bool control) {
    // One connection. Fill the required capacities even for unused subsystems.
    libp2p_config cfg = {
        .size = sizeof(cfg),
        .key_type = LIBP2P_KEY_SECP256K1,
        .max_connections = 1,
        .max_streams = 1,
        .max_peers = 1,
        .max_topics = 1,
        .heap_size = 65536,
        .seen_capacity = 1,
        .mcache_capacity = 1,
        .pending_capacity = 1,
        .muxers = 1,
        .send_window = 131072,
        .max_rpc = 1024,
        .handshake_ms = 30000,
        .validation_ms = 1000,
        .stream_queue = 65536,
        .d = 1,
        .d_high = 1,
        .heartbeat_ms = 1000,
        .mcache_len = 1,
        .seen_ttl_ms = 1000,
    };
    cfg.private_key[31] = control ? 1 : 2;
    check(!getentropy(cfg.entropy, sizeof(cfg.entropy)), "entropy");
    uint64_t size = 0;
    check(!libp2p_state_size(&cfg, &size), "configuration");
    state = calloc(1, size);
    check(state != NULL, "state allocation");
    store(state, size);
    store(scratch, sizeof(scratch));
    check(!libp2p_init(&cfg, state), "libp2p_init");
    conn = state + word(state + peer_layout.conn_off);
    if (initiator)
        store(conn + peer_layout.flags, peer_layout.outbound);
}

// asm-libp2p supplies binary peer IDs. Convert to the runner's display form.
static void base58(char *text, const byte *id, size_t len) {
    static const char alphabet[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    byte digits[2 * LIBP2P_MAX_PEER_ID] = {0};
    check(len && len <= LIBP2P_MAX_PEER_ID, "peer ID length");
    size_t used = 0;
    while (len && *id == 0) {
        *text++ = '1';
        ++id;
        --len;
    }
    for (size_t i = 0; i < len; ++i) {
        unsigned carry = id[i];
        for (size_t j = 0; j < used; ++j) {
            carry += 256 * digits[j];
            digits[j] = carry % 58;
            carry /= 58;
        }
        while (carry) {
            digits[used++] = carry % 58;
            carry /= 58;
        }
    }
    while (used)
        *text++ = alphabet[digits[--used]];
    *text = 0;
}

static size_t read_frame(void) {
    byte header[2];
    check(fread(header, 1, 2, stdin) == 2, "frame header");
    size_t len = (header[0] << 8) | header[1];
    check(fread(frame, 1, len, stdin) == len, "frame body");
    return len;
}

static void write_frame(const byte *msg, size_t len) {
    check(len >= 2 && len == 2u + (msg[0] << 8) + msg[1], "outgoing frame length");
    check(fwrite(msg, 1, len, stdout) == len && !fflush(stdout), "write frame");
}

static void handshake(bool initiator) {
    peer_begin(conn, NULL, 0, NULL, state, scratch);
    for (int step = 1; step <= 3; ++step) {
        if (initiator == (step != 2)) {
            size_t len = word(conn + peer_layout.out_len);
            check(len <= peer_layout.out_cap, "handshake frame size");
            write_frame(conn + peer_layout.out, len);
            store(conn + peer_layout.out_len, 0);
            store(conn + peer_layout.raw, 0);
        } else {
            size_t len = read_frame();
            check(!peer_message(conn, frame, len, NULL, state, scratch), "libp2p_noise_message");
        }
        bool read_and_replied = step < 3 && initiator == (step == 2);
        memcpy(hashes[step - 1], read_and_replied ? inbound : conn + peer_layout.hash, 32);
    }
    check(word(conn + peer_layout.flags) & peer_layout.transport, "missing transport");
}

static void send_message(const byte *msg, size_t len) {
    while (len) {
        size_t chunk = len < MAX_PLAIN ? len : MAX_PLAIN;
        byte *end = peer_seal(conn, msg, chunk, frame, state, scratch);
        check(end == frame + chunk + 18, "libp2p_noise_seal");
        write_frame(frame, chunk + 18);
        msg += chunk;
        len -= chunk;
    }
}

static void exchange(bool control, const byte *expected, size_t len) {
    static byte received[MAX_PAYLOAD];
    check(len <= sizeof(received), "payload size");
    if (control)
        send_message(expected, len);
    for (size_t at = 0; at < len;) {
        size_t size = read_frame();
        check(!peer_open(conn, frame, size, NULL, state, scratch), "libp2p_noise_open");
        size_t n = word(scratch + peer_layout.plain_len);
        check(n && n <= MAX_PLAIN && n <= len - at, "plaintext length");
        memcpy(received + at, scratch + peer_layout.plain, n);
        at += n;
    }
    check(!memcmp(received, expected, len), "plaintext");
    if (!control)
        send_message(received, len);
}

static size_t transport_size(const char *arg) {
    size_t size = 0;
    for (; *arg; ++arg) {
        check(*arg >= '0' && *arg <= '9', "invalid transport size");
        size = size * 10 + (*arg - '0');
        check(size <= MAX_PAYLOAD, "invalid transport size");
    }
    check(size > 0, "invalid transport size");
    return size;
}

static void default_exchange(bool control) {
    byte octets[256], large[4096];
    for (size_t i = 0; i < sizeof(octets); ++i)
        octets[i] = (byte)i;
    for (size_t i = 0; i < sizeof(large); ++i)
        large[i] = "noise-xx"[i % 8];
    exchange(control, (const byte *)"ethlib", 6);
    exchange(control, octets, sizeof(octets));
    exchange(control, large, sizeof(large));
}

int main(int argc, char **argv) {
    bool control = argc == 4 && !strcmp(argv[3], "--control");
    bool transport = argc >= 5 && !strcmp(argv[3], "--transport");
    check(argc == 3 || control || transport,
          "expected role, peer ID and optional --control or --transport SIZE...");
    bool initiator = !strcmp(argv[1], "initiator");
    check(initiator || (!control && !strcmp(argv[1], "responder")), "role");
    size_t *sizes = NULL;
    if (transport) {
        sizes = calloc(argc - 4, sizeof(*sizes));
        check(sizes != NULL, "sizes allocation");
        for (int i = 4; i < argc; ++i)
            sizes[i - 4] = transport_size(argv[i]);
    }
    init(initiator, control);
    handshake(initiator);
    char local[2 * LIBP2P_MAX_PEER_ID + 1], remote[sizeof(local)];
    base58(local, state + peer_layout.local, word(state + peer_layout.local_len));
    base58(remote, conn + peer_layout.remote, word(conn + peer_layout.remote_len));
    check(!strcmp(remote, argv[2]), "unexpected peer ID");
    if (transport) {
        static byte expected[MAX_PAYLOAD];
        for (int i = 0; i < argc - 4; ++i) {
            size_t len = sizes[i];
            for (size_t j = 0; j < len; ++j)
                expected[j] = (byte)((j + len) % 251);
            exchange(false, expected, len);
        }
        free(sizes);
    } else {
        default_exchange(control);
    }
    fprintf(stderr, "{\"local_peer\":\"%s\",\"remote_peer\":\"%s\",\"handshake_hash\":\"", local,
            remote);
    for (size_t i = 0; i < 32; ++i)
        fprintf(stderr, "%02x", conn[peer_layout.hash + i]);
    fprintf(stderr, "\",\"handshake_hashes\":[");
    for (size_t j = 0; j < 3; ++j) {
        fprintf(stderr, "%s\"", j ? "," : "");
        for (size_t i = 0; i < 32; ++i)
            fprintf(stderr, "%02x", hashes[j][i]);
        fprintf(stderr, "\"");
    }
    fprintf(stderr, "]}\n");
    free(state);
    return 0;
}
