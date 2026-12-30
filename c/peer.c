#include "protocol/noise/protocol_noise.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// The runner owns the pipes and enforces the deadline for the whole session.
static ssize_t pipe_read(libp2p_conn_t *c, void *buf, size_t size) {
    (void)c;
    ssize_t n;
    do {
        n = read(STDIN_FILENO, buf, size);
    } while (n < 0 && errno == EINTR);
    if (n == 0) return LIBP2P_CONN_ERR_EOF;
    return n < 0 ? LIBP2P_CONN_ERR_INTERNAL : n;
}

static ssize_t pipe_write(libp2p_conn_t *c, const void *buf, size_t size) {
    (void)c;
    size_t off = 0;
    while (off < size) {
        ssize_t n = write(STDOUT_FILENO, (const uint8_t *)buf + off, size - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return LIBP2P_CONN_ERR_INTERNAL;
        off += (size_t)n;
    }
    return (ssize_t)size;
}

static libp2p_conn_err_t deadline(libp2p_conn_t *c, uint64_t ms) {
    (void)c;
    (void)ms;
    return LIBP2P_CONN_OK;
}

static libp2p_conn_err_t close_pipe(libp2p_conn_t *c) {
    (void)c;
    return LIBP2P_CONN_OK;
}

static void free_pipe(libp2p_conn_t *c) { (void)c; }

static const libp2p_conn_vtbl_t pipes = {
    .read = pipe_read, .write = pipe_write, .set_deadline = deadline,
    .close = close_pipe, .free = free_pipe,
};

static int exchange(libp2p_conn_t *conn, int control) {
    uint8_t expected[4096], received[4096];
    const size_t lengths[] = {6, 256, 4096};
    for (int round = 0; round < 3; round++) {
        size_t size = lengths[round];
        for (size_t i = 0; i < size; i++) {
            expected[i] = round == 0 ? "ethlib"[i] : round == 1 ? (uint8_t)i : "noise-xx"[i % 8];
        }
        if (control && libp2p_conn_write(conn, expected, size) != (ssize_t)size) return 1;
        size_t offset = 0;
        while (offset < size) {
            ssize_t n = libp2p_conn_read(conn, received + offset, size - offset);
            if (n <= 0) return 1;
            offset += (size_t)n;
        }
        if (memcmp(received, expected, size)) return 1;
        if (!control && libp2p_conn_write(conn, received, size) != (ssize_t)size) return 1;
    }
    return 0;
}

static int peer_text(peer_id_t *id, char text[128]) {
    size_t len;
    if (!id || peer_id_text_write_default(id, text, 128, &len) != PEER_ID_OK || len >= 128)
        return 1;
    text[len] = '\0';
    return 0;
}

int main(int argc, char **argv) {
    int control = argc == 4 && !strcmp(argv[3], "--control");
    if ((!control && argc != 3) || (strcmp(argv[1], "initiator") && strcmp(argv[1], "responder"))) {
        fprintf(stderr, "usage: c-peer initiator|responder expected-peer-id [--control]\n");
        return 2;
    }
    int initiator = !strcmp(argv[1], "initiator");
    uint8_t key[32] = {0};
    key[31] = control ? 1 : 2;
    libp2p_noise_config_t cfg = libp2p_noise_config_default();
    cfg.identity_private_key = key;
    cfg.identity_private_key_len = sizeof key;
    cfg.identity_key_type = PEER_ID_KEY_SECP256K1;
    libp2p_security_t *security = libp2p_noise_security_new(&cfg);
    libp2p_conn_t raw = {.vt = &pipes}, *conn = NULL;
    peer_id_t *local = NULL, *remote = NULL;
    uint8_t *pb = NULL;
    size_t pb_len = 0;
    int status = 1;
    char local_id[128], remote_id[128];
    if (!security ||
        peer_id_public_key_pb_from_private_raw(cfg.identity_key_type, key, sizeof key, &pb, &pb_len) ||
        peer_id_new_from_public_key_pb(pb, pb_len, &local) || peer_text(local, local_id)) {
        fprintf(stderr, "C identity setup failed\n");
        goto done;
    }
    libp2p_security_err_t rc = initiator
        ? libp2p_security_secure_outbound(security, &raw, NULL, 0, &conn, &remote)
        : libp2p_security_secure_inbound(security, &raw, 0, &conn, &remote);
    if (rc != LIBP2P_SECURITY_OK) {
        fprintf(stderr, "C Noise handshake returned %d\n", rc);
        goto done;
    }
    if (peer_text(remote, remote_id) || strcmp(remote_id, argv[2])) {
        fprintf(stderr, "C authenticated an unexpected peer\n");
        goto done;
    }
    if (exchange(conn, control)) {
        fprintf(stderr, "C transport did not complete\n");
        goto done;
    }
    fprintf(stderr, "{\"local_peer\":\"%s\",\"remote_peer\":\"%s\"}\n", local_id, remote_id);
    status = 0;
done:
    free(pb);
    peer_id_free(local);
    peer_id_free(remote);
    if (conn) libp2p_conn_free(conn);
    libp2p_security_free(security);
    return status;
}
