// Both observation points follow the last successful call of a read and
// precede the first load for the reply. The connection is callee-saved.
.macro PEER_READ_HASH
#ifdef __aarch64__
#ifdef __APPLE__
    bl _peer_capture
#else
    bl peer_capture
#endif
#else
#ifdef __APPLE__
    call _peer_capture
#else
    call peer_capture
#endif
#endif
.endm

// Put the adapter in the same object so it can call the local Noise functions.
.include "libp2p.s"

// The first four arguments are the upstream arguments. Install the two
// implicit core registers from the last two C arguments for this call.
.macro bridge name, target
    FUNCTION \name
    ENTER 0
#ifdef __aarch64__
    mov x27, x4
    mov x28, x5
    bl \target
#else
    mov %r8, %r15
    mov %r9, %r14
    call \target
#endif
    LEAVE 0
    END_FUNCTION \name
.endm
bridge peer_begin, libp2p_noise_begin
bridge peer_message, libp2p_noise_message
bridge peer_seal, libp2p_noise_seal
bridge peer_open, libp2p_noise_open

// Read the layout from this revision's include files. See offsets in peer.c.
.p2align 3
#ifdef __APPLE__
.globl _peer_layout
_peer_layout:
#else
.globl peer_layout
peer_layout:
#endif
.quad ST_CONN_OFF, ST_PEER_ID_LEN, ST_PEER_ID
.quad C_FLAGS, CF_OUTBOUND, CF_TRANSPORT, C_NS_H, C_RID_LEN, C_RID
.quad C_OUT_LEN, C_OUT, C_OUT_CAP, C_OUT_RAW
.quad SC_PLAIN + LIBP2P_BL_COUNT, SC_PLAIN + LIBP2P_BL_FIXED
