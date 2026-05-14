/* Copyright (C) The libssh2 project and its contributors.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Direct fuzz harness for libssh2's post-authentication packet dispatch
 * path. Bypasses the transport encryption/MAC layer so libFuzzer can
 * efficiently mutate decrypted packet payloads and exercise
 * _libssh2_packet_add()'s SSH_MSG_* handlers (channel data, channel
 * requests, global requests, ext info, disconnect, debug, ignore, etc.).
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libssh2.h>

/* Pull in the internal libssh2 layout. */
#include "libssh2_priv.h"
#include "misc.h"
#include "packet.h"

/* Sink callback used to discard any bytes libssh2 tries to write back to
 * the network (e.g. CHANNEL_SUCCESS/FAILURE replies, window adjusts).
 * The session never has a real socket attached. */
static ssize_t fuzz_send_sink(libssh2_socket_t sock, const void *buffer,
                              size_t length, int flags, void **abstract)
{
    (void)sock;
    (void)buffer;
    (void)flags;
    (void)abstract;
    return (ssize_t)length;
}

static ssize_t fuzz_recv_sink(libssh2_socket_t sock, void *buffer,
                              size_t length, int flags, void **abstract)
{
    (void)sock;
    (void)buffer;
    (void)length;
    (void)flags;
    (void)abstract;
    return 0;
}

/* Allocate a fake channel and stitch it into the session so packets
 * referencing a channel id of 0 resolve to a real LIBSSH2_CHANNEL. */
static LIBSSH2_CHANNEL *install_fake_channel(LIBSSH2_SESSION *session)
{
    static const char ctype[] = "session";
    LIBSSH2_CHANNEL *ch;

    ch = (LIBSSH2_CHANNEL *)LIBSSH2_CALLOC(session, sizeof(*ch));
    if(!ch)
        return NULL;

    ch->session = session;
    ch->local.id = 0;
    ch->remote.id = 0;
    ch->local.window_size = 0x100000;
    ch->local.window_size_initial = 0x100000;
    ch->local.packet_size = 32768;
    ch->remote.window_size = 0x100000;
    ch->remote.window_size_initial = 0x100000;
    ch->remote.packet_size = 32768;

    ch->channel_type_len = sizeof(ctype) - 1;
    ch->channel_type =
        (unsigned char *)LIBSSH2_ALLOC(session, ch->channel_type_len + 1);
    if(!ch->channel_type) {
        LIBSSH2_FREE(session, ch);
        return NULL;
    }
    memcpy(ch->channel_type, ctype, sizeof(ctype));

    _libssh2_list_add(&session->channels, &ch->node);
    return ch;
}

int packet_fuzzer_main(const uint8_t *data, size_t size);
int packet_fuzzer_main(const uint8_t *data, size_t size)
{
    LIBSSH2_SESSION *session;
    LIBSSH2_CHANNEL *ch;
    char readbuf[256];
    char *exit_sig = NULL;
    size_t exit_sig_len = 0;
    size_t pos;
    int packets_fed;

    if(size < 3)
        return 0;

    if(libssh2_init(0))
        return 0;

    session = libssh2_session_init();
    if(!session) {
        libssh2_exit();
        return 0;
    }

    /* Pretend authentication completed. NEWKEYS is intentionally left
     * unset so _libssh2_transport_send() takes its plain-text branch
     * (the encryption context is never populated). */
    session->state = LIBSSH2_STATE_AUTHENTICATED;
    /* Discard any bytes the message handlers try to write back. */
    session->send = fuzz_send_sink;
    session->recv = fuzz_recv_sink;
    /* Mark the socket dead so the teardown path skips network I/O. */
    session->socket_state = LIBSSH2_SOCKET_DISCONNECTED;

    ch = install_fake_channel(session);

    /* Carve the fuzzer input into a sequence of SSH packets. Each
     * packet is prefixed with a 16-bit big-endian length, allowing
     * libFuzzer to mutate boundaries between packets cheaply. */
    pos = 0;
    packets_fed = 0;
    while(pos + 2 <= size && packets_fed < 64) {
        uint16_t plen;
        unsigned char *pkt;
        int rc;

        plen = (uint16_t)((uint16_t)data[pos] << 8 | data[pos + 1]);
        pos += 2;
        if(plen == 0)
            continue;
        if(pos + plen > size)
            plen = (uint16_t)(size - pos);
        if(plen == 0)
            break;

        /* _libssh2_packet_add() takes ownership of the buffer. It must
         * have been obtained from session->alloc so that LIBSSH2_FREE
         * can release it. */
        pkt = (unsigned char *)LIBSSH2_ALLOC(session, plen);
        if(!pkt)
            break;
        memcpy(pkt, data + pos, plen);
        pos += plen;
        packets_fed++;

        rc = _libssh2_packet_add(session, pkt, plen,
                                 LIBSSH2_MAC_CONFIRMED, 0);
        /* The sink send/recv callbacks installed above never return
         * EAGAIN, so in practice _libssh2_packet_add() should always
         * run to completion in one call. If it ever yielded EAGAIN
         * mid-way the per-packet jump-state would stash pointers into
         * 'pkt' inside packAdd_Qlstn_state / _x11open_state /
         * _authagent_state. We clear those before freeing 'pkt' to
         * avoid dangling pointers. Any heap allocations the partial
         * branch already made (e.g. an x11open shost string) would
         * be leaked, but the bail-out path is unreachable today. */
        if(rc == LIBSSH2_ERROR_EAGAIN) {
            LIBSSH2_FREE(session, pkt);
            memset(&session->packAdd_Qlstn_state, 0,
                   sizeof(session->packAdd_Qlstn_state));
            memset(&session->packAdd_x11open_state, 0,
                   sizeof(session->packAdd_x11open_state));
            memset(&session->packAdd_authagent_state, 0,
                   sizeof(session->packAdd_authagent_state));
            session->packAdd_channelp = NULL;
            session->packAdd_state = libssh2_NB_state_idle;
            break;
        }
    }

    /* Now drive a handful of public channel APIs against the queued
     * packets to exercise the consumer-side code paths in channel.c. */
    if(ch) {
        libssh2_session_set_blocking(session, 0);
        (void)libssh2_channel_read_ex(ch, 0, readbuf, sizeof(readbuf));
        (void)libssh2_channel_read_ex(ch, 1, readbuf, sizeof(readbuf));
        (void)libssh2_channel_read_stderr(ch, readbuf, sizeof(readbuf));
        (void)libssh2_channel_eof(ch);
        (void)libssh2_channel_flush_ex(ch, 0);
        (void)libssh2_channel_flush_stderr(ch);
        (void)libssh2_channel_get_exit_status(ch);
        (void)libssh2_channel_get_exit_signal(ch, &exit_sig, &exit_sig_len,
                                              NULL, NULL, NULL, NULL);
        if(exit_sig)
            free(exit_sig);
        (void)libssh2_channel_receive_window_adjust2(ch, 1024, 1, NULL);

        /* Mark the channel closed so libssh2_session_free() doesn't try
         * to flush a CHANNEL_CLOSE through the unconfigured transport.
         * Setting these earlier would short-circuit half of the public
         * channel APIs above. */
        ch->local.close = 1;
        ch->local.eof = 1;
        ch->remote.close = 1;
        ch->remote.eof = 1;
    }

    libssh2_session_free(session);
    libssh2_exit();
    return 0;
}
