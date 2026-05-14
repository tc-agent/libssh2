#!/usr/bin/env python3
# Copyright (C) The libssh2 project and its contributors.
# SPDX-License-Identifier: BSD-3-Clause
"""Generate seed inputs for ssh2_packet_fuzzer.

The harness consumes a sequence of SSH wire packets, each prefixed with a
16-bit big-endian length. Packets are dispatched through
_libssh2_packet_add() with the session pre-set to AUTHENTICATED, so they
target the SSH_MSG_* handlers in src/packet.c (channel messages, channel
requests, global requests, ext-info, disconnect, ignore, debug, ...).
"""

import os
import struct
import sys

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)


def s(b):
    return struct.pack(">I", len(b)) + b


def u32(x):
    return struct.pack(">I", x)


def pkt(payload: bytes) -> bytes:
    return struct.pack(">H", len(payload)) + payload


def write(name, data):
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(data)


# Reusable channel id: 0 (the harness installs a single fake channel).
CH = u32(0)

# ----- Misc message types -----
write("disconnect", pkt(b"\x01" + u32(11) + s(b"bye now") + s(b"en-US")))
write("ignore", pkt(b"\x02" + s(b"this is ignored content")))
write("unimplemented", pkt(b"\x03" + u32(42)))
write("debug", pkt(b"\x04\x01" + s(b"debug message text") + s(b"en")))
write("service_request", pkt(b"\x05" + s(b"ssh-userauth")))
write("service_accept", pkt(b"\x06" + s(b"ssh-userauth")))

# EXT_INFO (msg 7): nr-extensions, then nr (name, value) string pairs.
write(
    "ext_info",
    pkt(
        b"\x07" + u32(2)
        + s(b"server-sig-algs")
        + s(b"ssh-ed25519,rsa-sha2-256,rsa-sha2-512,ssh-rsa")
        + s(b"delay-compression")
        + s(b"none,zlib@openssh.com")
    ),
)

# USERAUTH_BANNER (msg 53)
write(
    "userauth_banner",
    pkt(b"\x35" + s(b"Welcome to the test server.\n") + s(b"en")),
)

# ----- Global requests (msg 80) -----
write(
    "global_request_tcpip_forward",
    pkt(b"\x50" + s(b"tcpip-forward") + b"\x01" + s(b"0.0.0.0") + u32(0)),
)
write(
    "global_request_no_reply",
    pkt(b"\x50" + s(b"keepalive@openssh.com") + b"\x00"),
)
write("request_success", pkt(b"\x51" + u32(2222)))
write("request_failure", pkt(b"\x52"))

# ----- Channel messages -----
# CHANNEL_OPEN (msg 90)
write(
    "channel_open_forwarded_tcpip",
    pkt(
        b"\x5a" + s(b"forwarded-tcpip") + u32(1) + u32(0x100000) + u32(32768)
        + s(b"127.0.0.1") + u32(22) + s(b"192.0.2.1") + u32(54321)
    ),
)
write(
    "channel_open_x11",
    pkt(
        b"\x5a" + s(b"x11") + u32(2) + u32(0x100000) + u32(32768)
        + s(b"192.0.2.5") + u32(6000)
    ),
)
write(
    "channel_open_auth_agent",
    pkt(
        b"\x5a" + s(b"auth-agent@openssh.com")
        + u32(3) + u32(0x100000) + u32(32768)
    ),
)

# CHANNEL_OPEN_CONFIRMATION (msg 91)
write(
    "channel_open_confirmation",
    pkt(b"\x5b" + CH + u32(7) + u32(0x100000) + u32(32768)),
)
# CHANNEL_OPEN_FAILURE (msg 92)
write(
    "channel_open_failure",
    pkt(b"\x5c" + CH + u32(2) + s(b"administratively prohibited") + s(b"")),
)

# CHANNEL_WINDOW_ADJUST (msg 93)
write("channel_window_adjust", pkt(b"\x5d" + CH + u32(0x40000)))

# CHANNEL_DATA (msg 94) - varying sizes
write("channel_data_small", pkt(b"\x5e" + CH + s(b"hello\r\n")))
write("channel_data_zero", pkt(b"\x5e" + CH + u32(0)))
write(
    "channel_data_large",
    pkt(b"\x5e" + CH + s(b"A" * 1024)),
)

# CHANNEL_EXTENDED_DATA (msg 95) - stderr
write(
    "channel_extended_data",
    pkt(b"\x5f" + CH + u32(1) + s(b"stderr message")),
)

# CHANNEL_EOF (msg 96)
write("channel_eof", pkt(b"\x60" + CH))
# CHANNEL_CLOSE (msg 97)
write("channel_close", pkt(b"\x61" + CH))

# CHANNEL_REQUEST (msg 98) with various request types.
def chan_req(rtype, want_reply=0, extra=b""):
    return pkt(b"\x62" + CH + s(rtype) + bytes([want_reply]) + extra)


write("chan_req_exit_status", chan_req(b"exit-status", 0, u32(7)))
write(
    "chan_req_exit_signal",
    chan_req(b"exit-signal", 0, s(b"TERM") + b"\x00" + s(b"core dumped") + s(b"en")),
)
write(
    "chan_req_pty",
    chan_req(b"pty-req", 1, s(b"xterm-256color")
             + u32(80) + u32(24) + u32(640) + u32(480) + s(b"\x00\x00\x00\x00")),
)
write("chan_req_shell", chan_req(b"shell", 1))
write("chan_req_exec", chan_req(b"exec", 1, s(b"/bin/sh -c 'echo hi'")))
write("chan_req_subsystem", chan_req(b"subsystem", 1, s(b"sftp")))
write("chan_req_env", chan_req(b"env", 0, s(b"LANG") + s(b"en_US.UTF-8")))
write(
    "chan_req_window_change",
    chan_req(b"window-change", 0, u32(132) + u32(43) + u32(1056) + u32(688)),
)
write("chan_req_signal", chan_req(b"signal", 0, s(b"USR1")))
write("chan_req_xon_xoff", chan_req(b"xon-xoff", 0, b"\x01"))
write(
    "chan_req_x11",
    chan_req(b"x11-req", 0,
             b"\x00" + s(b"MIT-MAGIC-COOKIE-1")
             + s(b"deadbeefdeadbeefdeadbeefdeadbeef") + u32(0)),
)
write(
    "chan_req_auth_agent",
    chan_req(b"auth-agent-req@openssh.com", 0),
)
write("chan_req_keepalive", chan_req(b"keepalive@openssh.com", 1))
write(
    "chan_req_eow",
    chan_req(b"eow@openssh.com", 0),
)

# CHANNEL_SUCCESS (msg 99) / CHANNEL_FAILURE (msg 100)
write("channel_success", pkt(b"\x63" + CH))
write("channel_failure", pkt(b"\x64" + CH))

# ----- Combined / pipelined sequences -----
# A realistic sequence of messages a server might send during/after a
# session: ext info, channel-open confirm, several channel requests,
# data, eof, close.
combo = (
    pkt(b"\x07" + u32(1) + s(b"server-sig-algs") + s(b"ssh-ed25519,ssh-rsa"))
    + pkt(b"\x5b" + CH + u32(99) + u32(0x100000) + u32(32768))  # open confirm
    + chan_req(b"exit-status", 0, u32(0))
    + pkt(b"\x5d" + CH + u32(4096))  # window adjust
    + pkt(b"\x5e" + CH + s(b"hello from the server\n"))
    + pkt(b"\x5f" + CH + u32(1) + s(b"stderr text"))
    + pkt(b"\x60" + CH)
    + pkt(b"\x61" + CH)
)
write("combo_session", combo)

# Window flood
big_window = b""
for _ in range(8):
    big_window += pkt(b"\x5d" + CH + u32(0x10000))
write("window_floods", big_window)

# Many channel data chunks of varying sizes
many_data = b""
for i in (1, 4, 16, 64, 256, 1024, 2048):
    many_data += pkt(b"\x5e" + CH + s(b"X" * i))
write("data_size_walk", many_data)

# Many channel requests in a row, exercising the request type parser
all_reqs = b""
for rtype in (b"exit-status", b"exit-signal", b"keepalive@openssh.com",
              b"shell", b"exec", b"subsystem", b"env", b"window-change",
              b"signal", b"xon-xoff", b"pty-req",
              b"auth-agent-req@openssh.com", b"x11-req",
              b"eow@openssh.com"):
    all_reqs += chan_req(rtype, 0)
write("all_requests", all_reqs)

# Newkeys (msg 21) - exercises the post-newkeys path
write("newkeys", pkt(b"\x15"))

# Userauth messages (50..54). The session is already authenticated, but
# the parser may still partially walk the payloads.
write(
    "userauth_failure",
    pkt(b"\x33" + s(b"publickey,password,keyboard-interactive") + b"\x00"),
)
write("userauth_success", pkt(b"\x34"))
# userauth_pk_ok (msg 60)
write("userauth_pk_ok", pkt(b"\x3c" + s(b"ssh-rsa") + s(b"\x00\x01\x02\x03")))
# userauth_info_request (msg 60 same id, kbdint)
write(
    "userauth_kbdint_info_request",
    pkt(b"\x3c" + s(b"PAM") + s(b"please") + s(b"en")
        + u32(2)
        + s(b"Password: ") + b"\x00"
        + s(b"Token: ") + b"\x01"),
)

print(f"wrote {len(os.listdir(OUT))} seeds to {OUT}")
