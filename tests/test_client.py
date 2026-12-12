# SPDX-License-Identifier: GPL-2.0-or-later
"""Tests for :class:`zenos_client.client.ZenosClient` using a fake socket.

No real device or network is involved: a :class:`FakeSocket` is injected into the
client, queued with the exact bytes a device would reply, and the frames the client
sends are captured and decoded for assertions.
"""
import struct

import pytest

from zenos_client import ZenosClient
from zenos_client.errors import (
    ExecutionFaultError,
    ZenosConnectionError,
    ZenosProtocolError,
)
from zenos_client.protocol import (
    MSR_PATCH_LEVEL,
    MSR_PATCH_LOADER,
    ErrorCode,
    MsgType,
    decode_message,
    encode_message,
)


class FakeSocket:
    """A minimal stand-in for a connected TCP socket."""

    def __init__(self):
        self._rx = bytearray()
        self.sent = bytearray()
        self.chunk = None  # if set, recv() returns at most this many bytes
        self.timeout = None
        self.closed = False

    def queue_reply(self, mtype, data=b""):
        """Queue a full framed reply message (length prefix + body)."""
        self._rx += encode_message(mtype, data)

    def sendall(self, data):
        self.sent += data

    def recv(self, n):
        if not self._rx:
            return b""  # emulate the peer having closed
        if self.chunk is not None:
            n = min(n, self.chunk)
        out = bytes(self._rx[:n])
        del self._rx[:n]
        return out

    def settimeout(self, t):
        self.timeout = t

    def close(self):
        self.closed = True

    # -- helpers for assertions ------------------------------------------------

    def sent_messages(self):
        """Decode every frame the client sent into a list of (type, data)."""
        out = []
        buf = memoryview(bytes(self.sent))
        off = 0
        while off < len(buf):
            (length,) = struct.unpack_from("<H", buf, off)
            off += 2
            out.append(decode_message(bytes(buf[off:off + length])))
            off += length
        return out


def make_client():
    z = ZenosClient("192.0.2.1")
    sock = FakeSocket()
    z._sock = sock  # inject, skip real connect()
    return z, sock


# -- transport / framing ------------------------------------------------------

def test_request_not_connected_raises():
    z = ZenosClient("192.0.2.1")  # never connected
    with pytest.raises(ZenosConnectionError):
        z.os_info()


def test_peer_closed_midframe_raises():
    z, sock = make_client()
    # nothing queued -> recv returns b"" -> connection error
    with pytest.raises(ZenosConnectionError):
        z.os_info()


def test_recv_reassembles_small_chunks():
    z, sock = make_client()
    sock.chunk = 1  # serve one byte per recv()
    sock.queue_reply(MsgType.OSINFO, struct.pack("<BBBBHBB", 1, 0, 0, 1, 2025, 1, 2))
    info = z.os_info()
    assert info.version == "0.0.1"


# -- ping ---------------------------------------------------------------------

def test_ping_roundtrip():
    z, sock = make_client()
    sock.queue_reply(MsgType.PING, b"pong-data")
    assert z.ping(b"pong-data") == b"pong-data"
    assert sock.sent_messages() == [(int(MsgType.PING), b"pong-data")]


def test_ping_mismatch_raises():
    z, sock = make_client()
    sock.queue_reply(MsgType.PING, b"different")
    with pytest.raises(ZenosProtocolError):
        z.ping(b"ping")


# -- read/write MSR -----------------------------------------------------------

def test_read_msr():
    z, sock = make_client()
    sock.queue_reply(MsgType.READMSR, struct.pack("<Q", 0x0123456789ABCDEF))
    value = z.read_msr(0x8B, core=1)
    assert value == 0x0123456789ABCDEF
    (mtype, data) = sock.sent_messages()[0]
    assert mtype == int(MsgType.READMSR)
    core, index = struct.unpack("<II", data)
    assert core == 1 and index == 0x8B


def test_read_msr_short_reply_raises():
    z, sock = make_client()
    sock.queue_reply(MsgType.READMSR, b"\x00\x00")
    with pytest.raises(ZenosProtocolError):
        z.read_msr(0x8B)


def test_write_msr_request_shape():
    z, sock = make_client()
    sock.queue_reply(MsgType.WRITEMSR, b"")
    z.write_msr(0x1B, 0xFEE00900, core=2)
    (mtype, data) = sock.sent_messages()[0]
    assert mtype == int(MsgType.WRITEMSR)
    core, index, value = struct.unpack("<IIQ", data)
    assert (core, index, value) == (2, 0x1B, 0xFEE00900)


# -- error handling -----------------------------------------------------------

def test_remote_error_is_raised_as_subclass():
    z, sock = make_client()
    sock.queue_reply(MsgType.ERROR, struct.pack("<H", int(ErrorCode.EXEC_FAULT)))
    with pytest.raises(ExecutionFaultError):
        z.read_msr(0xFFFFFFFF)


def test_type_mismatch_raises():
    z, sock = make_client()
    sock.queue_reply(MsgType.CPUID, b"\x00" * 20)  # wrong type for os_info()
    with pytest.raises(ZenosProtocolError):
        z.os_info()


# -- buffers ------------------------------------------------------------------

def test_upload_single_shot():
    z, sock = make_client()
    reply = struct.pack("<HIIBIQ", 0, 16, 16, 1, 0xCAFEBABE, 0x1000)
    sock.queue_reply(MsgType.BUFUPLOAD, reply)
    st = z.upload(b"\x00" * 16, index=0)
    assert st.index == 0
    assert st.received == 16 and st.total == 16
    assert st.ready is True
    assert st.crc == 0xCAFEBABE
    assert st.address == 0x1000
    (mtype, data) = sock.sent_messages()[0]
    idx, offset, total = struct.unpack_from("<HII", data)
    assert (idx, offset, total) == (0, 0, 16)
    assert data[10:] == b"\x00" * 16


def test_upload_short_reply_raises():
    z, sock = make_client()
    sock.queue_reply(MsgType.BUFUPLOAD, b"\x00" * 10)
    with pytest.raises(ZenosProtocolError):
        z.upload(b"x")


def test_buffer_info():
    z, sock = make_client()
    sock.queue_reply(MsgType.BUFINFO, struct.pack("<HBIIQ", 1, 2, 256, 0xDEAD, 0x2000))
    info = z.buffer_info(1)
    assert info.index == 1
    assert info.state.name == "READY"
    assert info.length == 256
    assert info.address == 0x2000


def test_read_buffer_loops_until_length():
    z, sock = make_client()
    # Two BUFREAD replies of 2 bytes each make up the requested 4 bytes.
    sock.queue_reply(MsgType.BUFREAD, struct.pack("<HI", 0, 2) + b"ab")
    sock.queue_reply(MsgType.BUFREAD, struct.pack("<HI", 0, 2) + b"cd")
    assert z.read_buffer(0, length=4) == b"abcd"
    assert len(sock.sent_messages()) == 2


def test_read_buffer_stops_on_empty_chunk():
    z, sock = make_client()
    sock.queue_reply(MsgType.BUFREAD, struct.pack("<HI", 0, 0))  # got == 0
    assert z.read_buffer(0, length=8) == b""


# -- execute ------------------------------------------------------------------

def test_execute_clean_run():
    z, sock = make_client()
    sock.queue_reply(MsgType.EXECUTECODE, struct.pack("<BBQQQ", 0, 0, 999, 0x55, 0))
    r = z.execute(code_buf=0, out_buf=1, core=0)
    assert r.faulted is False
    assert r.ret == 0x55
    assert r.rdtsc == 999


def test_execute_rejects_too_many_breakpoints():
    from zenos_client import HwBreakpoint

    z, _ = make_client()
    bps = [HwBreakpoint.execute(a) for a in range(5)]
    with pytest.raises(ValueError):
        z.execute(code_buf=0, out_buf=1, breakpoints=bps)


# -- apply_ucode (integration across several requests) ------------------------

def test_apply_ucode_sequence():
    z, sock = make_client()
    # 1) BUFUPLOAD -> ready, address 0x4000
    sock.queue_reply(MsgType.BUFUPLOAD, struct.pack("<HIIBIQ", 0, 8, 8, 1, 0, 0x4000))
    # 2) READMSR patch level -> old revision
    sock.queue_reply(MsgType.READMSR, struct.pack("<Q", 0x0A000001))
    # 3) WRITEMSR patch loader -> ack
    sock.queue_reply(MsgType.WRITEMSR, b"")
    # 4) READMSR patch level -> new revision
    sock.queue_reply(MsgType.READMSR, struct.pack("<Q", 0x0A000002))

    old, new = z.apply_ucode(b"\x11" * 8, core=0)
    assert (old, new) == (0x0A000001, 0x0A000002)

    msgs = sock.sent_messages()
    assert [m[0] for m in msgs] == [
        int(MsgType.BUFUPLOAD),
        int(MsgType.READMSR),
        int(MsgType.WRITEMSR),
        int(MsgType.READMSR),
    ]
    # The loader write must target MSR 0xC0010020 with the uploaded buffer address.
    _core, index, value = struct.unpack("<IIQ", msgs[2][1])
    assert index == MSR_PATCH_LOADER
    assert value == 0x4000
    # Both reads target the patch-level MSR 0x8B.
    assert struct.unpack("<II", msgs[1][1])[1] == MSR_PATCH_LEVEL


# -- connection lifecycle -----------------------------------------------------

def test_close_is_idempotent():
    z, sock = make_client()
    z.close()
    assert sock.closed is True
    z.close()  # second close must not raise
