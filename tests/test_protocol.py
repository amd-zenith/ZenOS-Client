# SPDX-License-Identifier: GPL-2.0-or-later
"""Tests for the low-level ZMP framing in :mod:`zenos_client.protocol`."""
import struct

import pytest

from zenos_client.protocol import (
    DEFAULT_PORT,
    MAX_FRAME,
    ErrorCode,
    MsgType,
    StepStatus,
    decode_message,
    encode_message,
)


def test_default_port():
    assert DEFAULT_PORT == 23117


def test_encode_message_layout():
    frame = encode_message(MsgType.PING, b"hi")
    # u16 len || (u16 type || data), little-endian.
    assert frame == struct.pack("<HH", 4, int(MsgType.PING)) + b"hi"


def test_encode_message_empty_data():
    frame = encode_message(MsgType.OSINFO)
    assert frame == struct.pack("<HH", 2, int(MsgType.OSINFO))


def test_encode_accepts_plain_int_type():
    assert encode_message(0x0001, b"x") == encode_message(MsgType.PING, b"x")


def test_roundtrip_encode_decode():
    payload = b"\xde\xad\xbe\xef"
    frame = encode_message(MsgType.CPUID, payload)
    length = struct.unpack_from("<H", frame)[0]
    body = frame[2:]
    assert len(body) == length
    mtype, data = decode_message(body)
    assert mtype == int(MsgType.CPUID)
    assert data == payload


def test_encode_at_max_frame_ok():
    data = b"\x00" * (MAX_FRAME - 2)  # +2 for the type field == exactly MAX_FRAME
    frame = encode_message(MsgType.BUFUPLOAD, data)
    assert len(frame) == MAX_FRAME + 2  # +2 for the length prefix


def test_encode_over_max_frame_raises():
    data = b"\x00" * (MAX_FRAME - 1)  # body would be MAX_FRAME + 1
    with pytest.raises(ValueError):
        encode_message(MsgType.BUFUPLOAD, data)


def test_decode_too_short_raises():
    with pytest.raises(ValueError):
        decode_message(b"\x01")


def test_decode_empty_data():
    mtype, data = decode_message(struct.pack("<H", int(MsgType.PING)))
    assert mtype == int(MsgType.PING)
    assert data == b""


def test_msgtype_values_stable():
    # These are wire constants; a change here is a protocol break.
    assert MsgType.ERROR == 0x0000
    assert MsgType.PING == 0x0001
    assert MsgType.STEPSTOP == 0x000E


def test_errorcode_values_stable():
    assert ErrorCode.BAD_FRAME == 0x0002
    assert ErrorCode.EXEC_FAULT == 0x0004
    assert ErrorCode.BUFFER_NOT_READY == 0x0008


@pytest.mark.parametrize(
    "status,done",
    [
        (StepStatus.STARTING, False),
        (StepStatus.RUNNING, False),
        (StepStatus.PAUSED, False),
        (StepStatus.DONE_RET, True),
        (StepStatus.DONE_FAULT, True),
        (StepStatus.DONE_STOP, True),
        (StepStatus.SANDBOX_FAIL, True),
    ],
)
def test_stepstatus_done(status, done):
    assert status.done is done
