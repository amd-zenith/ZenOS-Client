# SPDX-License-Identifier: GPL-2.0-or-later
"""Tests for error mapping in :mod:`zenos_client.errors`."""
import pytest

from zenos_client.errors import (
    BadBufferError,
    BadCoreError,
    BadFrameError,
    BadParameterError,
    BufferNotReadyError,
    CoreWedgedError,
    ExecTimeoutError,
    ExecutionFaultError,
    ServiceUnavailableError,
    ZenosRemoteError,
    remote_error,
)
from zenos_client.protocol import ErrorCode


@pytest.mark.parametrize(
    "code,cls",
    [
        (ErrorCode.BAD_FRAME, BadFrameError),
        (ErrorCode.BAD_PARAM, BadParameterError),
        (ErrorCode.EXEC_FAULT, ExecutionFaultError),
        (ErrorCode.UNAVAILABLE, ServiceUnavailableError),
        (ErrorCode.BAD_CORE, BadCoreError),
        (ErrorCode.BAD_BUFFER, BadBufferError),
        (ErrorCode.BUFFER_NOT_READY, BufferNotReadyError),
        (ErrorCode.EXEC_TIMEOUT, ExecTimeoutError),
        (ErrorCode.CORE_WEDGED, CoreWedgedError),
    ],
)
def test_remote_error_maps_to_subclass(code, cls):
    err = remote_error(code)
    assert isinstance(err, cls)
    assert isinstance(err, ZenosRemoteError)
    assert err.code == int(code)
    assert err.code_name == code.name


def test_remote_error_unknown_code():
    err = remote_error(0x9999)
    assert type(err) is ZenosRemoteError
    assert err.code == 0x9999
    assert err.code_name == "UNKNOWN"
    assert "0x9999" in str(err)


def test_remote_error_message_has_code_name():
    err = remote_error(ErrorCode.EXEC_FAULT)
    assert "EXEC_FAULT" in str(err)


def test_custom_message_is_preserved():
    err = ZenosRemoteError(ErrorCode.BAD_CORE, "core 9 is offline")
    assert str(err) == "core 9 is offline"
    assert err.code_name == "BAD_CORE"
