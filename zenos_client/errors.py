# SPDX-License-Identifier: GPL-2.0-or-later
"""Exceptions raised by the ZenOS client."""
from __future__ import annotations

from .protocol import ErrorCode


class ZenosError(Exception):
    """Base class for every error raised by this package."""


class ZenosConnectionError(ZenosError):
    """The transport failed (refused, reset, timed out, or peer closed)."""


class ZenosProtocolError(ZenosError):
    """A response was malformed or did not match the request."""


class ZenosRemoteError(ZenosError):
    """The device answered with an ERROR message."""

    def __init__(self, code, message=None):
        self.code = code
        try:
            self.code_name = ErrorCode(code).name
        except ValueError:
            self.code_name = "UNKNOWN"
        super().__init__(message or "device error 0x%04x (%s)" % (code, self.code_name))


class BadFrameError(ZenosRemoteError):
    """The frame was malformed or too short to parse (ERROR code 0x0002)."""


class BadParameterError(ZenosRemoteError):
    """A command parameter is missing, malformed, or out of range (ERROR code 0x0003)."""


class ExecutionFaultError(ZenosRemoteError):
    """A sandboxed operation raised a CPU exception, e.g. #GP (ERROR code 0x0004).

    Raised by any command that runs code on the CPU under the fault sandbox --
    MSR access, microcode load, and (later) arbitrary code execution.
    """


class ServiceUnavailableError(ZenosRemoteError):
    """A required device service/protocol is unavailable (ERROR code 0x0005)."""


class BadCoreError(ZenosRemoteError):
    """The target core is invalid or unreachable (ERROR code 0x0006)."""


class BadBufferError(ZenosRemoteError):
    """The buffer index is out of range (ERROR code 0x0007)."""


class BufferNotReadyError(ZenosRemoteError):
    """The buffer is empty or incomplete (ERROR code 0x0008)."""


class ExecTimeoutError(ZenosRemoteError):
    """A sandboxed run exceeded its timeout; the device recovered the core in place
    (an NMI the fault sandbox unwinds), so it takes the next run (ERROR code 0x0009).
    """


class CoreWedgedError(ZenosRemoteError):
    """The core is wedged (ERROR code 0x000A): a run hung it and recovery failed.

    The device refuses every later request for that core with this error, and MPINFO
    reports it not ``healthy``, until the machine is reset.
    """


_REMOTE = {
    ErrorCode.BAD_FRAME: BadFrameError,
    ErrorCode.BAD_PARAM: BadParameterError,
    ErrorCode.EXEC_FAULT: ExecutionFaultError,
    ErrorCode.UNAVAILABLE: ServiceUnavailableError,
    ErrorCode.BAD_CORE: BadCoreError,
    ErrorCode.BAD_BUFFER: BadBufferError,
    ErrorCode.BUFFER_NOT_READY: BufferNotReadyError,
    ErrorCode.EXEC_TIMEOUT: ExecTimeoutError,
    ErrorCode.CORE_WEDGED: CoreWedgedError,
}


def remote_error(code):
    """Return the most specific :class:`ZenosRemoteError` for ``code``."""
    return _REMOTE.get(code, ZenosRemoteError)(code)
