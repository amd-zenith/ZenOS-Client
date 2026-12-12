# SPDX-License-Identifier: GPL-2.0-or-later
"""ZenOS client: a Python interface to the ZenOS Message Protocol (ZMP)."""
from __future__ import annotations

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _pkg_version

from .client import ZenosClient
from .errors import (
    BadBufferError,
    BadCoreError,
    BadFrameError,
    BadParameterError,
    BufferNotReadyError,
    CoreWedgedError,
    ExecTimeoutError,
    ExecutionFaultError,
    ServiceUnavailableError,
    ZenosConnectionError,
    ZenosError,
    ZenosProtocolError,
    ZenosRemoteError,
)
from .protocol import (
    BP_RW_EXEC,
    BP_RW_RW,
    BP_RW_WRITE,
    DEFAULT_PORT,
    EXEC_FLAG_STEP,
    MAX_HW_BREAKPOINTS,
    BufferState,
    ErrorCode,
    IbsFeature,
    MsgType,
    StepStatus,
)
from .types import (
    BufferInfo,
    BufferStatus,
    CoreInfo,
    CpuInfo,
    ExecResult,
    HwBreakpoint,
    IbsEvent,
    MemoryMap,
    MemoryRegion,
    MpInfo,
    OsInfo,
    RegisterState,
    StepState,
    TraceRecord,
    parse_trace,
)

try:
    #: Package version, resolved from the installed distribution metadata. The
    #: distribution version itself is derived from git tags at build time
    #: (see ``[tool.hatch.version]`` in ``pyproject.toml``).
    __version__ = _pkg_version("zenos-client")
except PackageNotFoundError:  # running from a source tree that was never installed
    __version__ = "0.0.0+unknown"

__all__ = [
    "ZenosClient",
    "DEFAULT_PORT",
    "EXEC_FLAG_STEP",
    "MsgType",
    "ErrorCode",
    "OsInfo",
    "CpuInfo",
    "MpInfo",
    "MemoryMap",
    "MemoryRegion",
    "CoreInfo",
    "RegisterState",
    "ExecResult",
    "TraceRecord",
    "parse_trace",
    "IbsEvent",
    "IbsFeature",
    "StepState",
    "StepStatus",
    "HwBreakpoint",
    "BP_RW_EXEC",
    "BP_RW_WRITE",
    "BP_RW_RW",
    "MAX_HW_BREAKPOINTS",
    "ZenosError",
    "ZenosConnectionError",
    "ZenosProtocolError",
    "ZenosRemoteError",
    "BadFrameError",
    "BadParameterError",
    "ExecutionFaultError",
    "ServiceUnavailableError",
    "BadCoreError",
    "BadBufferError",
    "BufferNotReadyError",
    "ExecTimeoutError",
    "CoreWedgedError",
    "BufferState",
    "BufferStatus",
    "BufferInfo",
]
