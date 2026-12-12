# SPDX-License-Identifier: GPL-2.0-or-later
"""Low-level ZMP wire protocol: message types, error codes, and framing.

See ``Doc/zmp.md`` for the authoritative specification. A frame on the wire is a
u16 little-endian length prefix followed by that many message bytes; a message is
a u16 little-endian ``type`` followed by type-specific ``data``.
"""
from __future__ import annotations

import enum
import struct

#: TCP port the ZenOS ZMP server listens on.
DEFAULT_PORT = 23117

#: Maximum message size the device accepts (bytes, excluding the length prefix).
MAX_FRAME = 32768


class MsgType(enum.IntEnum):
    """ZMP message types (the ``type`` field, u16 little-endian)."""

    ERROR = 0x0000
    PING = 0x0001
    OSINFO = 0x0002
    MPINFO = 0x0003
    CPUID = 0x0004
    BUFUPLOAD = 0x0005
    BUFINFO = 0x0006
    BUFREAD = 0x0007
    READMSR = 0x0008
    WRITEMSR = 0x0009
    GETREGS = 0x000A
    EXECUTECODE = 0x000B
    STEPSTART = 0x000C
    STEPONE = 0x000D
    STEPSTOP = 0x000E
    MEMMAP = 0x000F


class ErrorCode(enum.IntEnum):
    """ZMP ERROR codes (the data of an ERROR message, u16 little-endian)."""

    UNKNOWN_TYPE = 0x0001
    BAD_FRAME = 0x0002
    BAD_PARAM = 0x0003
    EXEC_FAULT = 0x0004
    UNAVAILABLE = 0x0005
    BAD_CORE = 0x0006
    BAD_BUFFER = 0x0007
    BUFFER_NOT_READY = 0x0008
    EXEC_TIMEOUT = 0x0009
    CORE_WEDGED = 0x000A


class BufferState(enum.IntEnum):
    """State of a device upload buffer (BUFINFO)."""

    EMPTY = 0
    FILLING = 1
    READY = 2


class StepStatus(enum.IntEnum):
    """State of an interactive single-step session (STEPSTART/STEPONE replies)."""

    STARTING = 0
    RUNNING = 1
    PAUSED = 2        # paused at an instruction; registers valid; step again
    DONE_RET = 3      # the code returned (ret valid)
    DONE_FAULT = 4    # the code faulted (registers = fault state)
    DONE_STOP = 5     # aborted by STEPSTOP
    SANDBOX_FAIL = 6  # the fault sandbox did not come up on the core

    @property
    def done(self) -> bool:
        return self >= StepStatus.DONE_RET


#: Per-core ``flags`` bits reported by MPINFO.
CORE_FLAG_BSP = 0x1
CORE_FLAG_ENABLED = 0x2
CORE_FLAG_HEALTHY = 0x4

#: EXECUTECODE flag bits (the request's ``flags`` field).
EXEC_FLAG_STEP = 0x1   # trace single-step: record a per-instruction register trace

#: Hardware-breakpoint access types (HwBreakpoint.rw / DR7 R/W encoding).
BP_RW_EXEC = 0    # break on instruction execution at the address
BP_RW_WRITE = 1   # break on data write to the address
BP_RW_RW = 3      # break on data read or write to the address

#: Maximum simultaneous hardware breakpoints (DR0-DR3).
MAX_HW_BREAKPOINTS = 4

#: Device routine ids callable by uploaded code through the routine gate. The code
#: reads the gate address from the exec-context (offset 88) and calls it with the id in
#: RAX, RCX = context, RDX = arg1, R8 = arg2; the result comes back in RAX.
ROUTINE_TIMESTAMP = 0x0001   # () -> rdtsc timestamp
ROUTINE_READ_MSR = 0x0002    # (index) -> MSR value
ROUTINE_WRITE_MSR = 0x0003   # (index, value) -> 0
ROUTINE_IBS_SUPPORTED = 0x0100  # () -> 1 if IBS available, else 0
ROUTINE_IBS_CLEAR = 0x0101      # () -> 0
ROUTINE_IBS_SET_OFFSET = 0x0102  # (offset) -> 0
ROUTINE_IBS_START = 0x0103      # () -> 0
ROUTINE_IBS_STORE = 0x0104      # (dest) -> bytes written (0 if no valid sample)
ROUTINE_IBS_FEATURES = 0x0105   # () -> CPUID Fn8000_001B EAX (0 if no IBS, or older ZenOS)
ROUTINE_IBS_STORE_EX = 0x0106   # (dest, cap) -> bytes written (0 if no valid sample or cap short)

#: Size of one stored IBS sample (7 raw MSRs); see IbsEvent.
IBS_EVENT_SIZE = 7 * 8

#: Size and version of one extended IBS sample (IBS_STORE_EX); see IbsEvent.from_ex_bytes.
IBS_EVENT_EX_SIZE = 16 + 10 * 8
IBS_EVENT_EX_VERSION = 1


class IbsFeature(enum.IntFlag):
    """IBS capability flags: CPUID Fn8000_001B EAX, as returned by IBS_FEATURES."""

    FFV = 1 << 0                  # feature flags valid
    FETCH_SAM = 1 << 1            # fetch sampling
    OP_SAM = 1 << 2               # op sampling
    RD_WR_OP_CNT = 1 << 3         # IbsOpCurCnt is read/write
    OP_CNT = 1 << 4               # op counting mode (IbsOpCntCtl)
    BRN_TRGT = 1 << 5             # IBS_BR_TARGET
    OP_CNT_EXT = 1 << 6           # IbsOpMaxCnt[26:20]
    RIP_INVALID_CHK = 1 << 7      # IbsRipInvalid
    OP_BRN_FUSE = 1 << 8          # IbsOpBrnFuse
    FETCH_CTL_EXTD = 1 << 9       # IC_IBS_EXTD_CTL (ITLB refill latency)
    OP_DATA4 = 1 << 10            # IBS_OP_DATA4
    L3_MISS_FILTERING = 1 << 11   # Zen 4: L3MissOnly, DataSrcHi

#: Offset of the routine gate pointer within the exec-context (for blob authors).
EXEC_CTX_ROUTINE_GATE_OFFSET = 88

#: AMD MSRs used to apply microcode (via the generic READMSR/WRITEMSR commands).
MSR_PATCH_LEVEL = 0x8B          # RDMSR: current microcode patch level
MSR_PATCH_LOADER = 0xC0010020   # WRMSR: physical address of the patch to load


def encode_message(mtype, data=b""):
    """Frame a message for the wire: ``u16 len || (u16 type || data)`` (LE)."""
    body = struct.pack("<H", int(mtype)) + bytes(data)
    if len(body) > MAX_FRAME:
        raise ValueError("message too large: %d > %d" % (len(body), MAX_FRAME))
    return struct.pack("<H", len(body)) + body


def decode_message(body):
    """Split a frame body (without the length prefix) into ``(type, data)``."""
    if len(body) < 2:
        raise ValueError("message too short: %d bytes" % len(body))
    (mtype,) = struct.unpack_from("<H", body)
    return mtype, body[2:]
