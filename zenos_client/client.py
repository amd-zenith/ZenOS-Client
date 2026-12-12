# SPDX-License-Identifier: GPL-2.0-or-later
"""Synchronous TCP client for the ZenOS Message Protocol (ZMP)."""
from __future__ import annotations

import socket
import struct

from . import protocol
from .errors import ZenosConnectionError, ZenosProtocolError, remote_error
from .protocol import (
    DEFAULT_PORT,
    EXEC_FLAG_STEP,
    MAX_HW_BREAKPOINTS,
    MSR_PATCH_LEVEL,
    MSR_PATCH_LOADER,
    BufferState,
    MsgType,
    encode_message,
)
from .types import (
    BufferInfo,
    BufferStatus,
    CpuInfo,
    ExecResult,
    MemoryMap,
    MpInfo,
    OsInfo,
    RegisterState,
    StepState,
    TraceRecord,
    parse_trace,
)

_U16_MASK = 0xFFFF
_U32_MASK = 0xFFFFFFFF
_U64_MASK = 0xFFFFFFFFFFFFFFFF


class ZenosClient:
    """A connection to a ZenOS device's ZMP server.

    One connection carries any number of request/response exchanges. Use it as a
    context manager::

        with ZenosClient("192.168.2.209") as z:
            print(z.os_info())
            print(hex(z.read_msr(0x8B)))   # microcode patch level
    """

    def __init__(self, host, port=DEFAULT_PORT, timeout=10.0):
        self.host = host
        self.port = port
        self.timeout = timeout
        self._sock = None
        self._step_core = 0

    # -- connection management ------------------------------------------------

    def connect(self) -> "ZenosClient":
        """Open the TCP connection (idempotent). Returns ``self``."""
        if self._sock is not None:
            return self
        try:
            self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
            self._sock.settimeout(self.timeout)
        except OSError as e:
            raise ZenosConnectionError(
                "cannot connect to %s:%d: %s" % (self.host, self.port, e)
            ) from e
        return self

    def close(self) -> None:
        """Close the connection (idempotent)."""
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def __enter__(self):
        return self.connect()

    def __exit__(self, *_exc):
        self.close()

    # -- low-level transport --------------------------------------------------

    def _recv_exact(self, n):
        buf = bytearray()
        while len(buf) < n:
            try:
                chunk = self._sock.recv(n - len(buf))
            except OSError as e:
                raise ZenosConnectionError("recv failed: %s" % e) from e
            if not chunk:
                raise ZenosConnectionError("peer closed after %d/%d bytes" % (len(buf), n))
            buf += chunk
        return bytes(buf)

    def _request(self, mtype, data=b""):
        """Send a message and return the reply ``data``.

        Raises :class:`ZenosRemoteError` (or a subclass) if the device answers
        with an ERROR message, or :class:`ZenosProtocolError` on a type mismatch.
        """
        if self._sock is None:
            raise ZenosConnectionError("not connected")
        try:
            self._sock.sendall(encode_message(mtype, data))
        except OSError as e:
            raise ZenosConnectionError("send failed: %s" % e) from e

        (length,) = struct.unpack("<H", self._recv_exact(2))
        rtype, rdata = protocol.decode_message(self._recv_exact(length))

        if rtype == MsgType.ERROR:
            code = struct.unpack_from("<H", rdata)[0] if len(rdata) >= 2 else -1
            raise remote_error(code)
        if rtype != mtype:
            raise ZenosProtocolError(
                "expected reply type 0x%04x, got 0x%04x" % (int(mtype), rtype)
            )
        return rdata

    # -- commands -------------------------------------------------------------

    def ping(self, payload=b"ping"):
        """Round-trip ``payload`` through the device; returns the echoed bytes."""
        payload = bytes(payload)
        echoed = self._request(MsgType.PING, payload)
        if echoed != payload:
            raise ZenosProtocolError("PING payload mismatch")
        return echoed

    def os_info(self) -> OsInfo:
        """Return device and protocol information."""
        return OsInfo.from_bytes(self._request(MsgType.OSINFO))

    def mp_info(self) -> MpInfo:
        """Return the processor topology."""
        return MpInfo.from_bytes(self._request(MsgType.MPINFO))

    def cpuid(self) -> CpuInfo:
        """Return CPU identity (vendor, family/model/stepping)."""
        return CpuInfo.from_bytes(self._request(MsgType.CPUID))

    def mem_map(self) -> MemoryMap:
        """Return the device's UEFI memory map (ZMP MEMMAP).

        A :class:`~zenos_client.types.MemoryMap` of
        :class:`~zenos_client.types.MemoryRegion` descriptors; ``.truncated`` is True if
        the device had more than fit one frame.
        """
        return MemoryMap.from_bytes(self._request(MsgType.MEMMAP))

    def read_msr(self, index: int, core: int = 0) -> int:
        """Read MSR ``index`` on processor ``core`` (default 0, the BSP).

        Raises :class:`~zenos_client.errors.ExecutionFaultError` if the access raises a CPU
        exception (e.g. #GP for an invalid index), or
        :class:`~zenos_client.errors.BadCoreError` if the core is invalid/unreachable.
        """
        data = self._request(MsgType.READMSR, struct.pack("<II", core & _U32_MASK, index & _U32_MASK))
        if len(data) < 8:
            raise ZenosProtocolError("READMSR reply too short: %d bytes" % len(data))
        (value,) = struct.unpack_from("<Q", data)
        return value

    def write_msr(self, index: int, value: int, core: int = 0) -> None:
        """Write ``value`` to MSR ``index`` on processor ``core`` (default 0, BSP).

        Raises :class:`~zenos_client.errors.ExecutionFaultError` if the access faults, or
        :class:`~zenos_client.errors.BadCoreError` if the core is invalid/unreachable.
        """
        self._request(
            MsgType.WRITEMSR,
            struct.pack("<IIQ", core & _U32_MASK, index & _U32_MASK, value & _U64_MASK),
        )

    def get_regs(self, core: int = 0) -> RegisterState:
        """Return processor ``core``'s last captured fault state.

        The registers come from the most recent sandboxed operation that faulted
        on ``core`` (e.g. a #GP from an invalid :meth:`read_msr`). ``.captured`` is
        False if nothing has faulted on that core since boot. GETREGS reads latched
        state and never runs code on the core, so it works even if the core wedged.

        Raises :class:`~zenos_client.errors.BadCoreError` if ``core`` is out of range.
        """
        data = self._request(MsgType.GETREGS, struct.pack("<I", core & _U32_MASK))
        return RegisterState.from_bytes(data)

    def execute(self, code_buf: int, out_buf: int, core: int = 0,
                timeout_us: int = 0, flags: int = 0, step: bool = False,
                breakpoints=None) -> ExecResult:
        """Run the code in buffer ``code_buf`` on processor ``core``.

        ``code_buf`` must be a fully uploaded buffer; the code is entered with a
        pointer to its exec-context in RAX and may write bulk output into
        ``out_buf`` (a different buffer, cleared first), which you read back with
        :meth:`read_buffer`. ``timeout_us`` bounds an AP run (0 = device default).
        Returns an :class:`~zenos_client.types.ExecResult`; a caught CPU exception is
        reported via ``.faulted`` / ``.regs``, not raised.

        With ``step=True`` the code is single-stepped and ``out_buf`` receives a
        register trace instead of the code's output; read it with :meth:`read_trace`.

        ``breakpoints`` is an optional list of up to 4
        :class:`~zenos_client.types.HwBreakpoint` loaded into DR0-DR3 for the run; a hit is
        reported like a caught fault (``.faulted``, ``.vector`` == 1) and ``.dr6_hits``
        says which fired. Hardware breakpoints cannot be combined with ``step``.

        Raises :class:`~zenos_client.errors.BadBufferError` (bad index),
        :class:`~zenos_client.errors.BufferNotReadyError` (code buffer incomplete),
        :class:`~zenos_client.errors.BadParameterError` (e.g. code_buf == out_buf, step with
        breakpoints, too many breakpoints), or :class:`~zenos_client.errors.BadCoreError`.
        """
        if step:
            flags |= EXEC_FLAG_STEP
        req = struct.pack("<IHHII", core & _U32_MASK, code_buf & 0xFFFF,
                          out_buf & 0xFFFF, timeout_us & _U32_MASK, flags & _U32_MASK)
        if breakpoints:
            if len(breakpoints) > MAX_HW_BREAKPOINTS:
                raise ValueError("at most %d hardware breakpoints" % MAX_HW_BREAKPOINTS)
            req += struct.pack("<B", len(breakpoints))
            for bp in breakpoints:
                req += struct.pack("<QBB", bp.addr & _U64_MASK, bp.rw & 0xFF, bp.length & 0xFF)
        data = self._request(MsgType.EXECUTECODE, req)
        return ExecResult.from_bytes(data, core)

    def read_trace(self, out_buf: int) -> "list[TraceRecord]":
        """Read and parse the single-step trace from ``out_buf`` after an
        ``execute(..., step=True)`` run. Returns a list of
        :class:`~zenos_client.types.TraceRecord`, one per stepped instruction."""
        return parse_trace(self.read_buffer(out_buf))

    def step_start(self, code_buf: int, out_buf: int, core: int = 0) -> StepState:
        """Begin an interactive single-step session: run ``code_buf`` on ``core`` (an AP),
        paused at the first instruction. Returns the paused :class:`~zenos_client.types.StepState`.
        One session at a time; ``read_msr``/``write_msr``/``execute`` are refused while it
        is active. Pair with :meth:`step_one` and :meth:`step_stop`.
        """
        self._step_core = core
        req = struct.pack("<IHH", core & _U32_MASK, code_buf & 0xFFFF, out_buf & 0xFFFF)
        return StepState.from_bytes(self._request(MsgType.STEPSTART, req), core)

    def step_one(self, budget: int = 1) -> StepState:
        """Run ``budget`` instructions (default 1) on the paused session, then pause again.
        Returns the new :class:`~zenos_client.types.StepState` (``.paused``, or ``.done`` if the
        code finished within the batch)."""
        req = struct.pack("<Q", budget & _U64_MASK)
        return StepState.from_bytes(self._request(MsgType.STEPONE, req), self._step_core)

    def step_stop(self) -> int:
        """End the interactive session and tear it down. Returns 0 on a clean stop, or
        nonzero if the AP could not be reclaimed (wedged; power-cycle needed)."""
        data = self._request(MsgType.STEPSTOP)
        return struct.unpack_from("<I", data)[0] if len(data) >= 4 else -1

    def upload(self, data: bytes, index: int = 0, offset: int = 0, total=None) -> BufferStatus:
        """Store ``data`` into device buffer ``index``.

        Single-shot by default (the whole blob in one message). For a chunked
        upload, call repeatedly with increasing ``offset`` and a fixed ``total``
        (defaults to ``len(data)`` when ``offset`` is 0). Returns the buffer's
        status; ``.ready`` is True and ``.crc`` is the device-computed CRC32 once
        every byte has arrived.
        """
        data = bytes(data)
        if total is None:
            total = len(data) if offset == 0 else len(data) + offset
        payload = struct.pack("<HII", index & 0xFFFF, offset, total) + data
        reply = self._request(MsgType.BUFUPLOAD, payload)
        if len(reply) < 23:
            raise ZenosProtocolError("BUFUPLOAD reply too short: %d bytes" % len(reply))
        idx, received, tot, ready, crc, address = struct.unpack_from("<HIIBIQ", reply)
        return BufferStatus(index=idx, received=received, total=tot,
                            ready=bool(ready), crc=crc, address=address)

    def upload_blob(self, data: bytes, index: int = 0, chunk: int = 0) -> BufferStatus:
        """Upload a whole blob, optionally in ``chunk``-byte pieces (0 = one shot)."""
        data = bytes(data)
        total = len(data)
        if chunk <= 0 or chunk >= total:
            return self.upload(data, index=index, offset=0, total=total)
        status = None
        for off in range(0, total, chunk):
            status = self.upload(data[off:off + chunk], index=index, offset=off, total=total)
        assert status is not None  # 0 < chunk < total above guarantees at least one chunk
        return status

    def buffer_info(self, index: int = 0) -> BufferInfo:
        """Return the state of device buffer ``index``."""
        reply = self._request(MsgType.BUFINFO, struct.pack("<H", index & 0xFFFF))
        if len(reply) < 19:
            raise ZenosProtocolError("BUFINFO reply too short: %d bytes" % len(reply))
        idx, state, length, crc, address = struct.unpack_from("<HBIIQ", reply)
        return BufferInfo(index=idx, state=BufferState(state), length=length,
                          crc=crc, address=address)

    def read_buffer(self, index: int = 0, offset: int = 0, length=None) -> bytes:
        """Read back the contents of device buffer ``index``.

        Defaults to reading all stored bytes from ``offset``. The device returns at
        most one frame per request, so this loops until ``length`` bytes are read.
        """
        if length is None:
            length = max(0, self.buffer_info(index).length - offset)
        out = bytearray()
        remaining = length
        pos = offset
        while remaining > 0:
            req = struct.pack("<HII", index & 0xFFFF, pos, remaining)
            reply = self._request(MsgType.BUFREAD, req)
            if len(reply) < 6:
                raise ZenosProtocolError("BUFREAD reply too short: %d bytes" % len(reply))
            _idx, got = struct.unpack_from("<HI", reply)
            chunk = reply[6:6 + got]
            if got == 0 or not chunk:
                break  # nothing more available
            out += chunk
            pos += got
            remaining -= got
        return bytes(out)

    def apply_ucode(self, patch: bytes, core: int = 0, buffer: int = 0):
        """Apply an AMD microcode ``patch`` blob on processor ``core`` (default BSP).

        A convenience built entirely from primitives: upload the blob to a device
        buffer, then on ``core`` read the patch level (MSR 0x8B), write the buffer
        address to the patch-loader MSR (0xC0010020), and read the level again.
        Returns ``(old_rev, new_rev)``; a rejected/non-matching patch leaves the
        level unchanged (``new_rev == old_rev``).

        Raises :class:`~zenos_client.errors.ExecutionFaultError` if the load faults, or
        :class:`~zenos_client.errors.BadCoreError` if the core is invalid/unreachable.
        """
        status = self.upload(patch, index=buffer)
        if not status.ready:
            raise ZenosProtocolError("buffer %d not ready after upload" % buffer)
        old_rev = self.read_msr(MSR_PATCH_LEVEL, core=core)
        self.write_msr(MSR_PATCH_LOADER, status.address, core=core)
        new_rev = self.read_msr(MSR_PATCH_LEVEL, core=core)
        return old_rev, new_rev
