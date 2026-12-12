# SPDX-License-Identifier: GPL-2.0-or-later
"""Parsed, typed representations of ZMP responses."""
from __future__ import annotations

import datetime
import struct
from dataclasses import asdict, dataclass
from typing import List, Optional

from .protocol import (
    CORE_FLAG_BSP,
    CORE_FLAG_ENABLED,
    CORE_FLAG_HEALTHY,
    IBS_EVENT_EX_VERSION,
    BufferState,
    IbsFeature,
    StepStatus,
)

# apic_id (u64), flags, package, core, thread (u32 each) -> 24 bytes.
_MP_RECORD = struct.Struct("<QIIII")


@dataclass(frozen=True)
class OsInfo:
    """Device and protocol information (ZMP OSINFO)."""

    zmp_version: int
    major: int
    minor: int
    patch: int
    build_year: int
    build_month: int
    build_day: int

    @property
    def version(self) -> str:
        """ZenOS version as ``"major.minor.patch"``."""
        return "%d.%d.%d" % (self.major, self.minor, self.patch)

    @property
    def build_date(self) -> datetime.date:
        return datetime.date(self.build_year, self.build_month, self.build_day)

    @classmethod
    def from_bytes(cls, data: bytes) -> "OsInfo":
        if len(data) < 8:
            raise ValueError("OSINFO too short: %d bytes" % len(data))
        zmpv, major, minor, patch, year, month, day = struct.unpack_from("<BBBBHBB", data)
        return cls(zmpv, major, minor, patch, year, month, day)


@dataclass(frozen=True)
class CpuInfo:
    """CPU identity (ZMP CPUID)."""

    vendor: str
    signature: int
    family: int
    model: int
    stepping: int

    @classmethod
    def from_bytes(cls, data: bytes) -> "CpuInfo":
        if len(data) < 20:
            raise ValueError("CPUID too short: %d bytes" % len(data))
        vendor = data[:12].decode("ascii", errors="replace")
        signature, family, model, stepping = struct.unpack_from("<IHBB", data, 12)
        return cls(vendor, signature, family, model, stepping)


@dataclass(frozen=True)
class CoreInfo:
    """One logical processor (an entry of ZMP MPINFO).

    ``index`` is the processor number used by future per-core commands.
    """

    index: int
    apic_id: int
    flags: int
    package: int
    core: int
    thread: int

    @property
    def is_bsp(self) -> bool:
        return bool(self.flags & CORE_FLAG_BSP)

    @property
    def enabled(self) -> bool:
        return bool(self.flags & CORE_FLAG_ENABLED)

    @property
    def healthy(self) -> bool:
        return bool(self.flags & CORE_FLAG_HEALTHY)


@dataclass(frozen=True)
class BufferStatus:
    """Result of a BUFUPLOAD: how much of a buffer is filled, its CRC and address."""

    index: int
    received: int
    total: int
    ready: bool
    crc: int
    address: int   # device (identity-mapped, i.e. physical) address, 0 if unallocated


@dataclass(frozen=True)
class BufferInfo:
    """State of a device upload buffer (BUFINFO)."""

    index: int
    state: BufferState
    length: int
    crc: int
    address: int   # device (identity-mapped, i.e. physical) address, 0 if unallocated


# FAULT_INFO on the wire: 27 packed u64 fields, little-endian. Keep this in sync
# with Src/Fault/Fault.h (the device serializes the struct verbatim).
_FAULT_STRUCT = struct.Struct("<27Q")

_VECTOR_NAMES = {
    0: "#DE", 1: "#DB", 3: "#BP", 4: "#OF", 5: "#BR", 6: "#UD", 7: "#NM",
    8: "#DF", 10: "#TS", 11: "#NP", 12: "#SS", 13: "#GP", 14: "#PF",
    16: "#MF", 17: "#AC", 18: "#MC", 19: "#XM",
}


@dataclass(frozen=True)
class RegisterState:
    """A core's last captured fault state (ZMP GETREGS).

    ``captured`` is False until a sandboxed operation has faulted on this core
    since boot; all register fields are 0 in that case. For a #PF, ``cr2`` holds
    the faulting address.
    """

    core: int
    captured: bool
    vector: int
    error_code: int
    rip: int
    rflags: int
    rax: int
    rbx: int
    rcx: int
    rdx: int
    rsi: int
    rdi: int
    rbp: int
    rsp: int
    r8: int
    r9: int
    r10: int
    r11: int
    r12: int
    r13: int
    r14: int
    r15: int
    cr0: int
    cr2: int
    cr3: int
    cr4: int
    cs: int
    ss: int

    @property
    def vector_name(self) -> str:
        """Short mnemonic for the fault vector, e.g. ``"#GP"``."""
        return _VECTOR_NAMES.get(self.vector, "#??")

    @classmethod
    def from_block(cls, block: bytes, core: int) -> "RegisterState":
        """Parse a bare FAULT_INFO block (27 u64, no leading core)."""
        if len(block) < _FAULT_STRUCT.size:
            raise ValueError("register block too short: need %d, got %d"
                             % (_FAULT_STRUCT.size, len(block)))
        fields = _FAULT_STRUCT.unpack_from(block, 0)
        return cls(core, bool(fields[0]), *fields[1:])

    @classmethod
    def from_bytes(cls, data: bytes) -> "RegisterState":
        """Parse a GETREGS reply ``[u32 core][FAULT_INFO]``."""
        if len(data) < 4:
            raise ValueError("GETREGS too short: %d bytes" % len(data))
        (core,) = struct.unpack_from("<I", data)
        return cls.from_block(data[4:], core)


# One single-step trace record: 18 u64 (rip, rflags, then the 16 GPRs). Keep in sync
# with Src/Fault/Fault.h (FAULT_TRACE_RECORD_SIZE and field order).
_TRACE_REC = struct.Struct("<18Q")
_TRACE_HDR = struct.Struct("<II")  # [u32 count][u32 record_size]


@dataclass(frozen=True)
class TraceRecord:
    """One instruction's register snapshot from a trace single-step run.

    ``rip`` is the instruction pointer at the step (before that instruction runs).
    """

    rip: int
    rflags: int
    rax: int
    rbx: int
    rcx: int
    rdx: int
    rsi: int
    rdi: int
    rbp: int
    rsp: int
    r8: int
    r9: int
    r10: int
    r11: int
    r12: int
    r13: int
    r14: int
    r15: int


def parse_trace(data: bytes) -> List[TraceRecord]:
    """Parse a trace buffer ``[u32 count][u32 record_size][records...]`` (from an
    EXECUTECODE STEP run, read back with ``read_buffer``) into TraceRecords."""
    if len(data) < _TRACE_HDR.size:
        return []
    count, rec_size = _TRACE_HDR.unpack_from(data, 0)
    if rec_size < _TRACE_REC.size:
        return []
    out = []
    off = _TRACE_HDR.size
    for _ in range(count):
        if off + rec_size > len(data):
            break
        out.append(TraceRecord(*_TRACE_REC.unpack_from(data, off)))
        off += rec_size
    return out


# A stored IBS sample: 7 raw MSRs (see Src/Exec/ExecIbs.c): IBS_OP_CTL, IBS_OP_RIP,
# IBS_OP_DATA, IBS_OP_DATA2, IBS_OP_DATA3, IBS_DC_LIN_ADDR, IBS_DC_PHYS_ADDR.
_IBS_REC = struct.Struct("<7Q")

# An extended sample (IBS_STORE_EX): [u16 version][u16 size][u32 present][u64 features],
# then 10 u64 slots: the 7 MSRs above, IBS_BR_TARGET, IBS_OP_DATA4, IBS_CTL. Slot n holds
# data only if bit n of `present` is set (the CPU lacks the register otherwise).
_IBS_EX_HDR = struct.Struct("<HHIQ")
_IBS_EX_SLOTS = struct.Struct("<10Q")

#: IBS_OP_DATA2 DataSrc names for Family 17h (PPR 54945). The hardware reports a source
#: only for loads that miss both L1D and L2; other encodings are reserved.
IBS_DATA_SOURCES = {
    0: "none",
    2: "cache (another core)",
    3: "DRAM",
    4: "remote cache",
    7: "MMIO/config/PCI/APIC",
}

#: IbsEvent.access_space values: how the sampled op's data address was reported.
IBS_SPACE_NONE = "none"          # no data address (not a load/store, or not reported)
IBS_SPACE_LINEAR = "linear"      # IbsDcLinAddrValid: a normal linear (and maybe physical) address
IBS_SPACE_INTERNAL = "internal"  # only IbsDcPhyAddrValid: seen on microcode accesses to a
                                 # non-linear space; the "physical" value is a small offset

# Decoded properties included in IbsEvent.to_dict(), in output order.
_IBS_DECODED = (
    "op_valid", "microcode", "op_rip", "rip_invalid", "load", "store", "access_space",
    "dc_lin_addr", "dc_phys_addr", "mem_width_bytes", "branch_retired", "branch_taken",
    "branch_mispredicted", "op_return", "branch_fused", "branch_target", "comp_to_ret",
    "tag_to_ret", "max_count", "cur_count", "dc_miss", "l2_miss", "dc_miss_latency",
    "data_source_name", "remote_node", "cache_hit_owned", "dc_l1tlb_miss", "dc_l2tlb_miss",
    "dc_l1tlb_hit_2m", "dc_l1tlb_hit_1g", "dc_l2tlb_hit_2m", "dc_l2tlb_hit_1g",
    "tlb_refill_latency", "misaligned", "wc_mem", "uc_mem", "locked", "sw_prefetch",
    "dc_miss_no_mab_alloc", "open_mem_reqs",
)


def _bit(value: int, n: int) -> bool:
    return bool((value >> n) & 1)


def _field(value: int, lo: int, width: int) -> int:
    return (value >> lo) & ((1 << width) - 1)


@dataclass(frozen=True)
class IbsEvent:
    """One IBS op sample, decoded from the raw MSRs written by IBS_STORE / IBS_STORE_EX.

    Bit layouts follow the Family 17h PPR. Plain properties return the raw field. The
    qualified ones (``op_rip``, ``dc_lin_addr``, ``dc_phys_addr``, ``branch_taken``,
    ``data_source_name``, ``dc_miss_latency``, ...) return None when the hardware marks
    the field invalid for this sample, so a stale register value is never read as data.

    ``br_target``, ``op_data4``, ``ibs_ctl`` and ``features`` are set only for an
    extended sample (``from_ex_bytes``), and the registers only when the CPU has them.
    """

    ctl: int
    rip: int
    data: int
    data2: int
    data3: int
    lin_addr: int
    phys_addr: int
    br_target: Optional[int] = None
    op_data4: Optional[int] = None
    ibs_ctl: Optional[int] = None
    features: Optional[IbsFeature] = None

    # -- IBS_OP_CTL ---------------------------------------------------------

    @property
    def op_valid(self) -> bool:
        """IbsOpVal: a valid micro-op sample was captured."""
        return _bit(self.ctl, 18)

    @property
    def max_count(self) -> int:
        """Sample period: IbsOpMaxCnt {[26:20], [15:0]}, which the hardware scales by 16."""
        return ((_field(self.ctl, 20, 7) << 16) | _field(self.ctl, 0, 16)) << 4

    @property
    def cur_count(self) -> int:
        return _field(self.ctl, 32, 27)        # IbsOpCurCnt

    # -- IBS_OP_DATA --------------------------------------------------------

    @property
    def comp_to_ret(self) -> int:
        return _field(self.data, 0, 16)        # IbsCompToRetCtr: cycles, completion to retire

    @property
    def tag_to_ret(self) -> int:
        return _field(self.data, 16, 16)       # IbsTagToRetCtr: cycles, tagging to retire

    @property
    def branch_retired(self) -> bool:
        return _bit(self.data, 37)             # IbsOpBrnRet: the op is a retired branch

    @property
    def branch_taken(self) -> Optional[bool]:
        return _bit(self.data, 35) if self.branch_retired else None     # IbsOpBrnTaken

    @property
    def branch_mispredicted(self) -> Optional[bool]:
        return _bit(self.data, 36) if self.branch_retired else None     # IbsOpBrnMisp

    @property
    def op_return(self) -> Optional[bool]:
        return _bit(self.data, 34) if self.branch_retired else None     # IbsOpReturn

    @property
    def rip_invalid(self) -> bool:
        return _bit(self.data, 38)             # IbsRipInvalid

    @property
    def branch_fused(self) -> bool:
        return _bit(self.data, 39)             # IbsOpBrnFuse

    @property
    def microcode(self) -> bool:
        """IbsOpMicrocode: the sampled op came from microcode (key for ucode RE)."""
        return _bit(self.data, 40)             # IBS_OP_DATA[40]; [31:16] is IbsTagToRetCtr

    # -- IBS_OP_DATA2 -------------------------------------------------------

    @property
    def data_source(self) -> int:
        return self.data2 & 0x7                # IbsOpData2 DataSrc [2:0], raw

    @property
    def _source_reported(self) -> bool:
        return self.load and self.dc_miss and self.l2_miss

    @property
    def data_source_name(self) -> Optional[str]:
        """Where a load that missed L1D and L2 got its data (see IBS_DATA_SOURCES)."""
        if not self._source_reported:
            return None
        return IBS_DATA_SOURCES.get(self.data_source, "reserved (%d)" % self.data_source)

    @property
    def remote_node(self) -> Optional[bool]:
        if not self._source_reported or self.data_source == 0:
            return None
        return _bit(self.data2, 4)             # RmtNode

    @property
    def cache_hit_owned(self) -> Optional[bool]:
        if not self._source_reported or self.data_source != 2:
            return None
        return _bit(self.data2, 5)             # CacheHitSt: 0 = Modified, 1 = Owned

    # -- IBS_OP_DATA3 -------------------------------------------------------

    @property
    def load(self) -> bool:
        return _bit(self.data3, 0)             # IbsLdOp

    @property
    def store(self) -> bool:
        return _bit(self.data3, 1)             # IbsStOp

    @property
    def dc_l1tlb_miss(self) -> bool:
        return _bit(self.data3, 2)

    @property
    def dc_l2tlb_miss(self) -> bool:
        return _bit(self.data3, 3)

    @property
    def dc_l1tlb_hit_2m(self) -> bool:
        return _bit(self.data3, 4)

    @property
    def dc_l1tlb_hit_1g(self) -> bool:
        return _bit(self.data3, 5)

    @property
    def dc_l2tlb_hit_2m(self) -> bool:
        return _bit(self.data3, 6)

    @property
    def dc_miss(self) -> bool:
        return _bit(self.data3, 7)

    @property
    def misaligned(self) -> bool:
        return _bit(self.data3, 8)             # IbsDcMisAcc: crosses a 256-bit boundary

    @property
    def wc_mem(self) -> bool:
        return _bit(self.data3, 13)            # write-combining memory access

    @property
    def uc_mem(self) -> bool:
        return _bit(self.data3, 14)            # uncacheable memory access

    @property
    def locked(self) -> bool:
        return _bit(self.data3, 15)

    @property
    def dc_miss_no_mab_alloc(self) -> bool:
        return _bit(self.data3, 16)            # may fail to set on Zen+ (erratum 1047)

    @property
    def lin_valid(self) -> bool:
        return _bit(self.data3, 17)            # IbsDcLinAddrValid

    @property
    def phys_valid(self) -> bool:
        return _bit(self.data3, 18)            # IbsDcPhyAddrValid

    @property
    def dc_l2tlb_hit_1g(self) -> bool:
        return _bit(self.data3, 19)

    @property
    def l2_miss(self) -> bool:
        return _bit(self.data3, 20)

    @property
    def sw_prefetch(self) -> bool:
        return _bit(self.data3, 21)

    @property
    def mem_width(self) -> int:
        return _field(self.data3, 22, 4)       # IbsOpMemWidth encoding: 0 = none, else 1 << (n - 1) bytes

    @property
    def mem_width_bytes(self) -> int:
        """Access size in bytes (0 = not reported)."""
        return 1 << (self.mem_width - 1) if self.mem_width else 0

    @property
    def open_mem_reqs(self) -> int:
        return _field(self.data3, 26, 6)       # outstanding memory requests on a DC miss (0 = unknown)

    @property
    def dc_miss_latency(self) -> Optional[int]:
        """Cycles to service a load's DC miss (not reported for stores or hits)."""
        return _field(self.data3, 32, 16) if self.load and self.dc_miss else None

    @property
    def tlb_refill_latency(self) -> int:
        return _field(self.data3, 48, 16)      # IbsTlbRefillLat: L1 DTLB refill cycles

    # -- Qualified addresses ------------------------------------------------

    @property
    def op_rip(self) -> Optional[int]:
        """x86 RIP of the sampled op (for a microcode op: its x86 instruction)."""
        return self.rip if self.op_valid and not self.rip_invalid else None

    @property
    def dc_lin_addr(self) -> Optional[int]:
        return self.lin_addr if self.op_valid and self.lin_valid else None

    @property
    def dc_phys_addr(self) -> Optional[int]:
        """Physical address ([47:0] on Zen+), or the internal-space offset (see access_space)."""
        return self.phys_addr if self.op_valid and self.phys_valid else None

    @property
    def access_space(self) -> str:
        """IBS_SPACE_LINEAR, IBS_SPACE_INTERNAL or IBS_SPACE_NONE."""
        if self.dc_lin_addr is not None:
            return IBS_SPACE_LINEAR
        if self.dc_phys_addr is not None:
            return IBS_SPACE_INTERNAL
        return IBS_SPACE_NONE

    @property
    def branch_target(self) -> Optional[int]:
        """IBS_BR_TARGET of a retired branch (extended samples; 0 means no target)."""
        if not self.op_valid or not self.branch_retired or not self.br_target:
            return None
        return self.br_target

    def to_dict(self) -> dict:
        """Raw registers plus every decoded field, for logging (e.g. one JSON line)."""
        out = asdict(self)
        out.update((name, getattr(self, name)) for name in _IBS_DECODED)
        return out

    @classmethod
    def from_bytes(cls, data: bytes) -> "IbsEvent":
        """Parse a 7-MSR sample written by IBS_STORE."""
        if len(data) < _IBS_REC.size:
            raise ValueError("IBS event too short: need %d, got %d" % (_IBS_REC.size, len(data)))
        return cls(*_IBS_REC.unpack_from(data, 0))

    @classmethod
    def from_ex_bytes(cls, data: bytes) -> "IbsEvent":
        """Parse an extended sample written by IBS_STORE_EX (version 1).

        Newer devices may append slots and grow ``size`` without changing the version;
        only the slots this client knows are decoded.
        """
        need = _IBS_EX_HDR.size + _IBS_EX_SLOTS.size
        if len(data) < need:
            raise ValueError("IBS extended event too short: need %d, got %d" % (need, len(data)))
        version, size, present, features = _IBS_EX_HDR.unpack_from(data, 0)
        if version != IBS_EVENT_EX_VERSION or size < need:
            raise ValueError("unsupported IBS extended event: version %d, size %d" % (version, size))
        slots = _IBS_EX_SLOTS.unpack_from(data, _IBS_EX_HDR.size)
        ctl, rip, data1, data2, data3, lin_addr, phys_addr = slots[:7]

        def optional(n: int) -> Optional[int]:
            return slots[n] if _bit(present, n) else None

        return cls(ctl, rip, data1, data2, data3, lin_addr, phys_addr,
                   br_target=optional(7), op_data4=optional(8), ibs_ctl=optional(9),
                   features=IbsFeature(features))


# STEPSTART/STEPONE reply header: status (u32), steps (u64), ret (u64), then FAULT_INFO.
_STEP_HDR = struct.Struct("<IQQ")


@dataclass(frozen=True)
class StepState:
    """State of an interactive single-step session after STEPSTART/STEPONE.

    ``regs`` is the register state at the current pause (or at a fault). ``ret`` is the
    code's return value once ``status`` is DONE_RET.
    """

    status: StepStatus
    steps: int
    ret: int
    regs: RegisterState

    @property
    def paused(self) -> bool:
        return self.status == StepStatus.PAUSED

    @property
    def done(self) -> bool:
        return self.status.done

    @classmethod
    def from_bytes(cls, data: bytes, core: int) -> "StepState":
        need = _STEP_HDR.size + _FAULT_STRUCT.size
        if len(data) < need:
            raise ValueError("STEP reply too short: need %d, got %d" % (need, len(data)))
        status, steps, ret = _STEP_HDR.unpack_from(data, 0)
        regs = RegisterState.from_block(data[_STEP_HDR.size:], core)
        return cls(StepStatus(status), steps, ret, regs)


# EXECUTECODE reply header: faulted (u8), vector (u8), rdtsc (u64), rax (u64), dr6 (u64).
_EXEC_HDR = struct.Struct("<BBQQQ")


@dataclass(frozen=True)
class HwBreakpoint:
    """A hardware breakpoint for an EXECUTECODE run (loaded into DR0-DR3/DR7).

    ``rw`` is 0 execute, 1 write, 3 read/write (see protocol.BP_RW_*); ``length`` is
    1/2/4/8 bytes (ignored for execute). Data breakpoint addresses should be aligned
    to their length.
    """

    addr: int
    rw: int = 0
    length: int = 1

    @classmethod
    def execute(cls, addr: int) -> "HwBreakpoint":
        return cls(addr, 0, 1)

    @classmethod
    def write(cls, addr: int, length: int = 1) -> "HwBreakpoint":
        return cls(addr, 1, length)

    @classmethod
    def access(cls, addr: int, length: int = 1) -> "HwBreakpoint":
        return cls(addr, 3, length)


@dataclass(frozen=True)
class ExecResult:
    """Result of running a code buffer on a core (ZMP EXECUTECODE).

    On a clean return ``ret`` is the code's RAX and ``rdtsc`` is the elapsed TSC
    across the run. On a fault both are 0 and ``regs`` holds the captured state.
    Bulk output the code wrote into its out buffer is read separately with BUFREAD.
    """

    core: int
    faulted: bool
    vector: int
    rdtsc: int
    ret: int
    dr6: int = 0
    regs: Optional[RegisterState] = None

    @property
    def vector_name(self) -> str:
        """Fault mnemonic (e.g. ``"#PF"``) when faulted, else ``""``."""
        return _VECTOR_NAMES.get(self.vector, "#??") if self.faulted else ""

    @property
    def dr6_hits(self) -> List[int]:
        """Indices (0-3) of the hardware breakpoints that fired (from DR6 B0-B3)."""
        return [i for i in range(4) if self.dr6 & (1 << i)]

    @classmethod
    def from_bytes(cls, data: bytes, core: int) -> "ExecResult":
        if len(data) < _EXEC_HDR.size:
            raise ValueError("EXECUTECODE reply too short: %d bytes" % len(data))
        faulted, vector, rdtsc, ret, dr6 = _EXEC_HDR.unpack_from(data, 0)
        regs = None
        if faulted:
            regs = RegisterState.from_block(data[_EXEC_HDR.size:], core)
        return cls(core, bool(faulted), vector, rdtsc, ret, dr6, regs)


@dataclass(frozen=True)
class MpInfo:
    """Processor topology (ZMP MPINFO)."""

    bsp_index: int
    cores: List[CoreInfo]

    @property
    def count(self) -> int:
        return len(self.cores)

    @classmethod
    def from_bytes(cls, data: bytes) -> "MpInfo":
        if len(data) < 8:
            raise ValueError("MPINFO too short: %d bytes" % len(data))
        count, bsp = struct.unpack_from("<II", data)
        need = 8 + count * _MP_RECORD.size
        if len(data) < need:
            raise ValueError("MPINFO truncated: need %d, got %d" % (need, len(data)))
        cores = []
        for i in range(count):
            apic_id, flags, package, core, thread = _MP_RECORD.unpack_from(data, 8 + i * _MP_RECORD.size)
            cores.append(CoreInfo(i, apic_id, flags, package, core, thread))
        return cls(bsp, cores)


# EFI memory types (UEFI spec) we care to name; others show as "type-N".
_EFI_MEM_TYPES = {
    0: "reserved", 1: "loader-code", 2: "loader-data", 3: "boot-code", 4: "boot-data",
    5: "runtime-code", 6: "runtime-data", 7: "conventional", 8: "unusable",
    9: "acpi-reclaim", 10: "acpi-nvs", 11: "mmio", 12: "mmio-port", 13: "pal-code",
    14: "persistent",
}

# type (u32), reserved (u32), physical_start (u64), number_of_pages (u64), attribute (u64).
_MEMMAP_REC = struct.Struct("<IIQQQ")
PAGE_SIZE = 4096


@dataclass(frozen=True)
class MemoryRegion:
    """One UEFI memory-map descriptor (ZMP MEMMAP)."""

    type: int
    physical_start: int
    number_of_pages: int
    attribute: int

    @property
    def size_bytes(self) -> int:
        return self.number_of_pages * PAGE_SIZE

    @property
    def end(self) -> int:
        """Exclusive end physical address."""
        return self.physical_start + self.size_bytes

    @property
    def type_name(self) -> str:
        return _EFI_MEM_TYPES.get(self.type, "type-%d" % self.type)


@dataclass(frozen=True)
class MemoryMap:
    """The UEFI memory map (ZMP MEMMAP). ``truncated`` is True if the device had more
    descriptors than fit one frame (``total`` is the full count)."""

    total: int
    regions: List[MemoryRegion]

    @property
    def truncated(self) -> bool:
        return len(self.regions) < self.total

    def __iter__(self):
        return iter(self.regions)

    def __len__(self) -> int:
        return len(self.regions)

    @classmethod
    def from_bytes(cls, data: bytes) -> "MemoryMap":
        if len(data) < 8:
            raise ValueError("MEMMAP too short: %d bytes" % len(data))
        total, returned = struct.unpack_from("<II", data)
        need = 8 + returned * _MEMMAP_REC.size
        if len(data) < need:
            raise ValueError("MEMMAP truncated: need %d, got %d" % (need, len(data)))
        regions = []
        for i in range(returned):
            t, _resv, phys, pages, attr = _MEMMAP_REC.unpack_from(data, 8 + i * _MEMMAP_REC.size)
            regions.append(MemoryRegion(t, phys, pages, attr))
        return cls(total, regions)
