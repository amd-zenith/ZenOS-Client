# SPDX-License-Identifier: GPL-2.0-or-later
"""Tests for the response parsers/types in :mod:`zenos_client.types`."""
import datetime
import json
import struct

import pytest

from zenos_client.protocol import IBS_EVENT_EX_SIZE, IbsFeature, StepStatus
from zenos_client.types import (
    CpuInfo,
    ExecResult,
    HwBreakpoint,
    IbsEvent,
    MpInfo,
    OsInfo,
    RegisterState,
    StepState,
    parse_trace,
)

# -- OsInfo -------------------------------------------------------------------

def test_osinfo_parse():
    data = struct.pack("<BBBBHBB", 1, 0, 2, 7, 2025, 6, 15)
    info = OsInfo.from_bytes(data)
    assert info.zmp_version == 1
    assert info.version == "0.2.7"
    assert info.build_date == datetime.date(2025, 6, 15)


def test_osinfo_too_short():
    with pytest.raises(ValueError):
        OsInfo.from_bytes(b"\x00" * 7)


# -- CpuInfo ------------------------------------------------------------------

def test_cpuinfo_parse():
    data = b"AuthenticAMD" + struct.pack("<IHBB", 0x00A20F10, 0x19, 0x21, 2)
    c = CpuInfo.from_bytes(data)
    assert c.vendor == "AuthenticAMD"
    assert c.signature == 0x00A20F10
    assert c.family == 0x19
    assert c.model == 0x21
    assert c.stepping == 2


def test_cpuinfo_too_short():
    with pytest.raises(ValueError):
        CpuInfo.from_bytes(b"AuthenticAMD")


# -- MpInfo -------------------------------------------------------------------

def _mp_record(apic_id, flags, package, core, thread):
    return struct.pack("<QIIII", apic_id, flags, package, core, thread)


def test_mpinfo_parse():
    data = struct.pack("<II", 2, 0)
    data += _mp_record(0x00, 0x7, 0, 0, 0)  # BSP|ENABLED|HEALTHY
    data += _mp_record(0x01, 0x6, 0, 0, 1)  # ENABLED|HEALTHY
    mp = MpInfo.from_bytes(data)
    assert mp.count == 2
    assert mp.bsp_index == 0
    c0, c1 = mp.cores
    assert c0.index == 0 and c0.is_bsp and c0.enabled and c0.healthy
    assert c1.index == 1 and not c1.is_bsp and c1.enabled and c1.thread == 1


def test_mpinfo_truncated():
    data = struct.pack("<II", 4, 0) + _mp_record(0, 0x7, 0, 0, 0)
    with pytest.raises(ValueError):
        MpInfo.from_bytes(data)


def test_mpinfo_header_too_short():
    with pytest.raises(ValueError):
        MpInfo.from_bytes(b"\x00" * 4)


# -- RegisterState ------------------------------------------------------------

def _fault_block(captured=1, vector=13, **over):
    fields = [captured, vector, 0, 0xDEADBEEF, 0x202]  # captured,vec,err,rip,rflags
    fields += list(range(100, 116))                     # rax..r15
    fields += [0xC0, 0xC2, 0xC3, 0xC4]                  # cr0,cr2,cr3,cr4
    fields += [0x10, 0x18]                              # cs, ss
    assert len(fields) == 27
    return struct.pack("<27Q", *fields)


def test_registerstate_from_bytes():
    data = struct.pack("<I", 3) + _fault_block()
    r = RegisterState.from_bytes(data)
    assert r.core == 3
    assert r.captured is True
    assert r.vector == 13
    assert r.vector_name == "#GP"
    assert r.rip == 0xDEADBEEF
    assert r.rflags == 0x202
    assert r.rax == 100
    assert r.r15 == 115
    assert r.cr0 == 0xC0 and r.cr4 == 0xC4
    assert r.cs == 0x10 and r.ss == 0x18


def test_registerstate_not_captured():
    block = struct.pack("<27Q", *([0] * 27))
    r = RegisterState.from_block(block, core=1)
    assert r.captured is False
    assert r.vector_name == "#DE"  # vector 0


def test_registerstate_unknown_vector_name():
    r = RegisterState.from_block(_fault_block(vector=2), core=0)
    assert r.vector_name == "#??"


def test_registerstate_too_short():
    with pytest.raises(ValueError):
        RegisterState.from_bytes(b"\x00\x00\x00\x00")


# -- parse_trace --------------------------------------------------------------

def _trace_rec(rip, rflags=0, gprs=None):
    gprs = gprs or list(range(16))
    return struct.pack("<18Q", rip, rflags, *gprs)


def test_parse_trace():
    data = struct.pack("<II", 2, 18 * 8) + _trace_rec(0x1000) + _trace_rec(0x2000)
    trace = parse_trace(data)
    assert len(trace) == 2
    assert trace[0].rip == 0x1000
    assert trace[1].rip == 0x2000
    assert trace[0].rax == 0  # first gpr from range(16)
    assert trace[0].r15 == 15


def test_parse_trace_empty_on_short_header():
    assert parse_trace(b"\x00\x00\x00") == []


def test_parse_trace_bad_record_size():
    data = struct.pack("<II", 1, 8)  # record size smaller than a record
    assert parse_trace(data) == []


def test_parse_trace_stops_on_truncation():
    data = struct.pack("<II", 3, 18 * 8) + _trace_rec(0x1000)  # claims 3, has 1
    assert len(parse_trace(data)) == 1


# -- IbsEvent -----------------------------------------------------------------

def test_ibsevent_bitfields():
    ctl = 1 << 18          # op_valid
    data = 1 << 40         # microcode
    data2 = 5              # data_source == 5
    data3 = (1 << 0) | (1 << 1) | (1 << 17) | (1 << 18) | (4 << 22)
    raw = struct.pack("<7Q", ctl, 0xCAFE, data, data2, data3, 0x1111, 0x2222)
    ev = IbsEvent.from_bytes(raw)
    assert ev.rip == 0xCAFE
    assert ev.op_valid is True
    assert ev.microcode is True
    assert ev.load is True
    assert ev.store is True
    assert ev.lin_valid is True
    assert ev.phys_valid is True
    assert ev.mem_width == 4
    assert ev.data_source == 5
    assert ev.lin_addr == 0x1111
    assert ev.phys_addr == 0x2222


def test_ibsevent_cleared():
    ev = IbsEvent.from_bytes(struct.pack("<7Q", *([0] * 7)))
    assert not ev.op_valid and not ev.microcode and not ev.load and not ev.store


def _ibs(data=0, data2=0):
    return IbsEvent.from_bytes(struct.pack("<7Q", 1 << 18, 0, data, data2, 0, 0, 0))


def test_ibsevent_microcode_ignores_neighbours():
    # IBS_OP_DATA: [15:0] CompToRetCtr, [31:16] TagToRetCtr, [39:34] branch/return bits.
    # Bit 23 (the old, wrong decode) is a TagToRetCtr bit and must not read as microcode.
    assert _ibs(data=1 << 40).microcode is True
    assert _ibs(data=1 << 23).microcode is False
    assert _ibs(data=0xFFFF_FFFF).microcode is False
    assert _ibs(data=0x3F << 34).microcode is False
    assert _ibs(data=~(1 << 40) & (2**64 - 1)).microcode is False


def test_ibsevent_data_source_low_bits():
    # IBS_OP_DATA2 DataSrc is [2:0]; the high bits are reserved.
    assert _ibs(data2=0x7).data_source == 7
    assert _ibs(data2=0x7 << 61).data_source == 0


def test_ibsevent_too_short():
    with pytest.raises(ValueError):
        IbsEvent.from_bytes(b"\x00" * 8)


_ALL = 2**64 - 1
_OP_VAL = 1 << 18
_LD, _DC_MISS, _L2_MISS = 1 << 0, 1 << 7, 1 << 20


def _event(ctl=_OP_VAL, rip=0, data=0, data2=0, data3=0, lin=0, phys=0):
    return IbsEvent.from_bytes(struct.pack("<7Q", ctl, rip, data, data2, data3, lin, phys))


_DATA3_FLAGS = [
    ("load", 0), ("store", 1), ("dc_l1tlb_miss", 2), ("dc_l2tlb_miss", 3),
    ("dc_l1tlb_hit_2m", 4), ("dc_l1tlb_hit_1g", 5), ("dc_l2tlb_hit_2m", 6), ("dc_miss", 7),
    ("misaligned", 8), ("wc_mem", 13), ("uc_mem", 14), ("locked", 15),
    ("dc_miss_no_mab_alloc", 16), ("lin_valid", 17), ("phys_valid", 18),
    ("dc_l2tlb_hit_1g", 19), ("l2_miss", 20), ("sw_prefetch", 21),
]
_DATA_FLAGS = [("branch_retired", 37), ("rip_invalid", 38), ("branch_fused", 39), ("microcode", 40)]


@pytest.mark.parametrize("name,bit", _DATA3_FLAGS)
def test_ibsevent_data3_flag_isolated(name, bit):
    assert getattr(_event(data3=1 << bit), name) is True
    assert getattr(_event(data3=_ALL & ~(1 << bit)), name) is False


@pytest.mark.parametrize("name,bit", _DATA_FLAGS)
def test_ibsevent_data_flag_isolated(name, bit):
    assert getattr(_event(data=1 << bit), name) is True
    assert getattr(_event(data=_ALL & ~(1 << bit)), name) is False


@pytest.mark.parametrize("reg,name,lo,width", [
    ("data", "comp_to_ret", 0, 16),
    ("data", "tag_to_ret", 16, 16),
    ("data3", "mem_width", 22, 4),
    ("data3", "open_mem_reqs", 26, 6),
    ("data3", "tlb_refill_latency", 48, 16),
    ("ctl", "cur_count", 32, 27),
])
def test_ibsevent_multibit_field_isolated(reg, name, lo, width):
    mask = ((1 << width) - 1) << lo
    assert getattr(_event(**{reg: mask}), name) == (1 << width) - 1
    assert getattr(_event(**{reg: 0x5 << lo}), name) == 0x5
    assert getattr(_event(**{reg: _ALL & ~mask}), name) == 0


def test_ibsevent_max_count_joins_both_fields_scaled_by_16():
    assert _event(ctl=0x1000).max_count == 0x10000
    assert _event(ctl=(0x7F << 20) | 0xFFFF).max_count == ((0x7F << 16) | 0xFFFF) << 4
    # OpEn/OpVal/CntCtl, the reserved bits and IbsOpCurCnt do not leak in.
    assert _event(ctl=_ALL & ~((0x7F << 20) | 0xFFFF)).max_count == 0


@pytest.mark.parametrize("code,size", [(0, 0), (1, 1), (2, 2), (3, 4), (4, 8), (5, 16)])
def test_ibsevent_mem_width_bytes(code, size):
    assert _event(data3=code << 22).mem_width_bytes == size


def test_ibsevent_branch_bits_need_branch_retired():
    bits = (1 << 34) | (1 << 35) | (1 << 36)        # Return, BrnTaken, BrnMisp
    ev = _event(data=bits)
    assert ev.branch_taken is None and ev.branch_mispredicted is None and ev.op_return is None
    ev = _event(data=bits | (1 << 37))
    assert ev.branch_taken is True and ev.branch_mispredicted is True and ev.op_return is True
    ev = _event(data=1 << 37)
    assert ev.branch_taken is False and ev.branch_mispredicted is False and ev.op_return is False


def test_ibsevent_data_source_only_for_loads_missing_l1_and_l2():
    miss = _LD | _DC_MISS | _L2_MISS
    assert _event(data2=3, data3=miss).data_source_name == "DRAM"
    assert _event(data2=5, data3=miss).data_source_name == "reserved (5)"
    assert _event(data2=0, data3=miss).data_source_name == "none"
    assert _event(data2=3, data3=_LD | _DC_MISS).data_source_name is None      # L2 hit
    assert _event(data2=3, data3=(1 << 1) | _DC_MISS | _L2_MISS).data_source_name is None  # store


def test_ibsevent_remote_node_and_cache_hit_state_qualifiers():
    miss = _LD | _DC_MISS | _L2_MISS
    assert _event(data2=(1 << 4) | 3, data3=miss).remote_node is True
    assert _event(data2=3, data3=miss).remote_node is False
    assert _event(data2=1 << 4, data3=miss).remote_node is None               # DataSrc 0
    assert _event(data2=(1 << 4) | 3, data3=_LD).remote_node is None          # not reported
    assert _event(data2=(1 << 5) | 2, data3=miss).cache_hit_owned is True
    assert _event(data2=2, data3=miss).cache_hit_owned is False
    assert _event(data2=(1 << 5) | 3, data3=miss).cache_hit_owned is None     # not a cache source


def test_ibsevent_dc_miss_latency_only_for_load_misses():
    lat = 0x1234 << 32
    assert _event(data3=lat | _LD | _DC_MISS).dc_miss_latency == 0x1234
    assert _event(data3=lat | _LD).dc_miss_latency is None
    assert _event(data3=lat | (1 << 1) | _DC_MISS).dc_miss_latency is None


def test_ibsevent_qualified_addresses_and_access_space():
    lin_ok, phys_ok = 1 << 17, 1 << 18
    ev = _event(data3=lin_ok | phys_ok, lin=0xB6839800, phys=0xB6839800)
    assert ev.dc_lin_addr == 0xB6839800 and ev.dc_phys_addr == 0xB6839800
    assert ev.access_space == "linear"

    ev = _event(data3=phys_ok, lin=0xDEAD, phys=0x1C4)     # microcode internal access (DUT)
    assert ev.dc_lin_addr is None and ev.dc_phys_addr == 0x1C4
    assert ev.access_space == "internal"

    ev = _event(lin=0xDEAD, phys=0xBEEF)                     # stale values, nothing valid
    assert ev.dc_lin_addr is None and ev.dc_phys_addr is None
    assert ev.access_space == "none"

    ev = _event(ctl=0, data3=lin_ok | phys_ok, lin=1, phys=1)   # no valid sample at all
    assert ev.dc_lin_addr is None and ev.dc_phys_addr is None and ev.op_rip is None


def test_ibsevent_op_rip_respects_rip_invalid():
    assert _event(rip=0x1000).op_rip == 0x1000
    assert _event(rip=0x1000, data=1 << 38).op_rip is None


def _ex_record(slots, present=0x3FF, features=0x3FF, version=1, size=96, tail=b""):
    return struct.pack("<HHIQ", version, size, present, features) + struct.pack("<10Q", *slots) + tail


def test_ibsevent_from_ex_bytes_full_record():
    slots = [_OP_VAL, 0xCAFE, 1 << 37, 0, 0, 0, 0, 0x4000, 0x55, 0x100]
    ev = IbsEvent.from_ex_bytes(_ex_record(slots))
    assert (ev.ctl, ev.rip, ev.data) == (_OP_VAL, 0xCAFE, 1 << 37)
    assert (ev.br_target, ev.op_data4, ev.ibs_ctl) == (0x4000, 0x55, 0x100)
    assert ev.branch_target == 0x4000
    assert ev.features == IbsFeature(0x3FF)
    # 0x3FF is the Zen+ value (PPR fixed reset, and measured on the DUT): no IbsOpData4.
    assert IbsFeature.BRN_TRGT in ev.features and IbsFeature.OP_DATA4 not in ev.features


def test_ibsevent_from_ex_bytes_absent_registers_are_none():
    slots = [_OP_VAL, 0, 1 << 37, 0, 0, 0, 0, 0x4000, 0x55, 0x100]
    ev = IbsEvent.from_ex_bytes(_ex_record(slots, present=0x7F | (1 << 9), features=0x3DF))
    assert ev.br_target is None and ev.op_data4 is None and ev.ibs_ctl == 0x100
    assert ev.branch_target is None
    assert IbsFeature.BRN_TRGT not in ev.features


def test_ibsevent_branch_target_needs_retired_branch_and_nonzero():
    base = [_OP_VAL, 0, 0, 0, 0, 0, 0, 0x4000, 0, 0]
    assert IbsEvent.from_ex_bytes(_ex_record(base)).branch_target is None          # not a branch
    base[2] = 1 << 37
    base[7] = 0
    assert IbsEvent.from_ex_bytes(_ex_record(base)).branch_target is None          # 0 = no target


def test_ibsevent_from_ex_bytes_accepts_appended_slots():
    slots = [_OP_VAL] + [0] * 9
    ev = IbsEvent.from_ex_bytes(_ex_record(slots, size=104, tail=b"\xff" * 8))
    assert ev.op_valid


@pytest.mark.parametrize("record", [
    _ex_record([0] * 10, version=2),
    _ex_record([0] * 10, size=64),
    _ex_record([0] * 10)[:95],
])
def test_ibsevent_from_ex_bytes_rejects_bad_records(record):
    with pytest.raises(ValueError):
        IbsEvent.from_ex_bytes(record)


def test_ibsevent_ex_size_matches_protocol():
    assert IBS_EVENT_EX_SIZE == len(_ex_record([0] * 10)) == 96


def test_ibsevent_to_dict_is_json_ready():
    ev = IbsEvent.from_ex_bytes(_ex_record([_OP_VAL, 0x1000, 0, 0, 1 << 18, 0, 0x1C4, 0, 0, 0x100]))
    d = ev.to_dict()
    assert d["phys_addr"] == 0x1C4 and d["access_space"] == "internal" and d["op_rip"] == 0x1000
    assert d["dc_lin_addr"] is None and d["features"] == 0x3FF
    json.loads(json.dumps(d))


# -- ExecResult ---------------------------------------------------------------

def test_execresult_clean():
    data = struct.pack("<BBQQQ", 0, 0, 12345, 0xABCD, 0)
    r = ExecResult.from_bytes(data, core=2)
    assert r.core == 2
    assert r.faulted is False
    assert r.ret == 0xABCD
    assert r.rdtsc == 12345
    assert r.regs is None
    assert r.vector_name == ""
    assert r.dr6_hits == []


def test_execresult_fault_with_breakpoints():
    data = struct.pack("<BBQQQ", 1, 1, 0, 0, 0b0101) + _fault_block(vector=1)
    r = ExecResult.from_bytes(data, core=0)
    assert r.faulted is True
    assert r.vector == 1
    assert r.vector_name == "#DB"
    assert r.dr6_hits == [0, 2]
    assert r.regs is not None and r.regs.captured is True


def test_execresult_too_short():
    with pytest.raises(ValueError):
        ExecResult.from_bytes(b"\x00", core=0)


# -- StepState ----------------------------------------------------------------

def test_stepstate_paused():
    data = struct.pack("<IQQ", int(StepStatus.PAUSED), 5, 0) + _fault_block()
    s = StepState.from_bytes(data, core=1)
    assert s.status == StepStatus.PAUSED
    assert s.paused is True
    assert s.done is False
    assert s.steps == 5
    assert s.regs.core == 1


def test_stepstate_done():
    data = struct.pack("<IQQ", int(StepStatus.DONE_RET), 9, 0x42) + _fault_block()
    s = StepState.from_bytes(data, core=0)
    assert s.done is True
    assert s.ret == 0x42


def test_stepstate_too_short():
    with pytest.raises(ValueError):
        StepState.from_bytes(b"\x00" * 8, core=0)


# -- HwBreakpoint -------------------------------------------------------------

def test_hwbreakpoint_factories():
    assert HwBreakpoint.execute(0x1000) == HwBreakpoint(0x1000, 0, 1)
    assert HwBreakpoint.write(0x2000, 4) == HwBreakpoint(0x2000, 1, 4)
    assert HwBreakpoint.access(0x3000, 2) == HwBreakpoint(0x3000, 3, 2)
