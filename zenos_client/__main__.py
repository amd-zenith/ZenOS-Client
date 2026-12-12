# SPDX-License-Identifier: GPL-2.0-or-later
"""Command-line interface: ``python -m zenos_client --host <ip> <command> ...``."""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .client import ZenosClient
from .errors import ZenosError
from .protocol import DEFAULT_PORT
from .types import HwBreakpoint


def _parse_hwbp(spec):
    """Parse a breakpoint spec 'addr[:type[:len]]' (type x=exec, w=write, rw=access)."""
    parts = spec.split(":")
    addr = int(parts[0], 0)
    kind = parts[1] if len(parts) > 1 else "x"
    length = int(parts[2], 0) if len(parts) > 2 else 1
    if kind == "x":
        return HwBreakpoint.execute(addr)
    if kind == "w":
        return HwBreakpoint.write(addr, length)
    if kind in ("rw", "a"):
        return HwBreakpoint.access(addr, length)
    raise ValueError("bad breakpoint type %r (use x, w, or rw)" % kind)


def _cmd_osinfo(z, _args):
    info = z.os_info()
    print("ZMP version : %d" % info.zmp_version)
    print("ZenOS       : %s" % info.version)
    print("Build date  : %s" % info.build_date.isoformat())


def _cmd_cpuid(z, _args):
    c = z.cpuid()
    print("Vendor    : %s" % c.vendor)
    print("Signature : 0x%08x" % c.signature)
    print("Family    : 0x%x" % c.family)
    print("Model     : 0x%x" % c.model)
    print("Stepping  : %d" % c.stepping)


def _cmd_mpinfo(z, _args):
    mp = z.mp_info()
    print("processors: %d   BSP index: %d" % (mp.count, mp.bsp_index))
    print("  idx  apic_id  BSP/EN/HLT  pkg  core  thread")
    for c in mp.cores:
        flags = "%s%s%s" % (
            "B" if c.is_bsp else "-",
            "E" if c.enabled else "-",
            "H" if c.healthy else "-",
        )
        mark = "  <- BSP" if c.index == mp.bsp_index else ""
        print("  %3d  %#06x     %s        %3d  %4d  %6d%s"
              % (c.index, c.apic_id, flags, c.package, c.core, c.thread, mark))


def _cmd_ping(z, args):
    payload = args.payload.encode()
    z.ping(payload)
    print("PING OK (%d bytes echoed)" % len(payload))


def _cmd_readmsr(z, args):
    value = z.read_msr(args.index, core=args.core)
    print("core %d  MSR 0x%08x = 0x%016x" % (args.core, args.index, value))


def _cmd_writemsr(z, args):
    z.write_msr(args.index, args.value, core=args.core)
    print("core %d  MSR 0x%08x <- 0x%016x  OK" % (args.core, args.index, args.value))


def _cmd_getregs(z, args):
    r = z.get_regs(core=args.core)
    if not r.captured:
        print("core %d: no fault captured since boot" % r.core)
        return
    print("core %d  %s  vector=%d  error=0x%x" % (r.core, r.vector_name, r.vector, r.error_code))
    print("  rip=0x%016x  rflags=0x%016x" % (r.rip, r.rflags))
    print("  rax=0x%016x  rbx=0x%016x  rcx=0x%016x  rdx=0x%016x" % (r.rax, r.rbx, r.rcx, r.rdx))
    print("  rsi=0x%016x  rdi=0x%016x  rbp=0x%016x  rsp=0x%016x" % (r.rsi, r.rdi, r.rbp, r.rsp))
    print("  r8 =0x%016x  r9 =0x%016x  r10=0x%016x  r11=0x%016x" % (r.r8, r.r9, r.r10, r.r11))
    print("  r12=0x%016x  r13=0x%016x  r14=0x%016x  r15=0x%016x" % (r.r12, r.r13, r.r14, r.r15))
    print("  cr0=0x%016x  cr2=0x%016x  cr3=0x%016x  cr4=0x%016x" % (r.cr0, r.cr2, r.cr3, r.cr4))
    print("  cs =0x%04x  ss =0x%04x" % (r.cs, r.ss))


def _cmd_execute(z, args):
    with open(args.file, "rb") as fh:
        code = fh.read()
    st = z.upload(code, index=args.code_buf)
    if not st.ready:
        print("error: code buffer %d not ready after upload" % args.code_buf)
        return
    bps = [_parse_hwbp(s) for s in args.hwbp] if args.hwbp else None
    r = z.execute(code_buf=args.code_buf, out_buf=args.out_buf,
                  core=args.core, timeout_us=args.timeout, step=args.step,
                  breakpoints=bps)
    if r.faulted:
        hits = (" hwbp=%s" % r.dr6_hits) if r.dr6_hits else ""
        print("core %d  FAULT %s  vector=%d  rip=0x%016x%s"
              % (r.core, r.vector_name, r.vector, r.regs.rip, hits))
    else:
        print("core %d  ok  ret=0x%016x  rdtsc=%d ticks" % (r.core, r.ret, r.rdtsc))
    if args.step:
        trace = z.read_trace(args.out_buf)
        print("trace: %d steps" % len(trace))
        for i, t in enumerate(trace):
            print("  [%3d] rip=0x%016x rax=0x%016x rflags=0x%x" % (i, t.rip, t.rax, t.rflags))
    elif args.out:
        n = args.out_len if args.out_len >= 0 else None
        data = z.read_buffer(args.out_buf, length=n)
        with open(args.out, "wb") as fh:
            fh.write(data)
        print("out buffer %d: %d bytes -> %s" % (args.out_buf, len(data), args.out))


def _cmd_applyucode(z, args):
    with open(args.file, "rb") as fh:
        patch = fh.read()
    old_rev, new_rev = z.apply_ucode(patch, core=args.core)
    changed = "changed" if new_rev != old_rev else "unchanged (rejected)"
    print("core %d  patch level 0x%08x -> 0x%08x  (%s, %d bytes)"
          % (args.core, old_rev, new_rev, changed, len(patch)))


def _cmd_upload(z, args):
    with open(args.file, "rb") as fh:
        data = fh.read()
    st = z.upload_blob(data, index=args.buffer, chunk=args.chunk)
    print("buffer %d: %d/%d bytes, ready=%s, crc=0x%08x"
          % (st.index, st.received, st.total, st.ready, st.crc))


def _cmd_bufinfo(z, args):
    info = z.buffer_info(args.buffer)
    print("buffer %d: state=%s length=%d crc=0x%08x address=0x%016x"
          % (info.index, info.state.name, info.length, info.crc, info.address))


def _cmd_bufread(z, args):
    data = z.read_buffer(args.buffer, offset=args.offset,
                         length=(None if args.length < 0 else args.length))
    if args.out:
        with open(args.out, "wb") as fh:
            fh.write(data)
        print("buffer %d: read %d bytes -> %s" % (args.buffer, len(data), args.out))
    else:
        preview = data[:64].hex()
        more = "..." if len(data) > 64 else ""
        print("buffer %d: %d bytes  %s%s" % (args.buffer, len(data), preview, more))


def _auto_int(text):
    return int(text, 0)


def _build_parser():
    ap = argparse.ArgumentParser(prog="zenos", description="ZenOS ZMP client")
    ap.add_argument("--host", required=True, help="device IP address")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT, help="TCP port (default %d)" % DEFAULT_PORT)
    ap.add_argument("--timeout", type=float, default=10.0, help="socket timeout, seconds")
    ap.add_argument("--version", action="version", version="%(prog)s " + __version__)

    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("osinfo", help="device/protocol information").set_defaults(func=_cmd_osinfo)
    sub.add_parser("cpuid", help="CPU identity").set_defaults(func=_cmd_cpuid)
    sub.add_parser("mpinfo", help="processor topology").set_defaults(func=_cmd_mpinfo)

    p_ping = sub.add_parser("ping", help="round-trip a payload")
    p_ping.add_argument("--payload", default="ping")
    p_ping.set_defaults(func=_cmd_ping)

    p_rd = sub.add_parser("readmsr", help="read an MSR on a core")
    p_rd.add_argument("index", type=_auto_int, help="MSR index, e.g. 0x8B")
    p_rd.add_argument("--core", type=int, default=0, help="target processor number (default 0)")
    p_rd.set_defaults(func=_cmd_readmsr)

    p_wr = sub.add_parser("writemsr", help="write an MSR on a core")
    p_wr.add_argument("index", type=_auto_int, help="MSR index, e.g. 0x1B")
    p_wr.add_argument("value", type=_auto_int, help="64-bit value, e.g. 0xfee00900")
    p_wr.add_argument("--core", type=int, default=0, help="target processor number (default 0)")
    p_wr.set_defaults(func=_cmd_writemsr)

    p_gr = sub.add_parser("getregs", help="a core's last captured fault registers")
    p_gr.add_argument("--core", type=int, default=0, help="target processor number (default 0)")
    p_gr.set_defaults(func=_cmd_getregs)

    p_ex = sub.add_parser("execute", help="upload and run a machine-code blob on a core")
    p_ex.add_argument("file", help="path to a raw machine-code blob")
    p_ex.add_argument("--core", type=int, default=0, help="target processor number (default 0)")
    p_ex.add_argument("--code-buf", type=int, default=0, help="buffer to upload the code into (default 0)")
    p_ex.add_argument("--out-buf", type=int, default=1, help="output buffer the code writes into (default 1)")
    p_ex.add_argument("--timeout", type=int, default=0, help="run timeout in microseconds (0 = device default)")
    p_ex.add_argument("--step", action="store_true", help="trace single-step and print the register trace")
    p_ex.add_argument("--hwbp", action="append", metavar="ADDR[:TYPE[:LEN]]",
                      help="hardware breakpoint; TYPE x=exec w=write rw=access (repeatable, up to 4)")
    p_ex.add_argument("--out", help="write the output buffer to this file")
    p_ex.add_argument("--out-len", type=int, default=-1, help="bytes of output to read (default: all)")
    p_ex.set_defaults(func=_cmd_execute)

    p_uc = sub.add_parser("applyucode", help="apply a microcode patch on a core")
    p_uc.add_argument("file", help="path to a raw AMD microcode patch (.bin)")
    p_uc.add_argument("--core", type=int, default=0, help="target processor number (default 0)")
    p_uc.set_defaults(func=_cmd_applyucode)

    p_up = sub.add_parser("upload", help="upload a file into a device buffer")
    p_up.add_argument("file", help="path to the blob to upload")
    p_up.add_argument("--buffer", type=int, default=0, help="target buffer index (default 0)")
    p_up.add_argument("--chunk", type=int, default=0, help="chunk size in bytes (0 = one shot)")
    p_up.set_defaults(func=_cmd_upload)

    p_bi = sub.add_parser("bufinfo", help="report a device buffer's state")
    p_bi.add_argument("--buffer", type=int, default=0, help="buffer index (default 0)")
    p_bi.set_defaults(func=_cmd_bufinfo)

    p_br = sub.add_parser("bufread", help="read a device buffer's contents")
    p_br.add_argument("--buffer", type=int, default=0, help="buffer index (default 0)")
    p_br.add_argument("--offset", type=int, default=0, help="start offset (default 0)")
    p_br.add_argument("--length", type=int, default=-1, help="bytes to read (default: all)")
    p_br.add_argument("--out", help="write bytes to this file instead of hex preview")
    p_br.set_defaults(func=_cmd_bufread)
    return ap


def main(argv=None):
    args = _build_parser().parse_args(argv)
    try:
        with ZenosClient(args.host, args.port, args.timeout) as z:
            args.func(z, args)
    except ZenosError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
