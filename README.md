# ZenOS Python client

[![Build](https://github.com/amd-zenith/ZenOS-Client/actions/workflows/build.yml/badge.svg)](https://github.com/amd-zenith/ZenOS-Client/actions/workflows/build.yml)
[![CodeQL](https://github.com/amd-zenith/ZenOS-Client/actions/workflows/codeql.yml/badge.svg)](https://github.com/amd-zenith/ZenOS-Client/actions/workflows/codeql.yml)

A Python package for driving a ZenOS machine using the **ZenOS Message Protocol** (ZMP).
ZMP is specified by the [ZenOS project](https://github.com/amd-zenith/ZenOS).

## Install

From the repository root, into whichever environment drives the device:

```bash
pip install -e .
```

Requires Python 3.8+. No third-party dependencies.

## Library usage

```python
from zenos_client import ZenosClient

with ZenosClient("192.168.2.209") as z:     # connects on enter, closes on exit
    print(z.os_info())                       # OsInfo(version='0.0.1', build_date=...)
    print(z.cpuid())                         # CpuInfo(vendor='AuthenticAMD', ...)

    mp = z.mp_info()                         # processor topology
    print(mp.count, "cores, BSP", mp.bsp_index)
    for core in mp.cores:
        print(core.index, hex(core.apic_id), core.is_bsp, core.enabled)

    print(hex(z.read_msr(0x8B)))             # microcode patch level
    z.write_msr(0x1B, z.read_msr(0x1B))      # APIC base (no-op rewrite)
```

A failed MSR access raises an exception instead of hanging:

```python
from zenos_client import ZenosClient, ExecutionFaultError

with ZenosClient("192.168.2.209") as z:
    try:
        z.read_msr(0xFFFFFFFF)
    except ExecutionFaultError:
        print("invalid MSR index was caught by the device sandbox")
```

## Command-line usage

```bash
python -m zenos_client --host 192.168.2.209 osinfo
python -m zenos_client --host 192.168.2.209 cpuid
python -m zenos_client --host 192.168.2.209 mpinfo
python -m zenos_client --host 192.168.2.209 ping
python -m zenos_client --host 192.168.2.209 readmsr 0x8B
python -m zenos_client --host 192.168.2.209 writemsr 0x1B 0xfee00900
```
