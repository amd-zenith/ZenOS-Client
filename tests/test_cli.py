# SPDX-License-Identifier: GPL-2.0-or-later
"""Tests for the command-line interface in :mod:`zenos_client.__main__`."""
import pytest

import zenos_client.__main__ as cli
from zenos_client.errors import ZenosConnectionError
from zenos_client.types import OsInfo

# -- breakpoint spec parsing --------------------------------------------------

def test_parse_hwbp_execute_default():
    bp = cli._parse_hwbp("0x1000")
    assert (bp.addr, bp.rw, bp.length) == (0x1000, 0, 1)


def test_parse_hwbp_write():
    bp = cli._parse_hwbp("0x2000:w:4")
    assert (bp.addr, bp.rw, bp.length) == (0x2000, 1, 4)


@pytest.mark.parametrize("spec", ["0x3000:rw", "0x3000:a"])
def test_parse_hwbp_access(spec):
    bp = cli._parse_hwbp(spec)
    assert bp.rw == 3


def test_parse_hwbp_bad_type():
    with pytest.raises(ValueError):
        cli._parse_hwbp("0x1000:z")


# -- argument parsing ---------------------------------------------------------

def test_parser_readmsr():
    args = cli._build_parser().parse_args(["--host", "1.2.3.4", "readmsr", "0x8B"])
    assert args.command == "readmsr"
    assert args.index == 0x8B
    assert args.core == 0
    assert args.func is cli._cmd_readmsr


def test_parser_writemsr_auto_int():
    args = cli._build_parser().parse_args(
        ["--host", "1.2.3.4", "writemsr", "0x1B", "0xfee00900", "--core", "2"]
    )
    assert args.index == 0x1B
    assert args.value == 0xFEE00900
    assert args.core == 2


def test_parser_requires_command():
    with pytest.raises(SystemExit):
        cli._build_parser().parse_args(["--host", "1.2.3.4"])


# -- main() dispatch ----------------------------------------------------------

class _FakeClient:
    def __init__(self, *_a, **_k):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def os_info(self):
        return OsInfo(1, 0, 0, 1, 2025, 6, 15)


class _BoomClient:
    def __init__(self, *_a, **_k):
        pass

    def __enter__(self):
        raise ZenosConnectionError("connection refused")

    def __exit__(self, *_exc):
        return False


def test_main_success(monkeypatch, capsys):
    monkeypatch.setattr(cli, "ZenosClient", _FakeClient)
    rc = cli.main(["--host", "1.2.3.4", "osinfo"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "ZenOS" in out
    assert "0.0.1" in out


def test_main_connection_error_returns_1(monkeypatch, capsys):
    monkeypatch.setattr(cli, "ZenosClient", _BoomClient)
    rc = cli.main(["--host", "1.2.3.4", "osinfo"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "error" in err.lower()
