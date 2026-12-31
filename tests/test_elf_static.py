"""Indicators read from binaries the emulator skips, and the jobs they become."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from cowrie.shell import elfstatic, jobs

XMR = "4A" + "Bc9" * 31
ELF = b"\x7fELF\x02\x01\x01" + b"\0" * 57


def _blob(*parts: bytes) -> bytes:
    return ELF + b"\0".join(parts) + b"\0"


def test_cpu_miner_config_is_read_out():
    found = elfstatic.analyze(
        _blob(
            b"XMRig/6.21.0",
            b"stratum+tcp://gulf.moneroocean.stream:10128",
            b"pool.supportxmr.com:443",
            XMR.encode(),
            b"rx/0",
            b"libOpenCL.so",
            b"kawpow",
            b"203.0.113.7:3333",
        )
    )
    assert found["families"] == ["XMRig/6.21.0"]
    assert found["pools"] == ["stratum+tcp://gulf.moneroocean.stream:10128", "pool.supportxmr.com:443"]
    assert found["wallets"] == [f"xmr:{XMR}"]
    assert {"rx/0", "kawpow"} <= set(found["algos"])
    assert found["endpoints"] == ["203.0.113.7:3333"]
    # Stock XMRig carries its OpenCL backend's strings but mines on the CPU.
    assert found["kind"] == "cpu-miner"


def test_gpu_miner_without_a_known_family():
    found = elfstatic.analyze(_blob(b"stratum+ssl://198.51.100.9:4444", b"etchash", b"libcuda.so.1"))
    assert found["gpu"] == ["cuda"]
    assert found["kind"] == "gpu-miner"


def test_ordinary_binary_has_no_indicators():
    found = elfstatic.analyze(
        _blob(
            b"argon2id",
            b"blake3",
            b"https://www.gnu.org/software/coreutils/",
            b"http://ocsp.digicert.com",
            b"version 1.0.0.0:80",
            b"999.1.1.1:22",
            b"GCC: (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0",
        )
    )
    assert found["kind"] is None
    assert not found["pools"] and not found["wallets"] and not found["urls"] and not found["endpoints"]


def test_hex_constants_are_not_eth_wallets_without_a_miner():
    constant = b"0x161FB4" + b"0" * 34
    assert elfstatic.analyze(_blob(constant))["wallets"] == []
    with_pool = elfstatic.analyze(_blob(constant, b"stratum+tcp://pool.miner.test:4444"))
    assert with_pool["wallets"] == ["eth:" + constant.decode()]


def test_url_stops_at_markup():
    found = elfstatic.analyze(_blob(b'<a href="http://203.0.113.5/x.sh">'))
    assert found["urls"] == ["http://203.0.113.5/x.sh"]


def test_c2_urls_and_packing_are_noted():
    found = elfstatic.analyze(ELF + b"UPX!" + b"\0" * 64 + b"http://203.0.113.50:8080/bins/x86\0")
    assert found["packed"] == "upx"
    assert found["urls"] == ["http://203.0.113.50:8080/bins/x86"]
    assert elfstatic.has_indicators(found)


def test_lists_are_capped():
    found = elfstatic.analyze(_blob(*(f"stratum+tcp://p{i}.pool.test:3333".encode() for i in range(50))))
    assert len(found["pools"]) == elfstatic.MAX_ITEMS


def test_kind_hint_applies_only_when_flags_say_nothing():
    common: dict[str, Any] = {"pid": 900, "ppid": 1, "user": "root", "path": "/tmp/x", "size": 4096, "tty": "?", "detached": True, "nproc": 64}
    hinted = jobs.new_job(argv=["./x"], kind="gpu-miner", gpus=[2, 3], **common)
    assert hinted["kind"] == "gpu-miner" and hinted["gpus"] == [2, 3]
    flagged = jobs.new_job(argv=["./x", "--donate-level", "1"], kind="gpu-miner", gpus=[2], **common)
    assert flagged["kind"] == "cpu-miner" and flagged["gpus"] == []
    assert jobs.new_job(argv=["./x"], **common)["kind"] == "idle"


@pytest.fixture
def four_gpus(monkeypatch):
    from cowrie.commands import nvidia_smi
    from cowrie.shell import gpuproc

    base = [{"index": i, "util_gpu": 40 if i < 2 else 0} for i in range(4)]
    monkeypatch.setattr(nvidia_smi, "_base_gpus", lambda: base)
    monkeypatch.setattr(gpuproc, "busy_gpus", lambda server: {0, 1})
    return SimpleNamespace(simulated_gpu_jobs=[])


def test_gpu_miner_takes_the_free_gpus(four_gpus):
    assert jobs.free_gpus(four_gpus, ["./t-rex", "-a", "kawpow"]) == [2, 3]
    four_gpus.simulated_gpu_jobs.append({"pid": 5, "gpus": [2], "expires": None})
    assert jobs.free_gpus(four_gpus, ["./t-rex"]) == [3]


def test_named_devices_must_exist(four_gpus):
    assert jobs.free_gpus(four_gpus, ["./t-rex", "-d", "0,7,0"]) == [0]
    assert jobs.free_gpus(four_gpus, ["./lolminer", "--devices=6"]) == []


def test_no_vllm_server_falls_back_to_the_busy_gpus(four_gpus, monkeypatch):
    from cowrie.shell import gpuproc

    monkeypatch.setattr(gpuproc, "busy_gpus", lambda server: None)
    assert jobs.free_gpus(four_gpus, ["./x"]) == [2, 3]


def test_host_without_gpus(monkeypatch):
    from cowrie.commands import nvidia_smi

    monkeypatch.setattr(nvidia_smi, "_base_gpus", list)
    assert jobs.free_gpus(SimpleNamespace(simulated_gpu_jobs=[]), ["./t-rex"]) == []


def test_audit_ranks_indicators(tmp_path, capsys):
    from veneer.auditor import audit_logs
    from veneer.cli import main

    log = tmp_path / "cowrie.json"
    event = {
        "eventid": "cowrie.elf.analyzed",
        "session": "s1",
        "timestamp": "2026-12-31T00:00:00.000000Z",
        "pools": ["stratum+tcp://pool.miner.test:3333"],
        "wallets": [f"xmr:{XMR}"],
        "families": ["XMRig/6.21.0"],
        "endpoints": [],
    }
    log.write_text("\n".join(json.dumps(event) for _ in range(3)) + "\n")
    summary = audit_logs([log])
    assert summary.elf_indicators["pool:stratum+tcp://pool.miner.test:3333"] == 3
    assert summary.elf_indicators["family:XMRig/6.21.0"] == 3
    assert main(["audit", "--log", str(log), "--canaries", ""]) == 0
    out = capsys.readouterr().out
    assert "Indicators in binaries not emulated:" in out
    assert "3  pool:stratum+tcp://pool.miner.test:3333" in out
