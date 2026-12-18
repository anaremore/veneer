"""Anti-fingerprinting tests: persona-driven command output and beacon hygiene.

Cowrie command emulation needs Twisted. When the interpreter running pytest has
no Twisted, those tests run in a subprocess under the interpreter named by
$VENEER_COWRIE_PYTHON (e.g. a Cowrie virtualenv); they are skipped when
neither is available. Beacon tests are pure standard library.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import socket
import subprocess
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from veneer.entropy import resolve_profile
from veneer.schema import load_persona

REPO_ROOT = Path(__file__).resolve().parent.parent
PRESETS_DIR = REPO_ROOT / "presets"
BEACON_PATH = REPO_ROOT / "scripts" / "gpu_ai_beacon.py"

COMMANDS = [
    "nvidia-smi -L",
    "nvidia-smi topo -m",
    "lspci",
    "lspci -nn",
    "lscpu",
    "dmesg",
    "sinfo",
    "squeue",
    "nvcc --version",
    "dcgmi discovery",
    "ibstat",
    "ls /dev",
    "ls /dev/infiniband",
    "getconf _NPROCESSORS_ONLN",
    "systemctl",
    "docker info",
    "dmidecode -s system-product-name",
    "ifconfig",
    "netstat -x",
    "lsb_release -d",
]

# Runs inside a Twisted-capable interpreter; prints {"commands": {...}, "devices": {...}}.
_HARNESS = r'''
import json, os, re, sys
cmds = json.loads(sys.argv[1])
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport
from cowrie.shell import devices

proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
tr = FakeTransport("", "31337")
proto.makeConnection(tr)
tr.clear()
prompt = re.compile(rb"[^\n]*@[^\n]*[#$] $")
out = {}
for c in cmds:
    proto.lineReceived(c.encode() + b"\n")
    raw = prompt.sub(b"", tr.value())
    out[c] = raw.decode("utf-8", "replace")
    tr.clear()
nodes = [p for p, *_ in devices.nodes()]
dev = {
    "nvidia_nodes": sorted(p for p in nodes if p.startswith("/dev/nvidia")),
    "ib_nodes": sorted(p for p in nodes if p.startswith("/dev/infiniband")),
    "nvidia0": devices.device_number("/dev/nvidia0"),
    "nvidia3": devices.device_number("/dev/nvidia3"),
    "nvidia7": devices.device_number("/dev/nvidia7"),
    "nvidia_bin": proto.fs.exists("/usr/bin/nvidia-smi"),
}
proto.connectionLost()
print("@@JSON@@" + json.dumps({"commands": out, "devices": dev}))
'''


def _cowrie_python() -> str | None:
    # src/twisted/plugins is a namespace package, so probe a real Twisted module.
    try:
        if importlib.util.find_spec("twisted.conch") is not None:
            return sys.executable
    except (ImportError, ValueError):
        pass
    cand = os.environ.get("VENEER_COWRIE_PYTHON", "")
    return cand if cand and Path(cand).is_file() else None


def _write_profile(tmp_path: Path, preset: str, seed: str) -> tuple[Path, dict[str, Any]]:
    spec = load_persona(PRESETS_DIR / f"{preset}.yaml")
    spec.seed = seed
    prof = resolve_profile(spec)
    path = tmp_path / f"{preset}-profile.json"
    path.write_text(json.dumps(prof), encoding="utf-8")
    return path, prof


def _run_cowrie(profile: Path | None, tmp_path: Path) -> dict[str, Any]:
    py = _cowrie_python()
    if py is None:
        pytest.skip("Twisted not available (set VENEER_COWRIE_PYTHON to a Cowrie interpreter)")
    empty_txt = tmp_path / "empty-txtcmds"
    empty_txt.mkdir(exist_ok=True)
    env = dict(os.environ)
    env.pop("VENEER_PROFILE", None)
    if profile is not None:
        env["VENEER_PROFILE"] = str(profile)
    env["PYTHONPATH"] = str(REPO_ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    env["COWRIE_HONEYPOT_DATA_PATH"] = "data"
    env["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"
    env["COWRIE_HONEYPOT_TXTCMDS_PATH"] = str(empty_txt)
    env["PYTHONIOENCODING"] = "utf-8"
    proc = subprocess.run(
        [py, "-c", _HARNESS, json.dumps(COMMANDS)],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr[-4000:]
    marker = proc.stdout.rfind("@@JSON@@")
    assert marker >= 0, proc.stdout[-2000:] + proc.stderr[-2000:]
    return json.loads(proc.stdout[marker + len("@@JSON@@") :])


def _lscpu_field(text: str, label: str) -> str:
    for line in text.splitlines():
        if line.strip().startswith(label + ":"):
            return line.split(":", 1)[1].strip()
    return ""


# --------------------------------------------------------------------------
# Cowrie command emulation
# --------------------------------------------------------------------------


@pytest.fixture(scope="module")
def cpu_run(tmp_path_factory: pytest.TempPathFactory) -> tuple[dict[str, Any], dict[str, Any]]:
    tmp = tmp_path_factory.mktemp("cpu")
    path, prof = _write_profile(tmp, "linux-server-cpu", "c" * 32)
    return _run_cowrie(path, tmp), prof


@pytest.fixture(scope="module")
def gpu_run(tmp_path_factory: pytest.TempPathFactory) -> tuple[dict[str, Any], dict[str, Any]]:
    tmp = tmp_path_factory.mktemp("gpu")
    path, prof = _write_profile(tmp, "gpu-infer-a100-4x", "a" * 32)
    return _run_cowrie(path, tmp), prof


@pytest.fixture(scope="module")
def legacy_run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    tmp = tmp_path_factory.mktemp("legacy")
    return _run_cowrie(None, tmp)


GPU_TELLS = re.compile(r"nvidia|h100|dgx|nvswitch|cuda|10de:", re.IGNORECASE)


def test_cpu_only_has_no_gpu_tells(cpu_run: tuple[dict[str, Any], dict[str, Any]]) -> None:
    res, prof = cpu_run
    out, dev = res["commands"], res["devices"]

    for cmd, name in (
        ("nvidia-smi -L", "nvidia-smi"),
        ("nvidia-smi topo -m", "nvidia-smi"),
        ("sinfo", "sinfo"),
        ("squeue", "squeue"),
        ("nvcc --version", "nvcc"),
        ("dcgmi discovery", "dcgmi"),
        ("ibstat", "ibstat"),
        ("docker info", "docker"),
    ):
        assert f"{name}: command not found" in out[cmd], (cmd, out[cmd])

    for cmd in ("lspci", "lspci -nn", "dmesg", "ls /dev", "systemctl", "netstat -x", "ifconfig"):
        assert not GPU_TELLS.search(out[cmd]), (cmd, GPU_TELLS.search(out[cmd]).group(0))
    assert "Infiniband" not in out["lspci"]
    assert "ibp25s0" not in out["ifconfig"]
    assert "No such file or directory" in out["ls /dev/infiniband"]

    assert dev["nvidia_nodes"] == []
    assert dev["ib_nodes"] == []
    assert dev["nvidia0"] is None
    assert dev["nvidia_bin"] is False

    cpu = prof["hardware"]["cpu"]
    assert _lscpu_field(out["lscpu"], "CPU(s)") == str(cpu["total_vcpus"])
    assert _lscpu_field(out["lscpu"], "Model name") == cpu["model"]
    assert out["getconf _NPROCESSORS_ONLN"].strip() == str(cpu["total_vcpus"])
    assert f"Allowing {cpu['total_vcpus']} CPUs" in out["dmesg"]
    assert f"{prof['hardware']['ram_gb'] * 1024 * 1024}K available" in out["dmesg"]
    assert prof["os"]["kernel_version"] in out["dmesg"]
    assert out["dmidecode -s system-product-name"].strip() == prof["hardware"]["platform_name"]
    assert prof["os"]["pretty_name"] in out["lsb_release -d"]
    assert prof["identity"]["internal_ip"] in out["ifconfig"]
    assert prof["identity"]["primary_mac"].lower() in out["ifconfig"]


def test_gpu_profile_matches_persona_hardware(gpu_run: tuple[dict[str, Any], dict[str, Any]]) -> None:
    res, prof = gpu_run
    out, dev = res["commands"], res["devices"]
    gpus = prof["hardware"]["gpu"]["devices"]
    assert len(gpus) == 4

    listed = [ln for ln in out["nvidia-smi -L"].splitlines() if ln.startswith("GPU ")]
    assert len(listed) == 4
    for g, line in zip(gpus, listed):
        assert g["model"] in line and g["uuid"] in line

    nv_lines = [ln for ln in out["lspci -nn"].splitlines() if "NVIDIA" in ln]
    assert len(nv_lines) == 4, out["lspci -nn"]
    assert all("GA100 [A100 SXM4 80GB]" in ln and "[10de:20b2]" in ln for ln in nv_lines)
    for g in gpus:
        assert any(ln.startswith(g["pci_bus"].split(":", 1)[1]) for ln in nv_lines)
    assert "H100" not in out["lspci"] and "NVSwitch" not in out["lspci"]
    assert "AMD" in out["lspci"]  # EPYC host bridge, not an Intel C741 chipset

    assert "H100" not in out["dmesg"] and "DGX" not in out["dmesg"]
    assert out["dmesg"].count("[10de:20b2]") == 4
    assert prof["hardware"]["gpu"]["driver_version"] in out["dmesg"]

    assert dev["nvidia_nodes"] == sorted(
        ["/dev/nvidia0", "/dev/nvidia1", "/dev/nvidia2", "/dev/nvidia3"]
        + ["/dev/nvidia-caps/nvidia-cap1", "/dev/nvidia-caps/nvidia-cap2"]
        + ["/dev/nvidia-modeset", "/dev/nvidia-uvm", "/dev/nvidia-uvm-tools", "/dev/nvidiactl"]
    )
    assert dev["nvidia3"] == [195, 3]
    assert dev["nvidia7"] is None

    cpu = prof["hardware"]["cpu"]
    assert _lscpu_field(out["lscpu"], "CPU(s)") == str(cpu["total_vcpus"])
    assert _lscpu_field(out["lscpu"], "Vendor ID") == "AuthenticAMD"
    assert "a100*" in out["sinfo"] and prof["identity"]["hostname"] in out["sinfo"]
    assert "dgx-h100" not in out["sinfo"]
    topo_header = out["nvidia-smi topo -m"].splitlines()[0]
    assert "GPU3" in topo_header and "GPU4" not in topo_header
    assert "nvidia-fabricmanager" not in out["systemctl"]
    assert f"CPUs: {cpu['total_vcpus']}" in out["docker info"]


def test_legacy_without_profile_is_unchanged(legacy_run: dict[str, Any]) -> None:
    out, dev = legacy_run["commands"], legacy_run["devices"]
    listed = [ln for ln in out["nvidia-smi -L"].splitlines() if ln.startswith("GPU ")]
    assert len(listed) == 8
    assert all("NVIDIA H100 80GB HBM3" in ln for ln in listed)
    assert out["lspci"].count("GH100 [H100 SXM5 80GB]") == 8
    assert out["lspci"].count("NVSwitch") == 4
    assert "DMI: NVIDIA DGX H100/DGX H100" in out["dmesg"]
    assert "Allowing 224 CPUs" in out["dmesg"]
    assert "dgx-h100-[02-04]" in out["sinfo"]
    assert out["getconf _NPROCESSORS_ONLN"].strip() == "224"
    assert dev["nvidia7"] == [195, 7]
    assert "/dev/nvidia-nvswitch0" in dev["nvidia_nodes"]
    assert out["dmidecode -s system-product-name"].strip() == "DGXH100"


# --------------------------------------------------------------------------
# Beacon
# --------------------------------------------------------------------------


@pytest.fixture()
def beacon(tmp_path: Path) -> Any:
    spec = importlib.util.spec_from_file_location("gpu_ai_beacon_under_test", BEACON_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod._LOG_PATH = tmp_path / "beacon.jsonl"
    return mod


def _serve(handler: type) -> tuple[ThreadingHTTPServer, int]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def _raw(port: int, payload: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(payload)
        chunks = []
        while True:
            try:
                data = s.recv(65536)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks)


def _get(port: int, path: str) -> tuple[int, dict[str, str], bytes]:
    resp = _raw(port, f"GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
    head, _, body = resp.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    code = int(lines[0].split()[1])
    headers = {k.lower(): v.strip() for k, _, v in (ln.partition(":") for ln in lines[1:])}
    return code, headers, body


LEAK_MARKERS = (b"<!DOCTYPE HTML", b"Error code", b"Error response", b"BaseHTTP", b"SimpleHTTP", b"Message: ")

BAD_REQUESTS = (
    b"GARBAGE\r\n\r\n",
    b"GET / HTTP/9.9\r\n\r\n",
    b"GET /" + b"a" * 70000 + b" HTTP/1.1\r\n\r\n",
    b"FOO /metrics HTTP/1.1\r\nHost: x\r\n\r\n",
    b"PUT /api/version HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
    b"PATCH /v1/models HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
)


@pytest.mark.parametrize(
    "handler_name", ["DCGMHandler", "RayHandler", "VLLMHandler", "OllamaHandler", "DockerAPIHandler", "JupyterHandler"]
)
def test_beacon_errors_never_leak_python_html(beacon: Any, handler_name: str) -> None:
    srv, port = _serve(getattr(beacon, handler_name))
    try:
        for payload in BAD_REQUESTS:
            resp = _raw(port, payload)
            assert resp.startswith(b"HTTP/1.1 "), (handler_name, payload[:30], resp[:200])
            for marker in LEAK_MARKERS:
                assert marker not in resp, (handler_name, payload[:30], resp[:400])
            status = int(resp.split(b" ", 2)[1])
            assert status in (400, 404, 405, 414, 505) or status < 400, (handler_name, status)
            head = resp.partition(b"\r\n\r\n")[0].lower()
            assert b"basehttp" not in head and b"python/3.1" not in head.replace(b"python/3.10 aiohttp", b"")
    finally:
        srv.shutdown()
        srv.server_close()


def test_beacon_error_bodies_are_framework_shaped(beacon: Any) -> None:
    cases = {
        "VLLMHandler": (b"PATCH /v1/models HTTP/1.1\r\nHost: x\r\n\r\n", b'{"detail": "Method Not Allowed"}'),
        "RayHandler": (b"PATCH /api/version HTTP/1.1\r\nHost: x\r\n\r\n", b"405: Method Not Allowed"),
        "DockerAPIHandler": (b"PATCH /info HTTP/1.1\r\nHost: x\r\n\r\n", b'{"message": "page not found"}'),
        "DCGMHandler": (b"GARBAGE\r\n\r\n", b"400 Bad Request"),
    }
    for name, (payload, expected) in cases.items():
        srv, port = _serve(getattr(beacon, name))
        try:
            resp = _raw(port, payload)
            assert resp.partition(b"\r\n\r\n")[2].strip() == expected, (name, resp)
        finally:
            srv.shutdown()
            srv.server_close()
    srv, port = _serve(beacon.DCGMHandler)
    try:
        resp = _raw(port, b"GARBAGE\r\n\r\n")
        assert b"\r\nserver:" not in resp.lower()  # Go net/http sends no Server header
    finally:
        srv.shutdown()
        srv.server_close()


def test_beacon_renders_profile_hardware(beacon: Any, tmp_path: Path) -> None:
    path, prof = _write_profile(tmp_path, "gpu-infer-a100-4x", "b" * 32)
    beacon.load_profile_file(path)
    host = prof["identity"]["hostname"]
    gpus = prof["hardware"]["gpu"]["devices"]
    cpu_total = prof["hardware"]["cpu"]["total_vcpus"]

    srv, port = _serve(beacon.DCGMHandler)
    try:
        code, _, body = _get(port, "/metrics")
        text = body.decode()
        assert code == 200
        assert "H100" not in text
        temp_lines = [ln for ln in text.splitlines() if ln.startswith("DCGM_FI_DEV_GPU_TEMP{")]
        assert len(temp_lines) == 4
        for g in gpus:
            assert f'UUID="{g["uuid"]}"' in text
        assert f'modelName="{gpus[0]["model"]}"' in text
        assert f'Hostname="{host}"' in text
    finally:
        srv.shutdown()
        srv.server_close()

    srv, port = _serve(beacon.DockerAPIHandler)
    try:
        code, headers, body = _get(port, "/info")
        info = json.loads(body)
        assert info["NCPU"] == cpu_total
        assert info["MemTotal"] == int(prof["hardware"]["ram_gb"] * 1024**3 * 0.984375)
        assert info["Name"] == host
        assert "H100" not in info["ID"]
        assert info["OperatingSystem"] == prof["os"]["pretty_name"]
        assert info["DefaultRuntime"] == "nvidia"
    finally:
        srv.shutdown()
        srv.server_close()

    srv, port = _serve(beacon.RayHandler)
    try:
        _, _, body = _get(port, "/api/cluster_status")
        usage = json.loads(body)["data"]["clusterStatus"]["loadMetricsReport"]["usage"]
        assert usage["GPU"][1] == 4.0
        assert usage["CPU"][1] == float(cpu_total)
        assert "accelerator_type:A100" in usage
        _, _, body = _get(port, "/nodes")
        node = json.loads(body)["data"]["summary"][0]
        assert node["hostname"] == host
        assert [g["name"] for g in node["gpus"]] == [gpus[0]["model"]] * 4
        _, _, body = _get(port, "/")
        assert b"8x H100" not in body and b"4x A100" in body
    finally:
        srv.shutdown()
        srv.server_close()

    srv, port = _serve(beacon.JupyterHandler)
    try:
        _, _, body = _get(port, "/lab")
        assert b"8x H100" not in body and b"H100" not in body
        assert host.encode() in body
    finally:
        srv.shutdown()
        srv.server_close()

    smi = "\n".join(beacon._synthesize_nvidia_smi(["-L"]))
    assert smi.count("GPU ") == 4 and "H100" not in smi and gpus[2]["uuid"] in smi


def test_beacon_cpu_profile_has_no_gpu_runtime(beacon: Any, tmp_path: Path) -> None:
    path, prof = _write_profile(tmp_path, "linux-server-cpu", "d" * 32)
    beacon.load_profile_file(path)
    assert beacon._active_gpus() == []
    srv, port = _serve(beacon.DockerAPIHandler)
    try:
        _, _, body = _get(port, "/info")
        info = json.loads(body)
        assert info["DefaultRuntime"] == "runc" and "nvidia" not in info["Runtimes"]
        assert info["NCPU"] == prof["hardware"]["cpu"]["total_vcpus"]
    finally:
        srv.shutdown()
        srv.server_close()
    assert "NVIDIA-SMI has failed" in beacon._synthesize_nvidia_smi(["-q"])[0]
