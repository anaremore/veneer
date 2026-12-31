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


def _run_cowrie(
    profile: Path | None,
    tmp_path: Path,
    harness: str = _HARNESS,
    argv: list[str] | None = None,
) -> dict[str, Any]:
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
        [py, "-c", harness, *(argv if argv is not None else [json.dumps(COMMANDS)])],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=300,
        check=False,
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
    for g, line in zip(gpus, listed, strict=True):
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
        [
            "/dev/nvidia0", "/dev/nvidia1", "/dev/nvidia2", "/dev/nvidia3",
            "/dev/nvidia-caps/nvidia-cap1", "/dev/nvidia-caps/nvidia-cap2",
            "/dev/nvidia-modeset", "/dev/nvidia-uvm", "/dev/nvidia-uvm-tools", "/dev/nvidiactl",
        ]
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
    mod.state.reset()  # beacon globals are shared across loads; start every test pristine
    mod._LOG_PATH = tmp_path / "beacon.jsonl"
    return mod


def _serve(handler: type) -> tuple[ThreadingHTTPServer, int]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    srv.daemon_threads = True
    threading.Thread(
        target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    ).start()
    return srv, srv.server_address[1]


def _raw(port: int, payload: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(payload)
        chunks = []
        while True:
            try:
                data = s.recv(65536)
            except TimeoutError:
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
        "VLLMHandler": (b"PATCH /v1/models HTTP/1.1\r\nHost: x\r\n\r\n", b'{"detail":"Method Not Allowed"}'),
        "RayHandler": (b"PATCH /api/version HTTP/1.1\r\nHost: x\r\n\r\n", b"405: Method Not Allowed"),
        "DockerAPIHandler": (b"PATCH /info HTTP/1.1\r\nHost: x\r\n\r\n", b'{"message":"page not found"}'),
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
        code, _headers, body = _get(port, "/info")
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


@pytest.mark.parametrize("preset", ["dgx-h100-8x", "gpu-infer-a100-4x", "workstation-rtx4090"])
def test_beacon_nvidia_smi_on_compiled_profiles(beacon: Any, tmp_path: Path, preset: str) -> None:
    path, prof = _write_profile(tmp_path, preset, "7" * 32)
    beacon.load_profile_file(path)
    gpus = prof["hardware"]["gpu"]["devices"]
    total = gpus[0]["memory_mib"]

    rows = beacon._synthesize_nvidia_smi(
        ["--query-gpu=memory.used,memory.total,power.draw", "--format=csv,noheader,nounits"]
    )
    assert len(rows) == len(gpus)
    for row in rows:
        used, mem_total, watts = (float(x) for x in row.split(","))
        assert 0 < used < mem_total == total
        assert watts <= gpus[0]["tdp_watts"]
    apps = beacon._synthesize_nvidia_smi(["--query-compute-apps=used_memory", "--format=csv,noheader,nounits"])
    assert apps and all(0 < int(a) < total for a in apps)
    table = "\n".join(beacon._synthesize_nvidia_smi([]))
    assert table.count("Default |") == len(gpus) and f"/ {total}MiB" in table
    assert any("FB Memory Usage" in ln for ln in beacon._synthesize_nvidia_smi(["-q"]))

    # The rest of the host identity follows the profile too.
    assert beacon._synthesize_shell_reply("uname -r").strip() == prof["os"]["kernel_version"]
    environ = beacon._synthesize_shell_reply("env")
    assert prof["canaries"]["vllm_api_key"] in environ
    assert f"CUDA_VISIBLE_DEVICES={','.join(str(g['index']) for g in gpus)}\n" in environ


def test_beacon_listeners_follow_profile_services(beacon: Any, tmp_path: Path) -> None:
    path, prof = _write_profile(tmp_path, "gpu-infer-a100-4x", "8" * 32)
    services = prof["services"]
    services["vllm"].update(enabled=True, port=8080)  # takes the disabled MCP server's default
    services["mcp"].update(enabled=False, port=8080)
    services["ray"].update(enabled=True, port=18265)
    path.write_text(json.dumps(prof), encoding="utf-8")
    specs = {port: handler for port, handler, _ in beacon._listener_specs(beacon.load_profile_file(path))}
    assert specs[8080] is beacon.VLLMHandler and specs[18265] is beacon.RayHandler
    assert 8000 not in specs and 8265 not in specs

    services["mcp"].update(enabled=True, port=9001)
    path.write_text(json.dumps(prof), encoding="utf-8")
    specs = {port: handler for port, handler, _ in beacon._listener_specs(beacon.load_profile_file(path))}
    assert specs[9001] is beacon.MCPHandler
    legacy = {port for port, _, _ in beacon._listener_specs(beacon.PROFILES["dgx-h100-01"])}
    assert legacy == {9400, 8265, 8000, 11434, 2375, 8888, 8080}


def test_beacon_head_ping_and_compact_json(beacon: Any) -> None:
    def ask(handler: str, request: str) -> tuple[bytes, bytes]:
        srv, port = _serve(getattr(beacon, handler))
        try:
            raw = _raw(port, f"{request} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
        finally:
            srv.shutdown()
            srv.server_close()
        head, _, body = raw.partition(b"\r\n\r\n")
        return head, body

    for path in ("/_ping", "/v1.47/_ping"):
        head, body = ask("DockerAPIHandler", f"HEAD {path}")
        assert head.startswith(b"HTTP/1.1 200 ") and body == b""
        for field in (b"Api-Version: 1.47", b"Ostype: linux", b"Docker-Experimental: false"):
            assert field in head
    assert ask("DockerAPIHandler", "GET /_ping")[1] == b"OK"
    assert ask("DockerAPIHandler", "HEAD /info")[0].startswith(b"HTTP/1.1 404 ")
    head, body = ask("OllamaHandler", "HEAD /")
    assert head.startswith(b"HTTP/1.1 200 ") and b"Content-Length: 17" in head and body == b""
    assert ask("VLLMHandler", "HEAD /v1/models")[0].startswith(b"HTTP/1.1 405 ")

    for handler, path in (("DockerAPIHandler", "/version"), ("OllamaHandler", "/api/tags"), ("VLLMHandler", "/v1/models")):
        text = ask(handler, f"GET {path}")[1].decode()
        assert text.rstrip("\n") == json.dumps(json.loads(text), separators=(",", ":"), ensure_ascii=False)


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

@pytest.fixture(scope="module")
def compiled_a100(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, dict[str, Any]]:
    """A compiled non-default persona (gpu-infer-a100-4x): full runtime/ with persona.sqlite."""
    from veneer.compiler import compile_persona

    base = tmp_path_factory.mktemp("a100-runtime")
    spec = load_persona(PRESETS_DIR / "gpu-infer-a100-4x.yaml")
    spec.seed = "e" * 32
    prof = compile_persona(spec, REPO_ROOT, base / "runtime", base / "data")
    return base / "runtime", prof


def test_beacon_serves_the_compiled_runtime_not_the_repo_honeyfs(
    beacon: Any, compiled_a100: tuple[Path, dict[str, Any]]
) -> None:
    rt, prof = compiled_a100
    facts = json.loads((rt / "beacon" / "facts.json").read_text(encoding="utf-8"))
    beacon.load_profile_file(rt / "profile.json", strict=True)
    state = beacon.state
    assert rt.resolve() / "persona.sqlite" == state._HOST_FS_SQLITE
    assert rt.resolve() / "honeyfs" == state._HONEYFS_ROOT
    host, ip, admin = (prof["identity"][k] for k in ("hostname", "internal_ip", "admin_user"))
    assert admin != "mladmin" and host != "dgx-h100-01"

    hosts = beacon._synthesize_shell_reply("cat /etc/hosts")
    assert host in hosts and ip in hosts and "dgx-h100-01" not in hosts
    assert hosts.encode() == (rt / "honeyfs" / "etc" / "hosts").read_bytes().replace(b"\r\n", b"\n")
    passwd = beacon._synthesize_shell_reply("cat /etc/passwd")
    assert f"\n{admin}:" in passwd and "mladmin" not in passwd
    assert prof["os"]["pretty_name"] in beacon._synthesize_shell_reply("cat /etc/os-release")
    meminfo = beacon._synthesize_shell_reply("cat /proc/meminfo")
    assert meminfo.encode() == (rt / "honeyfs" / "proc" / "meminfo").read_bytes().replace(b"\r\n", b"\n")
    # Directory listings come from persona.sqlite (the GPU topology exists only in the VFS).
    gpus = beacon._synthesize_shell_reply("ls /proc/driver/nvidia/gpus").split()
    assert sorted(gpus) == sorted(d["pci_bus"] for d in prof["hardware"]["gpu"]["devices"])
    assert admin in beacon._synthesize_shell_reply("ls /home").split()

    # Keyed identifiers and monotonic uptime follow facts.json on every surface.
    assert beacon._synthesize_shell_reply("cat /proc/sys/kernel/random/boot_id").strip() == facts["boot_id"]
    up = float(beacon._synthesize_shell_reply("cat /proc/uptime").split()[0])
    assert up >= prof["os"]["boot_offset"]
    assert beacon._docker_engine_id() == facts["docker_engine_id"]
    srv, port = _serve(beacon.DockerAPIHandler)
    try:
        info = json.loads(_get(port, "/info")[2])
        assert info["ID"] == facts["docker_engine_id"] and info["Name"] == host
    finally:
        srv.shutdown()
        srv.server_close()
    smi = "\n".join(beacon._synthesize_nvidia_smi(["-L"]))
    assert re.findall(r"UUID: (GPU-[0-9a-f-]+)", smi) == facts["hardware"]["gpu_uuids"]


def test_beacon_profile_file_fails_closed(beacon: Any, tmp_path: Path) -> None:
    bare, _prof = _write_profile(tmp_path, "gpu-infer-a100-4x", "f" * 32)
    before = dict(beacon.state._PROFILE)
    with pytest.raises(ValueError, match="facts"):
        beacon.load_profile_file(bare, strict=True)  # no compiled facts.json / persona.sqlite
    assert before == beacon.state._PROFILE  # nothing half-loaded
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError):
        beacon.load_profile_file(broken)
    log = tmp_path / "log" / "beacon.jsonl"
    for path in (bare, broken, tmp_path / "missing.json"):
        assert beacon.main(["--profile-file", str(path), "--log", str(log)]) == 2


def test_beacon_rejects_facts_from_another_build(
    beacon: Any, compiled_a100: tuple[Path, dict[str, Any]], tmp_path: Path
) -> None:
    import shutil

    rt = tmp_path / "rt"
    shutil.copytree(compiled_a100[0], rt)
    view = rt / "beacon" / "facts.json"
    data = json.loads(view.read_text(encoding="utf-8"))
    data["identity"]["hostname"] = "someone-elses-node"
    view.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="does not belong"):
        beacon.load_profile_file(rt / "profile.json")
    (rt / "beacon" / "facts.json").unlink()
    (rt / "facts.json").unlink()
    (rt / "persona.sqlite").write_bytes(b"garbage")
    with pytest.raises(ValueError):
        beacon.load_profile_file(rt / "profile.json", strict=True)


# --------------------------------------------------------------------------
# SSH KEXINIT / HASSH-server alignment
# --------------------------------------------------------------------------

# Runs inside a Twisted-capable interpreter; prints the server KEXINIT name-lists.
_SSH_HARNESS = r'''
import json, os, struct, sys, tempfile
from twisted.conch.ssh import transport as conch
from twisted.conch.ssh.common import NS, getNS
from twisted.internet.address import IPv4Address
from twisted.internet.testing import StringTransport
from cowrie.ssh.factory import CowrieSSHFactory
from cowrie.ssh.transport import HoneyPotSSHTransport

def kexinit(primes):
    f = CowrieSSHFactory("shell", None)
    f.privateKeys = {b"ssh-rsa": None, b"ecdsa-sha2-nistp256": None, b"ssh-ed25519": None}
    f.primes = primes
    f.ourVersionString = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"
    t = f.buildProtocol(IPv4Address("TCP", "198.51.100.7", 50022))
    tr = StringTransport(peerAddress=IPv4Address("TCP", "198.51.100.7", 50022))
    t.makeConnection(tr)
    t.dataReceived(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")
    raw = tr.value()
    banner, raw = raw.split(b"\r\n", 1)
    plen, padlen = struct.unpack(">IB", raw[:5])
    payload = raw[5 : 4 + plen - padlen]
    assert payload[0] == conch.MSG_KEXINIT, payload[:1]
    names = getNS(payload[17:], 10)[:10]
    return {
        "banner": banner.decode(),
        "padding_zero": raw[4 + plen - padlen : 4 + plen] == b"\0" * padlen,
        "lists": [n.decode().split(",") if n else [] for n in names],
    }

def talk(*chunks):
    f = CowrieSSHFactory("shell", None)
    f.privateKeys = {b"ssh-ed25519": None}
    f.primes = None
    f.ourVersionString = b"SSH-2.0-OpenSSH_8.9p1"
    t = f.buildProtocol(IPv4Address("TCP", "198.51.100.7", 50022))
    tr = StringTransport(peerAddress=IPv4Address("TCP", "198.51.100.7", 50022))
    t.makeConnection(tr)
    tr.clear()
    for c in chunks:
        t.dataReceived(c)
    return {"out": tr.value().decode("latin-1"), "closed": tr.disconnecting}

def packet(payload):
    pad = 16 - (5 + len(payload)) % 8
    return struct.pack(">IB", 1 + len(payload) + pad, pad) + payload + bytes(pad)

no_common = b"\x14" + bytes(16) + b"".join(NS(x) for x in [b"nope-kex"] + [b"none"] * 7 + [b"", b""]) + bytes(5)

def profile_error(text):
    from cowrie.core.node_profile import node_hostname
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "profile.json")
        if text is not None:
            with open(path, "w") as fh:
                fh.write(text)
        os.environ["VENEER_PROFILE"] = path
        try:
            return node_hostname()
        except Exception as exc:
            return type(exc).__name__
        finally:
            del os.environ["VENEER_PROFILE"]

S = conch.SSHServerTransport
out = {
    "ident": {
        "garbage": talk(b"GET / HTTP/1.1\r\n", b"Host: x\r\n"),
        "nul": talk(b"\x16\x03\x01\x00\x05"),
        "old": talk(b"SSH-1.5-client\r\n"),
        "max": talk(b"SSH-2.0-" + b"a" * 8184 + b"\r"),
        "long": talk(b"SSH-2.0-" + b"a" * 8185),
        "no_common_kex": talk(b"SSH-2.0-x\r\n" + packet(no_common)),
        "kexinit_only": talk(b"SSH-2.0-x\r\n"),
    },
    "profile_errors": [profile_error(None), profile_error("{not json"), profile_error("[]")],
    "no_moduli": kexinit(None),
    "moduli": kexinit({2048: [(2, 0xFFFFFFFFFFFFFFC5)]}),
    "cls": {
        "kex": [x.decode() for x in HoneyPotSSHTransport.supportedKeyExchanges],
        "ciphers": [x.decode() for x in HoneyPotSSHTransport.supportedCiphers],
        "macs": [x.decode() for x in HoneyPotSSHTransport.supportedMACs],
        "comp": [x.decode() for x in HoneyPotSSHTransport.supportedCompressions],
        "hostkeys": [x.decode() for x in HoneyPotSSHTransport.supportedPublicKeys],
    },
    "twisted": {
        "kex": [x.decode() for x in S.supportedKeyExchanges],
        "ciphers": [x.decode() for x in S.supportedCiphers],
        "macs": list(conch.SSHCiphers.macMap and [m.decode() for m in conch.SSHCiphers.macMap]),
        "hostkeys": [x.decode() for x in S.supportedPublicKeys],
    },
}
print("@@JSON@@" + json.dumps(out))
'''

# Real sshd (OpenSSH 8.9p1 - 9.6p1) server proposal order; ours must be an
# in-order subset of it.
OPENSSH_KEX = [
    "curve25519-sha256", "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
    "sntrup761x25519-sha512@openssh.com", "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
    "diffie-hellman-group14-sha256", "ext-info-s", "kex-strict-s-v00@openssh.com",
]
OPENSSH_HOSTKEYS = ["rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"]
OPENSSH_CIPHERS = [
    "chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr",
    "aes128-gcm@openssh.com", "aes256-gcm@openssh.com",
]
OPENSSH_MACS = [
    "umac-64-etm@openssh.com", "umac-128-etm@openssh.com",
    "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
    "hmac-sha1-etm@openssh.com", "umac-64@openssh.com", "umac-128@openssh.com",
    "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1",
]
# Stock Twisted Conch / stock Cowrie proposals (well-known HASSH-server tells).
STOCK_TWISTED_KEX_PREFIX = ["mlkem768x25519-sha256", "curve25519-sha256"]
STOCK_COWRIE_CIPHERS = [
    "aes128-ctr", "aes192-ctr", "aes256-ctr", "aes256-cbc", "aes192-cbc",
    "aes128-cbc", "3des-cbc", "blowfish-cbc", "cast128-cbc",
]
STOCK_COWRIE_MACS = ["hmac-sha2-512", "hmac-sha2-384", "hmac-sha2-256", "hmac-sha1", "hmac-md5"]
LEGACY = {
    "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1", "diffie-hellman-group1-sha1",
    "mlkem768x25519-sha256", "ssh-rsa", "ssh-dss", "aes128-cbc", "aes192-cbc", "aes256-cbc",
    "3des-cbc", "3des-ctr", "blowfish-cbc", "cast128-cbc", "hmac-md5", "hmac-sha2-384", "zlib",
}


def _is_ordered_subset(ours: list[str], reference: list[str]) -> bool:
    if any(name not in reference for name in ours):
        return False
    idx = [reference.index(name) for name in ours]
    return idx == sorted(idx)


@pytest.fixture(scope="module")
def ssh_kexinit(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return _run_cowrie(None, tmp_path_factory.mktemp("ssh"), _SSH_HARNESS, [])


def test_ssh_kexinit_is_openssh_aligned(ssh_kexinit: dict[str, Any]) -> None:
    twisted = ssh_kexinit["twisted"]
    for case in ("no_moduli", "moduli"):
        run = ssh_kexinit[case]
        kex, hostkeys, enc_cs, enc_sc, mac_cs, mac_sc, comp_cs, comp_sc, lang_cs, lang_sc = run["lists"]
        assert run["banner"].startswith("SSH-2.0-OpenSSH_")
        assert run["padding_zero"]  # sshd pads KEXINIT with zero bytes

        # Same order as sshd, never Twisted's ML-KEM-first default, no SHA-1 kex.
        assert _is_ordered_subset(kex, OPENSSH_KEX), kex
        assert kex[:2] == ["curve25519-sha256", "curve25519-sha256@libssh.org"]
        assert kex[: len(STOCK_TWISTED_KEX_PREFIX)] != STOCK_TWISTED_KEX_PREFIX
        assert kex != twisted["kex"]
        assert hostkeys == OPENSSH_HOSTKEYS
        assert enc_cs == enc_sc == ["aes128-ctr", "aes192-ctr", "aes256-ctr"]
        assert _is_ordered_subset(enc_cs, OPENSSH_CIPHERS)
        assert enc_cs != STOCK_COWRIE_CIPHERS and enc_cs != twisted["ciphers"]
        assert mac_cs == mac_sc == ["hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"]
        assert _is_ordered_subset(mac_cs, OPENSSH_MACS)
        assert mac_cs != STOCK_COWRIE_MACS
        assert comp_cs == comp_sc == ["none", "zlib@openssh.com"]
        assert lang_cs == lang_sc == []

        advertised = set(kex + hostkeys + enc_cs + mac_cs + comp_cs)
        assert not advertised & LEGACY, advertised & LEGACY
        # Only algorithms Twisted Conch can actually negotiate.
        assert set(kex) <= set(twisted["kex"]) | {"ext-info-s"}
        assert set(hostkeys) <= set(twisted["hostkeys"])
        assert set(enc_cs) <= set(twisted["ciphers"])
        assert set(mac_cs) <= set(twisted["macs"])

    no_moduli = ssh_kexinit["no_moduli"]["lists"][0]
    with_moduli = ssh_kexinit["moduli"]["lists"][0]
    assert "diffie-hellman-group-exchange-sha256" not in no_moduli
    assert with_moduli == [
        "curve25519-sha256", "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
        "diffie-hellman-group-exchange-sha256", "ext-info-s",
    ]

    cls = ssh_kexinit["cls"]
    assert cls["kex"] == with_moduli[:-1]
    assert cls["kex"] != twisted["kex"]
    assert cls["ciphers"] == ["aes128-ctr", "aes192-ctr", "aes256-ctr"]
    assert cls["macs"] == ["hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"]
    assert cls["comp"] == ["none", "zlib@openssh.com"]
    assert cls["hostkeys"] == OPENSSH_HOSTKEYS


def test_ssh_failures_match_openssh(ssh_kexinit: dict[str, Any]) -> None:
    ident = ssh_kexinit["ident"]
    invalid = {"out": "Invalid SSH identification string.\r\n", "closed": True}
    assert ident["garbage"] == invalid  # answered once, later lines are ignored
    assert ident["nul"] == invalid  # sshd does not wait for a newline after a NUL
    assert ident["long"] == invalid
    assert ident["max"] == {"out": "", "closed": False}  # 8192 bytes are still accepted
    assert ident["old"] == {"out": "Protocol major versions differ.\r\n", "closed": True}
    # A failed negotiation closes right after our KEXINIT, without a disconnect packet.
    refused, normal = ident["no_common_kex"], ident["kexinit_only"]
    assert refused["closed"] and not normal["closed"]
    assert len(refused["out"]) == len(normal["out"]) > 0
    assert "kex parts" not in refused["out"]


def test_explicit_profile_must_load(ssh_kexinit: dict[str, Any]) -> None:
    assert ssh_kexinit["profile_errors"] == ["FileNotFoundError", "RuntimeError", "RuntimeError"]


# --------------------------------------------------------------------------
# Served-model / process consistency (beacon, ps, docker)
# --------------------------------------------------------------------------


def _serve_get_json(beacon: Any, handler: str, path: str) -> Any:
    srv, port = _serve(getattr(beacon, handler))
    try:
        code, _headers, body = _get(port, path)
        assert code == 200, (handler, path, body[:300])
        return json.loads(body)
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.parametrize("preset", ["dgx-h100-8x", "workstation-rtx4090"])
def test_beacon_models_follow_profile(beacon: Any, tmp_path: Path, preset: str) -> None:
    path, prof = _write_profile(tmp_path, preset, "d" * 32)
    beacon.load_profile_file(path)
    vllm = prof["services"]["vllm"]

    cards = _serve_get_json(beacon, "VLLMHandler", "/v1/models")["data"]
    assert [c["id"] for c in cards] == [m for m in vllm["served_models"] if m]
    assert all(c["id"] for c in cards)  # never an empty secondary id
    base = cards[0]
    assert base["id"] == vllm["primary_model"]
    assert base["root"] == vllm["model_path"]
    assert base["max_model_len"] == vllm["max_model_len"]
    assert base["owned_by"] == "vllm" and base["parent"] is None
    for static in (1730538720, 1731100200):
        assert all(c["created"] != static for c in cards)

    tags = _serve_get_json(beacon, "OllamaHandler", "/api/tags")["models"]
    want = [t if ":" in t else f"{t}:latest" for t in prof["services"]["ollama"]["models"]]
    assert [m["name"] for m in tags] == want
    assert all(len(m["digest"]) == 64 and m["size"] > 0 for m in tags)
    loaded = _serve_get_json(beacon, "OllamaHandler", "/api/ps")["models"]
    assert [m["name"] for m in loaded] == want[:1]

    argv = beacon._vllm_args()
    assert argv[argv.index("--model") + 1] == vllm["model_path"]
    assert argv[argv.index("--tensor-parallel-size") + 1] == str(vllm["tensor_parallel_size"])


_PS_HARNESS = r"""
import json, sys
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport
import re

server = FakeServer()
with open(sys.argv[1], encoding="utf-8") as f:
    server.process = json.load(f)["command"]["ps"]
cmds = json.loads(sys.argv[2])
proto = HoneyPotInteractiveProtocol(FakeAvatar(server))
tr = FakeTransport("", "31337")
proto.makeConnection(tr)
tr.clear()
prompt = re.compile(rb"[^\n]*@[^\n]*[#$] $")
out = {}
for c in cmds:
    proto.lineReceived(c.encode() + b"\n")
    out[c] = prompt.sub(b"", tr.value()).decode("utf-8", "replace")
    tr.clear()
proto.connectionLost()
print("@@JSON@@" + json.dumps({"commands": out}))
"""


@pytest.mark.parametrize("seed", ["e" * 32, "1" * 32])  # vLLM on the host / in a container
def test_ps_and_docker_follow_generated_process_table(beacon: Any, tmp_path: Path, seed: str) -> None:
    from veneer.procs import render_cmdoutput

    path, prof = _write_profile(tmp_path, "dgx-h100-8x", seed)
    vllm = prof["services"]["vllm"]
    assert vllm["enabled"]
    cmdout = render_cmdoutput(prof)
    cmd_path = tmp_path / "cmdoutput.json"
    cmd_path.write_text(json.dumps(cmdout), encoding="utf-8")
    table = cmdout["command"]["ps"]
    api = next(p for p in table if "vllm.entrypoints" in p["COMMAND"])
    init = next(p for p in table if int(p["PID"]) == 1)

    container = vllm["container_name"]
    cmds = ["ps -ef", f"docker logs {container}", f"docker inspect {container}", "docker ps", "docker images"]
    out = _run_cowrie(path, tmp_path, _PS_HARNESS, [str(cmd_path), json.dumps(cmds)])["commands"]

    rows = [ln.split(None, 7) for ln in out["ps -ef"].splitlines()[1:] if ln.strip()]
    by_pid = {int(r[1]): r for r in rows}
    kthreads = [r for r in rows if r[7].startswith("[") and int(r[1]) != 2]
    assert kthreads
    assert {r[4] for r in kthreads} == {by_pid[1][4]}  # kernel threads share init's STIME
    assert by_pid[1][4] == init["START"]
    workers = [r for r in rows if r[7].startswith("VLLM::Worker_TP")]
    assert len(workers) == int(vllm["tensor_parallel_size"]) - 1
    assert all(int(r[2]) == int(api["PID"]) for r in workers)
    # The legacy fixed vLLM PID must not parent anything from the process table
    # (the session's own sshd/bash PIDs are random and may land on it by chance).
    table_pids = {int(p["PID"]) for p in table}
    assert all(int(r[2]) != 18420 for r in rows if int(r[1]) in table_pids)

    logs = out[f"docker logs {container}"]
    assert f"model='{vllm['model_path']}'" in logs
    assert f"tensor_parallel_size={vllm['tensor_parallel_size']}," in logs
    if vllm["model_path"] != "/raid/models/Llama-3.1-70B-Instruct":
        assert "Llama-3.1-70B-Instruct" not in logs
    in_docker = any("containerd-shim" in p["COMMAND"] for p in table)
    beacon.load_profile_file(path)
    api_ctrs = {c["Names"][0]: c["Id"] for c in _serve_get_json(beacon, "DockerAPIHandler", "/containers/json")}
    if in_docker:
        inspect = json.loads(out[f"docker inspect {container}"])
        assert inspect[0]["State"]["Pid"] == int(api["PID"])
        # The Docker API reports the same objects as the CLI, and no fleet-wide constants.
        assert inspect[0]["Id"] == api_ctrs[f"/{container}"]
    else:
        # vLLM runs on the host: neither the CLI nor the API shows a container for it.
        assert out[f"docker inspect {container}"].startswith("[]")
        assert container not in out["docker ps"].split()
        assert f"/{container}" not in api_ctrs
    assert all(cid[:12] in out["docker ps"] for cid in api_ctrs.values())
    for img in _serve_get_json(beacon, "DockerAPIHandler", "/images/json"):
        assert img["Id"].removeprefix("sha256:")[:12] in out["docker images"]
    kernel = _serve_get_json(beacon, "JupyterHandler", "/api/kernels")[0]["id"]
    token = beacon._canary_token("mcp")
    other, _ = _write_profile(tmp_path, "dgx-h100-8x", "f" * 32)
    beacon.load_profile_file(other)
    assert not set(api_ctrs.values()) & {c["Id"] for c in beacon._builtin_containers()}
    assert kernel != _serve_get_json(beacon, "JupyterHandler", "/api/kernels")[0]["id"]
    assert token.rsplit("_", 1)[1] != beacon._canary_token("mcp").rsplit("_", 1)[1]


_PLUGIN_HARNESS = """
import json
import twisted.plugins.cowrie_plugin as cp

print("@@JSON@@" + json.dumps({"tapname": cp.serviceMaker.tapname}))
"""


def test_twistd_discovers_cowrie_plugin(tmp_path: Path) -> None:
    """Ensure cowrie_plugin imports cleanly without optional backend_pool."""
    out = _run_cowrie(None, tmp_path, _PLUGIN_HARNESS)
    assert out["tapname"] == "cowrie"

