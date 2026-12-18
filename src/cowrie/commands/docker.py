from __future__ import annotations

import datetime
import hashlib
import re
from typing import Any

from cowrie.commands import hwprofile
from cowrie.core.node_profile import node_hostname, node_vllm_container, veneer_profile
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}

# Legacy (no Veneer profile) vLLM container, as before.
_LEGACY_VLLM = {
    "model_path": "/raid/models/Llama-3.1-70B-Instruct",
    "tensor_parallel_size": 4,
    "port": 8000,
    "pid": 18420,
}


def seeded_hex(label: str) -> str:
    """
    64 hex digits unique to this deployment. scripts/gpu_ai_beacon.py derives
    its Docker object ids the same way, so `docker ps` over SSH and the Docker
    API report the same containers and images.
    """
    seed = veneer_profile().get("seed") or f"legacy:{node_hostname()}"
    return hashlib.sha256(f"veneer:{seed}:{label}".encode()).hexdigest()


def _service_port(name: str, default: int) -> int:
    svc = veneer_profile().get("services", {}).get(name) or {}
    return int(svc.get("port") or default)


def _vllm_row(server: Any) -> dict[str, Any] | None:
    """The vLLM api_server entry of the host's process list (cmdoutput.json)."""
    for p in getattr(server, "process", None) or []:
        if "vllm.entrypoints" in str(p.get("COMMAND", "")):
            return p
    return None


def _start_month_day(start: str) -> str:
    """ps START ("Dec03" or "14:05" for today) as vLLM's MM-DD log date."""
    now = datetime.datetime.now(datetime.UTC)
    try:
        d = datetime.datetime.strptime(f"{now.year} {start.strip()}", "%Y %b%d").replace(
            tzinfo=datetime.UTC
        )
    except ValueError:
        return now.strftime("%m-%d")
    return d.strftime("%m-%d")


def vllm_runtime(server: Any) -> dict[str, Any]:
    """
    Model path, tensor parallelism, port, PID and start date of the vLLM
    server, from the Veneer profile and the generated process list.
    """
    vllm = veneer_profile().get("services", {}).get("vllm", {}) or {}
    row = _vllm_row(server)
    args = str(row.get("COMMAND", "")) if row else ""

    def _arg(flag: str) -> str | None:
        m = re.search(rf"{re.escape(flag)}[ =](\S+)", args)
        return m.group(1) if m else None

    path = str(vllm.get("model_path") or _arg("--model") or _LEGACY_VLLM["model_path"])
    tp = int(
        vllm.get("tensor_parallel_size")
        or _arg("--tensor-parallel-size")
        or _LEGACY_VLLM["tensor_parallel_size"]
    )
    port = int(vllm.get("port") or _arg("--port") or _LEGACY_VLLM["port"])
    pid = int(row["PID"]) if row else int(_LEGACY_VLLM["pid"])
    date = _start_month_day(str(row.get("START", ""))) if row else "12-08"
    return {"model_path": path, "tp": tp, "port": port, "pid": pid, "date": date}


def _vllm_log(rt: dict[str, Any]) -> str:
    """A vLLM startup log consistent with the runtime (sizes derived, not fixed)."""
    path, tp, port, date = rt["model_path"], max(int(rt["tp"]), 1), rt["port"], rt["date"]
    h = int(hashlib.sha256(f"{path}|{tp}".encode()).hexdigest()[:8], 16)
    name = path.rstrip("/").rsplit("/", 1)[-1].lower()
    m = re.search(r"(\d+(?:\.\d+)?)b(?![a-z])", name)
    params_b = 46.7 if "8x7b" in name else (float(m.group(1)) if m else 70.6)
    weights_gb = params_b * 2e9 / (1024**3) / tp
    blocks = 8192 + h % 24000
    hh, mm, ss = 4 + h % 14, h % 58, (h >> 8) % 45
    return (
        f"INFO {date} {hh:02d}:{mm:02d}:{ss:02d} llm_engine.py:213] Initializing an LLM engine "
        f"(v0.6.2) with config: model='{path}', tensor_parallel_size={tp}, dtype=torch.bfloat16\n"
        f"INFO {date} {hh:02d}:{mm:02d}:{ss + 5:02d} pynccl.py:63] vLLM is using nccl==2.21.5\n"
        f"INFO {date} {hh:02d}:{mm + 1:02d}:{ss + 3:02d} model_runner.py:1062] "
        f"Loading model weights took {weights_gb:.4f} GB\n"
        f"INFO {date} {hh:02d}:{mm + 1:02d}:{ss + 14:02d} gpu_executor.py:122] "
        f"# GPU blocks: {blocks}, # CPU blocks: {8192 // tp}\n"
        f"INFO:     Uvicorn running on http://0.0.0.0:{port} (Press CTRL+C to quit)\n"
        f'INFO:     127.0.0.1:{40000 + h % 20000} - "POST /v1/chat/completions HTTP/1.1" 200 OK\n'
    )


class Command_docker(HoneyPotCommand):
    latency_range = (0.045, 0.095)

    def call(self) -> None:
        if not hwprofile.docker_installed():
            hwprofile.command_not_found(self, "docker")
            return
        gpu_host = bool(hwprofile.gpus())
        if not self.args or self.args[0] in ("-h", "--help"):
            self.write(
                "Usage:  docker [OPTIONS] COMMAND\n\n"
                "Common Commands:\n"
                "  run         Create and run a new container from an image\n"
                "  exec        Execute a command in a running container\n"
                "  ps          List containers\n"
                "  images      List images\n"
                "  info        Display system-wide information\n"
            )
            return

        sub = self.args[0]
        vllm_id = seeded_hex("container:vllm")
        dcgm_id = seeded_hex("container:dcgm")
        if sub in ("-v", "--version", "version"):
            self.write("Docker version 27.3.1, build ce12230\n")
            return

        if sub == "ps":
            if not gpu_host:
                self.write(
                    "CONTAINER ID   IMAGE     COMMAND   CREATED   STATUS    PORTS     NAMES\n"
                )
                return
            vllm_port = vllm_runtime(self.protocol.user.server)["port"]
            dcgm_port = _service_port("dcgm", 9400)
            vllm_map = f"127.0.0.1:{vllm_port}->{vllm_port}/tcp"
            dcgm_map = f"127.0.0.1:{dcgm_port}->{dcgm_port}/tcp"
            self.write(
                "CONTAINER ID   IMAGE                                        COMMAND                  CREATED       STATUS       PORTS                       NAMES\n"
                f"{vllm_id[:12]}   nvcr.io/nvidia/vllm:24.09-py3                \"python3 -m vllm.ent…\"   3 days ago    Up 3 days    {vllm_map:<27} {node_vllm_container()}\n"
                f"{dcgm_id[:12]}   nvcr.io/nvidia/k8s/dcgm-exporter:3.3.8       \"/usr/bin/dcgm-expor…\"   5 weeks ago   Up 5 weeks   {dcgm_map:<27} dcgm-exporter\n"
            )
            return

        if sub == "logs":
            target = self.args[-1] if len(self.args) > 1 else ""
            if gpu_host and (target == node_vllm_container() or "vllm" in target or (target and vllm_id.startswith(target))):
                self.write(_vllm_log(vllm_runtime(self.protocol.user.server)))
            elif gpu_host and ("dcgm" in target or (target and dcgm_id.startswith(target))):
                self.write(
                    "time=\"2026-11-02T09:15:02Z\" level=info msg=\"Starting dcgm-exporter\"\n"
                    "time=\"2026-11-02T09:15:03Z\" level=info msg=\"DCGM successfully initialized!\"\n"
                    "time=\"2026-11-02T09:15:03Z\" level=info msg=\"Pipeline starting\"\n"
                )
            else:
                self.errorWrite(f"Error response from daemon: No such container: {target}\n")
                self.exit_code = 1
            return

        if sub == "inspect":
            if not gpu_host:
                target = self.args[-1] if len(self.args) > 1 else ""
                self.write("[]\n")
                self.errorWrite(f"Error: No such object: {target}\n")
                self.exit_code = 1
                return
            self.write(
                f'[{{"Id":"{vllm_id}","Name":"/{node_vllm_container()}","State":{{"Status":"running","Running":true,"Pid":{vllm_runtime(self.protocol.user.server)["pid"]}}},"HostConfig":{{"Runtime":"nvidia"}}}}]\n'
            )
            return

        if sub == "images":
            if not gpu_host:
                self.write("REPOSITORY   TAG       IMAGE ID   CREATED   SIZE\n")
                return
            self.write(
                "REPOSITORY                           TAG         IMAGE ID       CREATED        SIZE\n"
                f"nvcr.io/nvidia/vllm                  24.09-py3   {seeded_hex('image:vllm')[:12]}   5 weeks ago    18.4GB\n"
                f"nvcr.io/nvidia/pytorch               24.09-py3   {seeded_hex('image:pytorch')[:12]}   6 weeks ago    21.8GB\n"
                f"nvcr.io/nvidia/k8s/dcgm-exporter     3.3.8       {seeded_hex('image:dcgm')[:12]}   2 months ago   642MB\n"
            )
            return

        if sub == "info":
            prof = veneer_profile()
            os_name = str(prof.get("os", {}).get("pretty_name") or "Ubuntu 22.04.5 LTS")
            mem_tib = hwprofile.ram_kb() / (1024 ** 3)
            mem = f"{mem_tib:.3f}TiB" if mem_tib >= 1 else f"{hwprofile.ram_kb() / (1024 ** 2):.2f}GiB"
            if gpu_host:
                counts = " Containers: 2\n  Running: 2\n  Paused: 0\n  Stopped: 0\n Images: 3\n"
                runtimes = " Runtimes: io.containerd.runc.v2 nvidia runc\n Default Runtime: nvidia\n"
            else:
                counts = " Containers: 0\n  Running: 0\n  Paused: 0\n  Stopped: 0\n Images: 0\n"
                runtimes = " Runtimes: io.containerd.runc.v2 runc\n Default Runtime: runc\n"
            self.write(
                "Client: Docker Engine - Community\n"
                " Version:    27.3.1\n\n"
                "Server:\n"
                + counts
                + " Server Version: 27.3.1\n"
                " Storage Driver: overlay2\n"
                + runtimes
                + f" Operating System: {os_name}\n"
                " OSType: linux\n"
                " Architecture: x86_64\n"
                f" CPUs: {hwprofile.cpu_total()}\n"
                f" Total Memory: {mem}\n"
                f" Name: {node_hostname()}\n"
            )
            return

        self.errorWrite(f"docker: permission denied or unsupported subcommand '{sub}'\n")
        self.exit_code = 1


commands["/usr/bin/docker"] = Command_docker
commands["docker"] = Command_docker
