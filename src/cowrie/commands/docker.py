from __future__ import annotations

from typing import Any

from cowrie.commands import hwprofile
from cowrie.core.node_profile import node_hostname, node_vllm_container, veneer_profile
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}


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
        if sub in ("-v", "--version", "version"):
            self.write("Docker version 27.3.1, build ce12230\n")
            return

        if sub == "ps":
            if not gpu_host:
                self.write(
                    "CONTAINER ID   IMAGE     COMMAND   CREATED   STATUS    PORTS     NAMES\n"
                )
                return
            self.write(
                "CONTAINER ID   IMAGE                                        COMMAND                  CREATED       STATUS       PORTS                       NAMES\n"
                f"7c91e4a2b810   nvcr.io/nvidia/vllm:24.09-py3                \"python3 -m vllm.ent…\"   3 days ago    Up 3 days    127.0.0.1:8000->8000/tcp    {node_vllm_container()}\n"
                "3a44d10f9e22   nvcr.io/nvidia/k8s/dcgm-exporter:3.3.8       \"/usr/bin/dcgm-expor…\"   5 weeks ago   Up 5 weeks   127.0.0.1:9400->9400/tcp    dcgm-exporter\n"
            )
            return

        if sub == "logs":
            target = self.args[-1] if len(self.args) > 1 else ""
            if gpu_host and ("vllm" in target or target.startswith("7c91")):
                self.write(
                    "INFO 12-08 04:12:09 llm_engine.py:213] Initializing an LLM engine (v0.6.2) with config: model='/raid/models/Llama-3.1-70B-Instruct', tensor_parallel_size=4, dtype=torch.bfloat16\n"
                    "INFO 12-08 04:12:14 pynccl.py:63] vLLM is using nccl==2.21.5\n"
                    "INFO 12-08 04:12:38 model_runner.py:1062] Loading model weights took 33.1248 GB per GPU\n"
                    "INFO 12-08 04:12:51 gpu_executor.py:122] # GPU blocks: 24512, # CPU blocks: 2048\n"
                    "INFO:     Uvicorn running on http://0.0.0.0:8000 (Press CTRL+C to quit)\n"
                    "INFO:     127.0.0.1:48210 - \"POST /v1/chat/completions HTTP/1.1\" 200 OK\n"
                )
            elif gpu_host and ("dcgm" in target or target.startswith("3a44")):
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
                f'[{{"Id":"7c91e4a2b810f3c91a2e","Name":"/{node_vllm_container()}","State":{{"Status":"running","Running":true,"Pid":18420}},"HostConfig":{{"Runtime":"nvidia"}}}}]\n'
            )
            return

        if sub == "images":
            if not gpu_host:
                self.write("REPOSITORY   TAG       IMAGE ID   CREATED   SIZE\n")
                return
            self.write(
                "REPOSITORY                           TAG         IMAGE ID       CREATED        SIZE\n"
                "nvcr.io/nvidia/vllm                  24.09-py3   9b42c81f0a11   5 weeks ago    18.4GB\n"
                "nvcr.io/nvidia/pytorch               24.09-py3   4e19a72b3d04   6 weeks ago    21.8GB\n"
                "nvcr.io/nvidia/k8s/dcgm-exporter     3.3.8       1f88e30c6a92   2 months ago   642MB\n"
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
