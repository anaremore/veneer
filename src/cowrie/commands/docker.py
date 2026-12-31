from __future__ import annotations

import datetime
import hashlib
import json
import re
import time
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


def human_duration(seconds: float) -> str:
    """Docker's (go-units) HumanDuration."""
    s = int(max(seconds, 0))
    if s < 1:
        return "Less than a second"
    if s == 1:
        return "1 second"
    if s < 60:
        return f"{s} seconds"
    m = s // 60
    if m == 1:
        return "About a minute"
    if m < 60:
        return f"{m} minutes"
    h = round(s / 3600)
    if h == 1:
        return "About an hour"
    if h < 48:
        return f"{h} hours"
    if h < 24 * 7 * 2:
        return f"{h // 24} days"
    if h < 24 * 30 * 2:
        return f"{h // 24 // 7} weeks"
    if h < 24 * 365 * 2:
        return f"{h // 24 // 30} months"
    return f"{h // 24 // 365} years"


def containers(protocol: Any) -> list[dict[str, Any]]:
    """The host's containers as docker reports them: the vLLM server when it
    runs in one, and the DCGM exporter. Up-times never exceed the uptime."""
    from cowrie.shell import gpuproc

    server = protocol.user.server
    now = time.time()
    boot = float(protocol.boot_time())
    first_boot = float(getattr(protocol, "first_boot_time", protocol.boot_time)())
    out: list[dict[str, Any]] = []
    info = gpuproc.vllm(server)
    rows = list(getattr(server, "process", None) or [])
    if info is not None and info["container"]:
        rt = vllm_runtime(server)
        first = max(first_boot + 60.0, now - 86400 * 3) if not rows else None
        if first is None:
            from cowrie.commands.ps import _start_epoch

            row = info["row"]
            first = _start_epoch(str(row.get("START", "")), int(row["PID"]), first_boot, now)
        # A reboot restarts the container: a new start, the same creation.
        started = first if first >= boot else boot + 25.0
        out.append({
            "id": seeded_hex("container:vllm"), "name": info["container"],
            "image": "nvcr.io/nvidia/vllm:24.09-py3", "cmd": '"python3 -m vllm.ent…"',
            "ports": f"127.0.0.1:{rt['port']}->{rt['port']}/tcp", "created": first - 40,
            "started": started, "pid": info["api"],
        })
    if hwprofile.gpus() and any("dcgm-exporter" in str(r.get("COMMAND", "")) for r in rows) or (hwprofile.gpus() and not rows):
        port = _service_port("dcgm", 9400)
        created = first_boot - 86400 * (20 + int(seeded_hex("dcgm-age")[:2], 16) % 30)
        out.append({
            "id": seeded_hex("container:dcgm"), "name": "dcgm-exporter",
            "image": "nvcr.io/nvidia/k8s/dcgm-exporter:3.3.8", "cmd": '"/usr/bin/dcgm-expor…"',
            "ports": f"127.0.0.1:{port}->{port}/tcp", "created": min(created, first_boot - 3600),
            "started": boot + 31.0, "pid": None,
        })
    out = [c for c in out if (gpuproc.container_state(server, c["name"]) or {}).get("state") != "removed"]
    for c in out:
        st = gpuproc.container_state(server, c["name"])
        if st is not None and st.get("state") != "running":
            c["running"] = False
            c["code"] = int(st.get("code", 0))
            c["finished"] = float(st.get("since", now))
        else:
            c["running"] = True
            if st is not None and st.get("since"):
                c["started"] = max(float(st["since"]), c["started"])
        if c["name"] == (info or {}).get("container") and not gpuproc.vllm_alive(server):
            c["running"] = False
            c.setdefault("code", 137)
            c.setdefault("finished", now)
    return out


def _status(c: dict[str, Any], now: float) -> str:
    if c["running"]:
        return f"Up {human_duration(now - c['started'])}"
    return f"Exited ({c.get('code', 0)}) {human_duration(now - c.get('finished', now))} ago"


class Command_docker(HoneyPotCommand):
    latency_range = (0.045, 0.095)

    @staticmethod
    def _image_age(built: str) -> str:
        """CREATED is the image's build time upstream (as the beacon's image JSON says)."""
        t = datetime.datetime.fromisoformat(built).timestamp()
        return human_duration(time.time() - t) + " ago"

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
            self._ps()
            return

        if sub in ("kill", "stop", "start", "restart", "rm", "pause", "unpause"):
            self._lifecycle(sub)
            return

        if sub == "logs":
            target = self.args[-1] if len(self.args) > 1 else ""
            if gpu_host and (target == node_vllm_container() or "vllm" in target or (target and vllm_id.startswith(target))):
                self.write(_vllm_log(vllm_runtime(self.protocol.user.server)))
            elif gpu_host and ("dcgm" in target or (target and dcgm_id.startswith(target))):
                c = next((x for x in containers(self.protocol) if x["name"] == "dcgm-exporter"), None)
                t0 = c["started"] if c else float(self.protocol.boot_time()) + 31.0
                ts = lambda t: datetime.datetime.fromtimestamp(t, datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
                self.write(
                    f"time=\"{ts(t0)}\" level=info msg=\"Starting dcgm-exporter\"\n"
                    f"time=\"{ts(t0 + 1.2)}\" level=info msg=\"DCGM successfully initialized!\"\n"
                    f"time=\"{ts(t0 + 1.4)}\" level=info msg=\"Pipeline starting\"\n"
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
            target = next((a for a in self.args[1:] if not a.startswith("-")), "")
            c = self._find(target)
            if c is None:
                self.write("[]\n")
                self.errorWrite(f"Error: No such object: {target}\n")
                self.exit_code = 1
                return
            iso = lambda t: datetime.datetime.fromtimestamp(t, datetime.UTC).strftime("%Y-%m-%dT%H:%M:%S.%f000Z")  # noqa: E731
            state = {
                "Status": "running" if c["running"] else "exited", "Running": c["running"],
                "Paused": False, "Restarting": False, "OOMKilled": False, "Dead": False,
                "Pid": (c["pid"] or 0) if c["running"] else 0, "ExitCode": 0 if c["running"] else c.get("code", 0),
                "Error": "", "StartedAt": iso(c["started"]),
                "FinishedAt": iso(c["finished"]) if not c["running"] else "0001-01-01T00:00:00Z",
            }
            self.write(json.dumps([{
                "Id": c["id"], "Created": iso(c["created"]), "Path": c["cmd"].strip('"').split()[0],
                "State": state, "Image": "sha256:" + seeded_hex("image:" + c["name"]),
                "Name": "/" + c["name"], "RestartCount": 0, "Driver": "overlay2",
                "HostConfig": {"Runtime": "nvidia", "RestartPolicy": {"Name": "unless-stopped", "MaximumRetryCount": 0}},
                "Config": {"Hostname": c["id"][:12], "Image": c["image"]},
            }], indent=4) + "\n")
            return

        if sub == "images":
            if not gpu_host:
                self.write("REPOSITORY   TAG       IMAGE ID   CREATED   SIZE\n")
                return
            self.write(
                "REPOSITORY                           TAG         IMAGE ID       CREATED          SIZE\n"
                f"nvcr.io/nvidia/vllm                  24.09-py3   {seeded_hex('image:vllm')[:12]}   {self._image_age('2024-09-28T11:20:00+00:00'):<16} 18.4GB\n"
                f"nvcr.io/nvidia/pytorch               24.09-py3   {seeded_hex('image:pytorch')[:12]}   {self._image_age('2024-09-24T19:02:00+00:00'):<16} 21.8GB\n"
                f"nvcr.io/nvidia/k8s/dcgm-exporter     3.3.8       {seeded_hex('image:dcgm')[:12]}   {self._image_age('2024-08-15T06:45:00+00:00'):<16} 1.25GB\n"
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

        if sub in ("exec", "run", "pull", "cp", "top", "stats", "network", "volume", "compose", "build", "login", "save", "load", "tag", "push", "rmi", "commit", "system"):
            self.errorWrite(
                f"Error response from daemon: {sub} is not available: context deadline exceeded\n"
                if sub in ("pull", "push", "login") else
                "Error response from daemon: failed to create task for container: failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: error during container init: error running hook #0: error running hook: exit status 1, stdout: , stderr: Auto-detected mode as 'legacy'\nnvidia-container-cli: initialization error: nvml error: driver/library version mismatch: unknown\n"
            )
            self.exit_code = 125 if sub == "run" else 1
            return
        self.errorWrite(
            f"docker: '{sub}' is not a docker command.\nSee 'docker --help'\n"
        )
        self.exit_code = 1

    def _find(self, target: str) -> dict[str, Any] | None:
        if not target:
            return None
        for c in containers(self.protocol):
            if target in (c["name"], "/" + c["name"]) or (len(target) >= 2 and c["id"].startswith(target)):
                return c
        return None

    def _ps(self) -> None:
        args = self.args[1:]
        show_all = any(a in ("-a", "--all") or (a.startswith("-") and not a.startswith("--") and "a" in a) for a in args)
        quiet = any(a in ("-q", "--quiet") or (a.startswith("-") and not a.startswith("--") and "q" in a) for a in args)
        fmt = None
        for i, a in enumerate(args):
            if a == "--format" and i + 1 < len(args):
                fmt = args[i + 1]
            elif a.startswith("--format="):
                fmt = a.split("=", 1)[1]
        now = time.time()
        rows = [c for c in containers(self.protocol) if show_all or c["running"]]
        if quiet:
            for c in rows:
                self.write(c["id"][:12] + "\n")
            return
        if fmt:
            for c in rows:
                line = fmt.replace("\\t", "\t")
                for key, val in (("ID", c["id"][:12]), ("Names", c["name"]), ("Image", c["image"]),
                                 ("Status", _status(c, now)), ("Ports", c["ports"] if c["running"] else ""),
                                 ("Command", c["cmd"]), ("CreatedAt", time.strftime("%Y-%m-%d %H:%M:%S +0000 UTC", time.gmtime(max(0.0, c["created"])))),
                                 ("RunningFor", human_duration(now - c["created"]) + " ago"),
                                 ("State", "running" if c["running"] else "exited")):
                    line = re.sub(r"\{\{\s*\." + key + r"\s*\}\}", val, line)
                line = line.replace("table ", "", 1) if line.startswith("table ") else line
                self.write(line + "\n")
            return
        self.write(
            f"{'CONTAINER ID':<15}{'IMAGE':<45}{'COMMAND':<25}{'CREATED':<14}{'STATUS':<27}{'PORTS':<28}NAMES\n"
        )
        def col(text: str, width: int) -> str:
            # docker's tabwriter keeps at least three spaces between columns.
            return text.ljust(width) if len(text) <= width - 3 else text + "   "

        for c in rows:
            created = human_duration(now - c["created"]) + " ago"
            ports = c["ports"] if c["running"] else ""
            self.write(
                f"{col(c['id'][:12], 15)}{col(c['image'], 45)}{col(c['cmd'], 25)}{col(created, 14)}{col(_status(c, now), 27)}{col(ports, 28)}{c['name']}\n"
            )

    def _lifecycle(self, sub: str) -> None:
        from cowrie.shell import gpuproc

        server = self.protocol.user.server
        targets = [a for a in self.args[1:] if not a.startswith("-")]
        if sub in ("stop", "restart", "kill") and any(a in ("-t", "--time", "-s", "--signal") for a in self.args[1:]):
            # drop the option values
            cleaned, skip = [], False
            for a in self.args[1:]:
                if skip:
                    skip = False
                    continue
                if a in ("-t", "--time", "-s", "--signal"):
                    skip = True
                    continue
                if not a.startswith("-"):
                    cleaned.append(a)
            targets = cleaned
        force = any(a in ("-f", "--force") for a in self.args[1:])
        if not targets:
            self.errorWrite(
                f'"docker {sub}" requires at least 1 argument.\nSee \'docker {sub} --help\'.\n\n'
                f"Usage:  docker {sub} [OPTIONS] CONTAINER [CONTAINER...]\n"
            )
            self.exit_code = 1
            return
        info = gpuproc.vllm(server)
        for t in targets:
            c = self._find(t)
            if c is None:
                self.errorWrite(f"Error response from daemon: No such container: {t}\n")
                self.exit_code = 1
                continue
            is_vllm = info is not None and c["name"] == info["container"]
            if sub in ("kill", "stop"):
                if not c["running"]:
                    if sub == "kill":
                        self.errorWrite(f"Error response from daemon: cannot kill container: {t}: container {c['id']} is not running\n")
                        self.exit_code = 1
                        continue
                code = 137 if sub == "kill" else 0
                gpuproc.set_container(server, c["name"], "exited", code, user=True)
                if is_vllm:
                    for pid in info["pids"] + ([info["shim"]] if info["shim"] else []):
                        if pid not in gpuproc.killed(server):
                            st = gpuproc.instance_state.get(server)
                            st.setdefault("killed", []).append(pid)
                self.write(t + "\n")
            elif sub in ("start", "restart", "unpause"):
                gpuproc.set_container(server, c["name"], "running", 0, user=True)
                if is_vllm:
                    gpuproc.revive(server, info["pids"] + ([info["shim"]] if info["shim"] else []))
                self.write(t + "\n")
            elif sub == "pause":
                self.write(t + "\n")
            elif sub == "rm":
                if c["running"] and not force:
                    self.errorWrite(
                        f"Error response from daemon: cannot remove container \"/{c['name']}\": container is running: stop the container before removing or force remove\n"
                    )
                    self.exit_code = 1
                    continue
                gpuproc.set_container(server, c["name"], "removed", 137 if c["running"] else c.get("code", 0), user=True)
                if is_vllm:
                    for pid in info["pids"] + ([info["shim"]] if info["shim"] else []):
                        if pid not in gpuproc.killed(server):
                            gpuproc.instance_state.get(server).setdefault("killed", []).append(pid)
                self.write(t + "\n")


commands["/usr/bin/docker"] = Command_docker
commands["docker"] = Command_docker
