# SPDX-License-Identifier: BSD-3-Clause

"""The host's GPU workload as one fact that ps, kill, nvidia-smi, docker
and the local vLLM API all read.

The persona's vLLM server is an api_server process (rank 0, on GPU 0) and
``tensor_parallel_size - 1`` ``VLLM::Worker_TP<n>`` processes (GPU n). They
are the compute processes nvidia-smi lists, by the PIDs ps shows. Killing
any of them (``kill``, ``pkill``, ``docker kill``) takes the whole engine
down, as a dead worker does in vLLM: the processes leave ps, the GPUs free
their memory, port 8000 stops answering and a containerized server's
container shows as exited. A reboot brings it all back.
"""

from __future__ import annotations

import re
import time
from typing import Any

from cowrie.shell import instance_state


def _server(obj: Any) -> Any:
    if hasattr(obj, "process") or hasattr(obj, "instance_state"):
        return obj
    return instance_state.server_of(obj)


def killed(server: Any) -> set[int]:
    """PIDs of the host's own processes that root killed in this instance."""
    out: set[int] = set(getattr(server, "killed_pids", None) or ())
    out.update(instance_state.get(server).get("killed") or ())
    return out


def kill(server: Any, pid: int) -> None:
    """Record that ``pid`` (a host process) died, with its dependants."""
    state = instance_state.get(server)
    dead = list(state.get("killed") or [])
    victims = {pid}
    info = vllm(server)
    if info and pid in info["pids"]:
        victims.update(info["pids"])
        if info["shim"]:
            victims.add(info["shim"])
        if info["container"]:
            set_container(server, info["container"], "exited", 137)
    for v in sorted(victims):
        if v not in dead:
            dead.append(v)
    state["killed"] = dead[-256:]


def revive(server: Any, pids: list[int]) -> None:
    state = instance_state.get(server)
    state["killed"] = [p for p in state.get("killed") or [] if p not in pids]


def set_container(server: Any, name: str, status: str, code: int = 0, *, user: bool = False) -> None:
    conts = instance_state.get(server).setdefault("containers", {})
    conts[name] = {"state": status, "since": time.time(), "code": code}
    if user:
        conts[name]["user_stopped"] = status == "exited"


def container_state(server: Any, name: str) -> dict[str, Any] | None:
    conts = instance_state.get(server).get("containers") or {}
    info = conts.get(name)
    return info if isinstance(info, dict) else None


def vllm(server: Any) -> dict[str, Any] | None:
    """The vLLM server in the persona's process list: api_server PID,
    worker PIDs, containerd shim, tensor parallelism, executable, user and
    container name (None when it runs on the host)."""
    rows = list(getattr(server, "process", None) or [])
    api = None
    shim = None
    prev = None
    for p in rows:
        cmd = str(p.get("COMMAND", ""))
        if "vllm.entrypoints" in cmd:
            api = p
            if prev is not None and "containerd-shim" in str(prev.get("COMMAND", "")):
                shim = int(prev["PID"])
            break
        prev = p
    if api is None:
        return None
    cmd = str(api["COMMAND"])
    m = re.search(r"--tensor-parallel-size[ =](\d+)", cmd)
    tp = max(1, int(m.group(1))) if m else 1
    workers = sorted(
        int(p["PID"]) for p in rows if str(p.get("COMMAND", "")).startswith("VLLM::Worker_TP")
    )
    exe = cmd.split()[0]
    if not exe.startswith("/"):
        exe = "/usr/bin/" + exe
    container = None
    if shim is not None:
        from cowrie.core.node_profile import node_vllm_container

        container = node_vllm_container()
    api_pid = int(api["PID"])
    return {
        "api": api_pid,
        "workers": workers,
        "pids": [api_pid, *workers],
        "shim": shim,
        "tp": tp,
        "exe": exe,
        "user": str(api.get("USER", "root")),
        "container": container,
        "row": api,
    }


def vllm_alive(obj: Any) -> bool:
    server = _server(obj)
    if server is None:
        return True
    info = vllm(server)
    if info is None:
        return True
    if info["api"] in killed(server):
        return False
    if info["container"]:
        st = container_state(server, info["container"])
        if st is not None and st.get("state") != "running":
            return False
    return True


def gpu_processes(server: Any, mem_used: dict[int, int] | None = None) -> list[tuple[int, int, str, str, int]] | None:
    """(gpu, pid, type, name, MiB) of the host's own compute processes, or
    None when the persona has no vLLM server to derive them from."""
    info = vllm(server)
    if info is None:
        return None
    if not vllm_alive(server):
        return []
    pids = [info["api"], *info["workers"]][: info["tp"]]
    out = []
    for gpu, pid in enumerate(pids):
        used = (mem_used or {}).get(gpu, 74812)
        out.append((gpu, pid, "C", info["exe"], max(used - 16, 0)))
    return out


def busy_gpus(server: Any) -> set[int] | None:
    procs = gpu_processes(server)
    if procs is None:
        return None
    return {g for g, *_ in procs}
