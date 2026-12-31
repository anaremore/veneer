# SPDX-License-Identifier: BSD-3-Clause

"""
The processes an attacker's uploaded programs run as on the emulated host.

Running an uploaded ELF records a job on the server (``simulated_gpu_jobs``);
``ps``, ``top``, ``pgrep``, ``pkill``, ``kill``, ``nvidia-smi``, ``uptime``
and ``/proc/loadavg`` all read the jobs through this module, so they agree
with one another and change over time the way a live process does:

- what a job costs depends on what it looks like: a CPU miner keeps most
  cores busy, a GPU miner one core and the GPUs, anything else (a bot waiting
  for orders) next to nothing;
- memory follows the binary's size, CPU time accrues with age, and every
  number varies a little from job to job;
- a job run with ``--deadline N`` / ``--timeout N`` is gone N seconds later;
- a job detached with setsid, or one that daemonized when run in the
  foreground, has no terminal (``?``).
"""

from __future__ import annotations

import functools
import math
import posixpath
import random
import re
import time
import zlib
from typing import Any

_CPU_MINER = re.compile(
    r"xmrig|xmr-stak|cpuminer|minerd|srbminer|stratum\+|--donate-level|--coin[ =]"
    r"|--cpu-max-threads|\brandomx\b|\b-a\s*rx/|moneroocean|supportxmr|hashvault"
    r"|nanopool|herominers|c3pool|unmineable",
    re.I,
)
_GPU_MINER = re.compile(
    r"--cuda|nbminer|t-rex|\btrex\b|lolminer|gminer|ethminer|bzminer|rigel"
    r"|teamredminer|onezerominer|srbminer.*--gpu|\b-a\s*(kawpow|ethash|etchash"
    r"|autolykos2?|octopus|kheavyhash|karlsenhash|zil)\b|--algo[ =](kawpow|ethash"
    r"|etchash|autolykos2?|octopus|kheavyhash)",
    re.I,
)
_LIFETIME_FLAGS = ("--deadline", "--timeout", "--duration", "--run-time", "--runtime")
_THREAD_FLAGS = ("-t", "--threads", "--cpu-threads")

# A job run in the foreground that says it will stop within this many
# seconds is run to completion (the command waits) instead of daemonizing.
FOREGROUND_WAIT_LIMIT = 60


def classify(cmdline: str) -> str:
    """'gpu-miner', 'cpu-miner' or 'idle' for a command line."""
    if _GPU_MINER.search(cmdline):
        return "gpu-miner"
    if _CPU_MINER.search(cmdline):
        return "cpu-miner"
    return "idle"


def _flag_value(argv: list[str], names: tuple[str, ...]) -> str | None:
    for i, arg in enumerate(argv):
        for name in names:
            if arg == name and i + 1 < len(argv):
                return argv[i + 1]
            if arg.startswith(name + "="):
                return arg[len(name) + 1 :]
    return None


def lifetime(argv: list[str]) -> float | None:
    """Seconds the program says it will run (``--deadline 180``), if any."""
    value = _flag_value(argv, _LIFETIME_FLAGS)
    if value is None:
        return None
    match = re.fullmatch(r"(\d+(?:\.\d+)?)([smh]?)", value)
    if match is None:
        return None
    return float(match.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600}[match.group(2)]


def new_job(
    *,
    pid: int,
    ppid: int,
    user: str,
    argv: list[str],
    path: str,
    size: int,
    tty: str,
    detached: bool,
    nproc: int,
    now: float | None = None,
    kind: str | None = None,
    gpus: list[int] | None = None,
) -> dict[str, Any]:
    """A job record for a program started now.

    ``kind`` is what the binary itself says it is (``elfstatic``), used when
    the command line has no telling flags; ``gpus`` are the GPUs a GPU miner
    takes (``free_gpus``)."""
    now = time.time() if now is None else now
    cmd = " ".join(argv)
    by_flags = classify(cmd)
    kind = by_flags if by_flags != "idle" or kind is None else kind
    seed = zlib.crc32(f"{pid}\0{cmd}".encode("utf-8", "replace"))
    threads = _threads(kind, argv, nproc, seed)
    life = lifetime(argv)
    return {
        "pid": pid,
        "ppid": 1 if detached else ppid,
        "user": user,
        "argv": list(argv),
        "cmd": cmd,
        "comm": posixpath.basename(argv[0] if argv else path)[:15],
        "path": path,
        "size": size,
        "started": now,
        "kind": kind,
        "tty": "?" if detached else tty,
        "detached": detached,
        "session_leader": detached,
        "expires": now + life if life is not None else None,
        "threads": threads,
        "seed": seed,
        # Only a GPU miner holds GPUs.
        "gpus": list(gpus or ()) if kind == "gpu-miner" else [],
    }


def _threads(kind: str, argv: list[str], nproc: int, seed: int) -> int:
    if kind == "cpu-miner":
        wanted = _flag_value(argv, _THREAD_FLAGS)
        threads = int(wanted) if wanted and wanted.isdigit() else max(1, nproc * 3 // 4)
        return max(1, min(threads, nproc))
    if kind == "gpu-miner":
        return 12 + seed % 9
    return 2 + seed % 7


def reclassify(job: dict[str, Any], kind: str | None, *, gpus: list[int], nproc: int) -> None:
    """Make a job whose command line said nothing (``idle``) the kind its
    binary turned out to be once ``elfstatic`` has read it."""
    if kind is None or job.get("kind") != "idle":
        return
    job["kind"] = kind
    job["threads"] = _threads(kind, list(job.get("argv") or ()), nproc, int(job.get("seed", 0)))
    job["gpus"] = list(gpus) if kind == "gpu-miner" else []


_DEVICE_FLAGS = ("-d", "--devices", "--device", "--cuda-devices", "--gpu-id", "--gpus", "--cuda-devices-list")


def free_gpus(server: Any, argv: list[str]) -> list[int]:
    """The GPUs a GPU miner started now would take: the ones it names with
    ``-d 0,2`` / ``--devices`` if they exist, else every GPU that neither
    the host's own vLLM server nor another job holds. Empty on a host
    without GPUs or with none free."""
    from cowrie.commands import nvidia_smi
    from cowrie.shell import gpuproc

    base = nvidia_smi._base_gpus()
    present = [int(g["index"]) for g in base]
    wanted = _flag_value(argv, _DEVICE_FLAGS)
    if wanted is not None:
        picked = [int(x) for x in re.split(r"[,\s]+", wanted) if x.isdigit()]
        return [i for i in dict.fromkeys(picked) if i in present]
    busy = gpuproc.busy_gpus(server)
    held = set(busy) if busy is not None else {int(g["index"]) for g in base if g["util_gpu"] > 0}
    for job in alive(server):
        held.update(job.get("gpus") or ())
    return [i for i in present if i not in held]


def alive(server: Any, now: float | None = None) -> list[dict[str, Any]]:
    """The server's jobs still running at ``now``; finished ones are
    dropped from the server's list."""
    jobs = getattr(server, "simulated_gpu_jobs", None)
    if not isinstance(jobs, list):
        return []
    now = time.time() if now is None else now
    jobs[:] = [
        j for j in jobs if j.get("expires") is None or float(j["expires"]) > now
    ]
    return list(jobs)


def _jitter(seed: int, salt: int, low: float, high: float) -> float:
    value = zlib.crc32(f"{seed}:{salt}".encode()) / 0xFFFFFFFF
    return low + (high - low) * value


def stats(
    job: dict[str, Any], *, nproc: int, mem_total_kb: int, now: float | None = None
) -> dict[str, Any]:
    """What ps/top show for a job at ``now``: %CPU, %MEM, VSZ and RSS in
    KiB, cumulative CPU seconds, state, and the thread count."""
    now = time.time() if now is None else now
    seed = int(job.get("seed", job.get("pid", 0)))
    kind = job.get("kind", "idle")
    age = max(1.0, now - float(job.get("started", now)))
    size_kb = max(64, int(job.get("size", 0)) // 1024)
    threads = int(job.get("threads", 4))
    # Short-lived wobble so two looks a few seconds apart differ.
    wobble = 0.5 + 0.5 * math.sin(now / 7.3 + seed % 97)
    if kind == "cpu-miner":
        busy = threads * _jitter(seed, 1, 0.94, 0.985)
        rss = 2_180_000 + threads * 2048 + int(_jitter(seed, 2, 0, 90_000))
        vsz = rss + 1_150_000 + threads * 8192
        state = "R" if wobble > 0.3 else "S"
    elif kind == "gpu-miner":
        busy = _jitter(seed, 1, 1.02, 1.12)
        rss = 610_000 + int(_jitter(seed, 2, 0, 420_000))
        vsz = 41_000_000 + int(_jitter(seed, 3, 0, 9_000_000))
        state = "S" if wobble > 0.25 else "R"
    else:
        busy = _jitter(seed, 1, 0.0005, 0.004)
        rss = size_kb // 2 + 1_400 + int(_jitter(seed, 2, 300, 2_600))
        vsz = size_kb + 6_000 + threads * 8_200 + int(_jitter(seed, 3, 0, 60_000))
        state = "S"
    cpu_seconds = busy * age
    stat = state
    if job.get("session_leader"):
        stat += "s"
    if threads > 1:
        stat += "l"
    return {
        "cpu": 100.0 * cpu_seconds / age,
        "mem": 100.0 * rss / max(1, mem_total_kb),
        "vsz": vsz,
        "rss": rss,
        "cpu_seconds": cpu_seconds,
        "stat": stat,
        "running": state == "R",
        "threads": threads,
    }


def cpu_time(seconds: float) -> str:
    """ps's TIME column: [DD-]MMM:SS, minutes not wrapped below a day."""
    total = int(seconds)
    if total >= 86400:
        days, rest = divmod(total, 86400)
        hours, rest = divmod(rest, 3600)
        return f"{days}-{hours:02d}:{rest // 60:02d}:{rest % 60:02d}"
    return f"{total // 60}:{total % 60:02d}"


def top_time(seconds: float) -> str:
    """top's TIME+ column: M:SS.hh."""
    hundredths = int(seconds * 100)
    minutes, rest = divmod(hundredths, 6000)
    return f"{minutes}:{rest // 100:02d}.{rest % 100:02d}"


def start_time(started: float, now: float | None = None) -> str:
    """ps's START column: HH:MM today, else MonDD."""
    now = time.time() if now is None else now
    if now - started < 86400 and time.localtime(started).tm_yday == time.localtime(now).tm_yday:
        return time.strftime("%H:%M", time.localtime(started))
    return time.strftime("%b%d", time.localtime(started))


# The host's own load: about four runnable tasks from the vLLM server it
# runs, drifting slowly. Several incommensurate periods keep it from
# repeating.
_BASE_LOAD = 3.95
# (amplitude, period in seconds, phase) of each drift term.
_DRIFT = ((0.55, 5400.0, 0.0), (0.30, 1371.0, 1.3), (0.18, 377.0, 0.7), (0.12, 97.0, 2.1), (0.07, 41.0, 0.0))


@functools.cache
def _host_shape() -> tuple[float, tuple[tuple[float, float, float], ...], float]:
    """This host's own load pattern, drawn once from its hostname: its base
    load, its drift terms with periods and phases of its own, and a phase for
    the task counts. Honeypots sharing a clock would otherwise report the
    same load at the same moment."""
    from cowrie.core.node_profile import node_hostname

    rnd = random.Random(zlib.crc32(node_hostname().encode("utf-8", "replace")))
    base = _BASE_LOAD * rnd.uniform(0.7, 1.3)
    drift = tuple(
        (amp * rnd.uniform(0.8, 1.2), period * rnd.uniform(0.85, 1.15), rnd.uniform(0, 2 * math.pi))
        for amp, period, _phase in _DRIFT
    )
    return base, drift, rnd.uniform(0, 1000)


def _host_load(t: float) -> float:
    base, drift, _phase = _host_shape()
    return base + sum(amp * math.sin(t / period * 2 * math.pi + phase) for amp, period, phase in drift)


def _job_load(job: dict[str, Any], t: float) -> float:
    """Runnable tasks a job adds at time ``t``."""
    started = float(job.get("started", t))
    expires = job.get("expires")
    if t < started or (expires is not None and t >= float(expires)):
        return 0.0
    kind = job.get("kind", "idle")
    if kind == "cpu-miner":
        return float(job.get("threads", 1)) * 0.97
    if kind == "gpu-miner":
        return 1.05
    return 0.01


def load_average(server: Any, now: float | None = None) -> tuple[float, float, float]:
    """The 1, 5 and 15 minute load averages at ``now``.

    The kernel's averages are exponentially damped means of the run-queue
    length; here that length is the host's own drifting load plus what each
    job adds while it runs, damped the same way (sampled every 5 s over the
    last 45 minutes), so a miner started a minute ago shows in the first
    figure before the other two.
    """
    now = time.time() if now is None else now
    jobs = list(getattr(server, "simulated_gpu_jobs", None) or [])
    step = 5.0
    samples = 540  # 45 minutes
    result = []
    for window in (60.0, 300.0, 900.0):
        decay = math.exp(-step / window)
        avg = _host_load(now - samples * step)
        for i in range(samples - 1, -1, -1):
            t = now - i * step
            n = _host_load(t) + sum(_job_load(j, t) for j in jobs)
            avg = avg * decay + n * (1 - decay)
        result.append(max(0.0, avg))
    return result[0], result[1], result[2]


def proc_loadavg(server: Any, last_pid: int, now: float | None = None) -> bytes:
    """The contents of /proc/loadavg."""
    now = time.time() if now is None else now
    one, five, fifteen = load_average(server, now)
    jobs = alive(server, now)
    phase = _host_shape()[2]
    running = 1 + sum(
        1 for j in jobs if j.get("kind") != "idle"
    ) + int(2 * (0.5 + 0.5 * math.sin((now + phase) / 13.0)))
    total = 2080 + int(phase) % 160 + sum(int(j.get("threads", 1)) for j in jobs) + int(
        6 * math.sin((now + phase) / 611.0)
    )
    return f"{one:.2f} {five:.2f} {fifteen:.2f} {running}/{total} {last_pid}\n".encode()
