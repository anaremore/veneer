"""Per-command output synthesizers (free, ps, nvidia-smi, pipe filters, docker stages)."""

from __future__ import annotations

import datetime
import hashlib
import posixpath
import re
import secrets
import shlex
import time
from typing import Any

from . import state
from .hostfs import (
    _overlay_scope,
    _read_honeyfs_etc_file,
    _read_honeyfs_file,
    _synth_ls_path,
    _synth_read_known_file,
    _synth_resolve_overlay_path,
    _synth_tmp_get,
    _synth_tmp_has_dir,
    _synth_tmp_list_dir,
)
from .limits import (
    _ALPINE_ROOT_ID,
    _BIN_ONLY_CMDS,
    _DOCKER_SHELLS,
    _GNU_ROOT_ID,
    _KNOWN_HOST_BINS,
    _NVIDIA_SMI_FAKE_SIZE,
    _STDERR_REDIR_RE,
)
from .persona import (
    _active_gpus,
    _busy_mem,
    _cpu_count,
    _gpu_cuda,
    _gpu_driver,
    _gpu_mem,
    _gpu_model,
    _gpu_tdp,
    _hw,
    _ram_bytes,
    _seeded_hex,
    _vllm_args,
)
from .pysandbox import _extract_python_print_output
from .shell_parse import _expand_echo_text, _match_host_path, _unwrap_docker_cmd


def _synthesize_free(args: list[str], is_busybox: bool) -> list[str]:
    """`free` from the persona's honeyfs/proc/meminfo, in procps or BusyBox layout."""
    vals: dict[str, int] = {}
    for line in (_read_honeyfs_file("proc/meminfo") or "").splitlines():
        key, _, rest = line.partition(":")
        parts = rest.split()
        if parts and parts[0].isdigit():
            vals[key.strip()] = int(parts[0])
    total = vals.get("MemTotal", _ram_bytes() // 1024)
    free_kb = vals.get("MemFree", 1384120320)
    cache = vals.get("Buffers", 5242880) + vals.get("Cached", 314572800) + vals.get("SReclaimable", 14680064)
    shared = vals.get("Shmem", 9216000)
    avail = vals.get("MemAvailable", 1691143168)
    swap_t = vals.get("SwapTotal", 67108864)
    swap_f = vals.get("SwapFree", swap_t)
    used = max(0, total - free_kb - cache)
    shift = 20 if "-g" in args else 10 if "-m" in args else 0

    def _u(kb: int) -> str:
        if not shift:
            return str(kb)
        # procps truncates; BusyBox rounds to nearest.
        return str((kb + (1 << (shift - 1))) >> shift if is_busybox else kb >> shift)

    label_w = 7 if is_busybox else 8
    cols = ("total", "used", "free", "shared", "buff/cache", "available")
    out = [" " * label_w + "".join(c.rjust(12) for c in cols)]
    out.append("Mem:".ljust(label_w) + "".join(_u(v).rjust(12) for v in (total, used, free_kb, shared, cache, avail)))
    out.append("Swap:".ljust(label_w) + "".join(_u(v).rjust(12) for v in (swap_t, swap_t - swap_f, swap_f)))
    return out


def _format_main_proc_cmd(main_cmd: list[str]) -> str:
    if not main_cmd:
        return "/bin/sh"
    exe = main_cmd[0].rsplit("/", 1)[-1].lower()
    if exe in _DOCKER_SHELLS and len(main_cmd) >= 3 and main_cmd[1] == "-c":
        body = main_cmd[2].strip()
        if body and not any(op in body for op in (";", "&&", "||", "|", "\n")):
            return body
    return " ".join(main_cmd)


def _ib_ip() -> str:
    """The InfiniBand address the SSH shell's `ip a` shows (cowrie.commands.netmodel.ib_ip)."""
    seed = str(state._PROFILE.get("seed") or state._PROFILE.get("hostname") or "veneer")
    return f"192.168.100.{11 + int(hashlib.sha256(f'{seed}:ib-ip'.encode()).hexdigest()[:12], 16) % 200}"


def _host_process_rows() -> list[tuple[int, int, str, float, float, int, int, str, str, str, str]]:
    """The host's own processes as the SSH shell's `ps` lists them (from the
    compiled cmdoutput.json), so a --pid=host container sees the same PIDs."""
    import json

    runtime = state._RUNTIME_DIR
    if runtime is None:
        return []
    try:
        table = json.loads((runtime / "cmdoutput.json").read_text(encoding="utf-8"))["command"]["ps"]
    except (OSError, ValueError, KeyError, TypeError):
        return []
    rows: list[tuple[int, int, str, float, float, int, int, str, str, str, str]] = []
    shim: int | None = None
    api: int | None = None
    for p in table:
        args, pid = str(p["COMMAND"]), int(p["PID"])
        if pid == 1:
            ppid = 0
        elif args.startswith("VLLM::"):
            ppid = api or 1
        else:
            ppid = shim or 1
        shim = pid if "containerd-shim" in args.split(" ", 1)[0] else None
        if "vllm.entrypoints" in args:
            api = pid
        rows.append((pid, ppid, str(p["USER"]), float(p["CPU"]), float(p["MEM"]), int(p["VSZ"]), int(p["RSS"]),
                     str(p["STAT"]), str(p["START"]), str(p["TIME"]), args))
    return rows


def _synthesize_ps(tokens: list[str], ctx: dict[str, Any], exec_wrapper_cmd: str) -> list[str]:
    is_busybox = bool(ctx.get("is_busybox", False))
    host_pids = ctx.get("pid_mode") == "host"
    ps_cmd = " ".join(tokens)
    main_proc = _format_main_proc_cmd(ctx.get("main_cmd") or [])
    # ps START is local wall-clock time (the hosts run in UTC).
    main_start = datetime.datetime.fromtimestamp(
        float(ctx.get("started_ts") or time.time()), tz=datetime.UTC
    ).strftime("%H:%M")
    now_start = datetime.datetime.now(datetime.UTC).strftime("%H:%M")

    # Tuples: (pid, ppid, user, cpu, mem, vsz, rss, stat_s, start_s, time_s, cmd)
    procs: list[tuple[int, int, str, float, float, int, int, str, str, str, str]] = []
    if host_pids:
        # Process start dates follow the built-in containers' anchored start times.
        def _pdate(ts: float) -> str:
            return datetime.datetime.fromtimestamp(ts, tz=datetime.UTC).strftime("%b%d")

        boot_d = _pdate(state._DCGM_STARTED - 412)
        shim = "/usr/bin/containerd-shim-runc-v2 -namespace moby -id {} -address /run/containerd/containerd.sock"
        host_rows = _host_process_rows()
        if host_rows:
            procs.extend(host_rows)
        else:
            procs.extend(
                [
                    (1, 0, "root", 0.0, 0.0, 168940, 13420, "Ss", boot_d, "0:42", "/sbin/init"),
                    (2, 0, "root", 0.0, 0.0, 0, 0, "S", boot_d, "0:00", "[kthreadd]"),
                    (812, 1, "root", 0.0, 0.0, 15432, 9240, "Ss", boot_d, "0:03", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"),
                    (1104, 1, "root", 0.1, 0.0, 2418920, 94120, "Ssl", boot_d, "12:18", "/usr/bin/containerd"),
                    (1289, 1, "root", 0.1, 0.0, 3102480, 118400, "Ssl", boot_d, "8:44", "/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375 --containerd=/run/containerd/containerd.sock"),
                    (1420, 1, "root", 0.0, 0.0, 214500, 18240, "Ss", boot_d, "0:15", "/usr/bin/nvidia-persistenced --user nvidia-persistenced --no-persistence-mode --verbose"),
                    (1512, 1, "root", 0.0, 0.0, 482900, 41200, "Ssl", boot_d, "1:09", "/usr/bin/nv-fabricmanager -c /usr/share/nvidia/nvswitch/fabricmanager.cfg"),
                    (2866, 1, "root", 0.0, 0.0, 1238400, 14200, "Sl", _pdate(state._DCGM_STARTED), "0:51", shim.format(_seeded_hex("container:dcgm"))),
                    (2891, 2866, "root", 0.2, 0.0, 1284200, 82400, "Ssl", _pdate(state._DCGM_STARTED), "4:12", "/usr/local/dcgm/dcgm-exporter"),
                    (4160, 1, "root", 0.0, 0.0, 1238400, 14560, "Sl", _pdate(state._VLLM_STARTED), "0:17", shim.format(_seeded_hex("container:vllm"))),
                    (
                        4182,
                        4160,
                        "root",
                        18.4,
                        6.2,
                        84210400,
                        131072000,
                        "Ssl",
                        _pdate(state._VLLM_STARTED),
                        "184:20",
                        "python3 -m vllm.entrypoints.openai.api_server " + " ".join(_vllm_args()),
                    ),
                ]
            )
        cpid = int(ctx.get("container_pid") or 0)
        base_pid = cpid if cpid > 5000 else 18420
        shim_pid = base_pid - 21
        own_id = str(ctx.get("container_id") or "") or secrets.token_hex(32)
        procs.append((shim_pid, 1, "root", 0.0, 0.0, 1238400, 13980, "Sl", main_start, "0:00", shim.format(own_id)))
        procs.append((base_pid, shim_pid, "root", 0.0, 0.0, 1680, 512, "Ss", main_start, "0:00", main_proc))
        if exec_wrapper_cmd:
            procs.append((base_pid + 14, shim_pid, "root", 0.0, 0.0, 1720, 640, "S", now_start, "0:00", exec_wrapper_cmd))
            procs.append((base_pid + 21, base_pid + 14, "root", 0.0, 0.0, 1640, 580, "R", now_start, "0:00", ps_cmd))
        else:
            procs.append((base_pid + 14, shim_pid, "root", 0.0, 0.0, 1640, 580, "R", now_start, "0:00", ps_cmd))
    else:
        procs.append((1, 0, "root", 0.0, 0.0, 1680, 512, "Ss", main_start, "0:00", main_proc))
        if exec_wrapper_cmd:
            procs.append((7, 0, "root", 0.0, 0.0, 1720, 640, "S", now_start, "0:00", exec_wrapper_cmd))
            procs.append((13, 7, "root", 0.0, 0.0, 1640, 580, "R", now_start, "0:00", ps_cmd))
        else:
            procs.append((7, 0, "root", 0.0, 0.0, 1640, 580, "R", now_start, "0:00", ps_cmd))

    if is_busybox:
        out = ["PID   USER     TIME  COMMAND"]
        for pid, _ppid, user, _cpu, _mem, _vsz, _rss, _st, _start, tm, cmd in procs:
            # BusyBox prefixes {comm} when it differs from argv[0]'s basename (systemd runs as /sbin/init).
            disp = "{systemd} /sbin/init" if cmd == "/sbin/init" else cmd
            out.append(f"{pid:5d} {user:<8s} {tm:>5s} {disp}")
        return out

    def _hms(tm: str) -> str:
        mins, _, secs = tm.partition(":")
        m, s = int(mins or 0), int(secs or 0)
        return f"{m // 60:02d}:{m % 60:02d}:{s:02d}"

    args_joined = " ".join(tokens[1:])
    if "-ef" in args_joined or ("-e" in tokens[1:] and "-f" in tokens[1:]):
        out = ["UID          PID    PPID  C STIME TTY          TIME CMD"]
        for pid, ppid, user, _cpu, _mem, _vsz, _rss, _st, start, tm, cmd in procs:
            out.append(f"{user:<10s} {pid:5d} {ppid:7d}  0 {start:<5s} ?        {_hms(tm)} {cmd}")
        return out

    out = ["USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND"]
    for pid, _ppid, user, cpu, mem, vsz, rss, st_s, start, tm, cmd in procs:
        out.append(f"{user:<10s} {pid:5d} {cpu:4.1f} {mem:4.1f} {vsz:6d} {rss:5d} ?        {st_s:<4s} {start:<5s} {tm:>6s} {cmd}")
    return out


def _synthesize_nvidia_smi(args: list[str]) -> list[str]:
    """Synthesize flag-aware NVIDIA DGX H100 ``nvidia-smi`` output."""
    gpus = _active_gpus()
    if not gpus:
        return [
            "NVIDIA-SMI has failed because it couldn't communicate with the NVIDIA driver. "
            "Make sure that the latest NVIDIA driver is installed and running.",
        ]
    if any(a in ("-h", "--help") for a in args):
        return [
            f"NVIDIA System Management Interface -- v{_gpu_driver()}",
            "",
            "NVSMI provides monitoring information for Tesla and select Quadro devices.",
            "The data is presented in either a plain text or an XML format, via stdout or a file.",
            "NVSMI also provides several management operations for changing the device state.",
            "",
            "    nvidia-smi [OPTION1 [ARG1]] [OPTION2 [ARG2]] ...",
            "",
            "    -h,   --help              Print usage information and exit.",
            "    -L,   --list-gpus         Display a list of GPUs connected to the system.",
            "    -q,   --query             Display GPU or Unit info.",
            "          --query-gpu=        Information about GPU.",
            "          --query-compute-apps=  List of processes having compute context on the device.",
        ]
    if any(a in ("-V", "--version") for a in args):
        return [
            f"NVIDIA-SMI version  : {_gpu_driver()}",
            f"NVML version        : {_gpu_driver().rsplit('.', 1)[0]}",
            f"DRIVER version      : {_gpu_driver()}",
            f"CUDA Version        : {_gpu_cuda()}",
        ]

    # Optional -i <index> filter
    sel_idx: int | None = None
    for i, a in enumerate(args):
        if a == "-i" and i + 1 < len(args) and args[i + 1].isdigit():
            sel_idx = int(args[i + 1])
        elif a.startswith("--id=") and a[5:].isdigit():
            sel_idx = int(a[5:])
    if sel_idx is not None:
        gpus = [g for g in gpus if g[0] == sel_idx] or gpus[:1]

    if any(a in ("-L", "--list-gpus") for a in args):
        return [f"GPU {idx}: {_gpu_model()} (UUID: {uuid})" for idx, uuid, *_ in gpus]

    fmt_arg = ""
    q_gpu = ""
    q_apps = ""
    for i, a in enumerate(args):
        if a.startswith("--format="):
            fmt_arg = a.split("=", 1)[1].lower()
        elif a == "--format" and i + 1 < len(args):
            fmt_arg = args[i + 1].lower()
        elif a.startswith("--query-gpu="):
            q_gpu = a.split("=", 1)[1]
        elif a == "--query-gpu" and i + 1 < len(args):
            q_gpu = args[i + 1]
        elif a.startswith("--query-compute-apps="):
            q_apps = a.split("=", 1)[1]
        elif a == "--query-compute-apps" and i + 1 < len(args):
            q_apps = args[i + 1]

    # A compiled profile carries per-GPU load; the legacy persona derives it from the index.
    compiled = state._PROFILE.get("gpu_devices") is not None
    noheader = "noheader" in fmt_arg
    nounits = "nounits" in fmt_arg

    if q_gpu:
        fields = [f.strip().lower() for f in q_gpu.split(",") if f.strip()]
        hdr_map = {
            "index": "index",
            "name": "name",
            "uuid": "uuid",
            "driver_version": "driver_version",
            "utilization.gpu": "utilization.gpu [%]",
            "utilization.memory": "utilization.memory [%]",
            "memory.used": "memory.used [MiB]",
            "memory.total": "memory.total [MiB]",
            "memory.free": "memory.free [MiB]",
            "temperature.gpu": "temperature.gpu",
            "power.draw": "power.draw [W]",
            "pstate": "pstate",
            "pci.bus_id": "pci.bus_id",
        }
        out: list[str] = []
        if not noheader:
            out.append(", ".join(hdr_map.get(f, f) for f in fields))
        for idx, uuid, pci_id, gpu_temp, gpu_pwr, gpu_mem_used, gpu_util in gpus:
            temp, pwr, mem_used, util = gpu_temp, gpu_pwr, gpu_mem_used, gpu_util
            busy = util > 0
            if not compiled:
                busy = idx < 4
                util = 72 + (idx % 4) * 4 if busy else 2 + (idx % 3)
                mem_used = min(_busy_mem() + idx * 128, _gpu_mem()) if busy else 412
                temp = 58 + idx % 5 if busy else 33 + idx % 3
                pwr = 412.4 + idx * 3.1
            mem_tot = _gpu_mem()
            mem_free = mem_tot - mem_used
            vals = {
                "index": str(idx),
                "name": _gpu_model(),
                "uuid": uuid,
                "driver_version": _gpu_driver(),
                "utilization.gpu": f"{util}" if nounits else f"{util} %",
                "utilization.memory": f"{85 if busy else 1}" if nounits else f"{85 if busy else 1} %",
                "memory.used": f"{mem_used}" if nounits else f"{mem_used} MiB",
                "memory.total": f"{mem_tot}" if nounits else f"{mem_tot} MiB",
                "memory.free": f"{mem_free}" if nounits else f"{mem_free} MiB",
                "temperature.gpu": str(temp),
                "power.draw": f"{pwr:.2f}" if nounits else f"{pwr:.2f} W",
                "pstate": "P0",
                "pci.bus_id": pci_id,
            }
            out.append(", ".join(vals.get(f, "N/A") for f in fields))
        return out

    if q_apps:
        fields = [f.strip().lower() for f in q_apps.split(",") if f.strip()]
        hdr_map = {
            "gpu_uuid": "gpu_uuid",
            "pid": "pid",
            "process_name": "process_name",
            "used_memory": "used_gpu_memory [MiB]",
            "used_gpu_memory": "used_gpu_memory [MiB]",
            "gpu_name": "gpu_name",
            "gpu_bus_id": "gpu_bus_id",
        }
        out = []
        if not noheader:
            out.append(", ".join(hdr_map.get(f, f) for f in fields))
        app_mem = _busy_mem()
        for idx, uuid, pci_id, *_ in [g for g in gpus if g[6] > 0] if compiled else gpus[:4]:
            vals = {
                "gpu_uuid": uuid,
                "pid": str(4182 + idx),
                "process_name": "/usr/bin/python3",
                "used_memory": f"{app_mem}" if nounits else f"{app_mem} MiB",
                "used_gpu_memory": f"{app_mem}" if nounits else f"{app_mem} MiB",
                "gpu_name": _gpu_model(),
                "gpu_bus_id": pci_id,
            }
            out.append(", ".join(vals.get(f, "N/A") for f in fields))
        return out

    if any(a in ("-q", "--query") for a in args):
        idx, uuid, pci_id, *_ = gpus[0]
        now_s = datetime.datetime.now(datetime.UTC).strftime("%a %b %d %H:%M:%S %Y")
        return [
            "==============NVSMI LOG==============",
            f"Timestamp                                 : {now_s}",
            f"Driver Version                            : {_gpu_driver()}",
            f"CUDA Version                              : {_gpu_cuda()}",
            f"Attached GPUs                             : {len(gpus)}",
            f"GPU {pci_id}",
            f"    Product Name                          : {_gpu_model()}",
            "    Product Brand                         : NVIDIA",
            f"    GPU UUID                              : {uuid}",
            "    FB Memory Usage",
            f"        Total                             : {_gpu_mem()} MiB",
            "        Reserved                          : 612 MiB",
            f"        Used                              : {_busy_mem()} MiB",
            f"        Free                              : {_gpu_mem() - 612 - _busy_mem()} MiB",
        ]

    # Default ASCII table
    now_s = datetime.datetime.now(datetime.UTC).strftime("%a %b %d %H:%M:%S %Y")
    lines = [
        now_s,
        "+-----------------------------------------------------------------------------------------+",
        f"| NVIDIA-SMI {_gpu_driver():<22} Driver Version: {_gpu_driver():<14} CUDA Version: {_gpu_cuda():<8} |",
        "|-----------------------------------------+------------------------+----------------------+",
        "| GPU  Name                 Persistence-M | Bus-Id          Disp.A | Volatile Uncorr. ECC |",
        "| Fan  Temp   Perf          Pwr:Usage/Cap |           Memory-Usage | GPU-Util  Compute M. |",
        "|=========================================+========================+======================|",
    ]
    for idx, _uuid, pci_id, gpu_temp, gpu_pwr, gpu_mem, gpu_util in gpus:
        temp, pwr, mem, util = gpu_temp, gpu_pwr, gpu_mem, gpu_util
        if not compiled:
            busy = idx < 4
            temp = 58 + idx % 5 if busy else 34 + idx % 3
            pwr = 415 + idx * 4 if busy else 72 + idx
            mem = _busy_mem() if busy else 412
            util = 76 + (idx % 3) * 4 if busy else 0
        lines.append(
            f"| {idx:>3}  {_gpu_model()[:29]:<29}  On  | {pci_id:>16} Off |                    0 |"
        )
        lines.append(
            f"| N/A   {temp:>2}C    P0            {int(pwr):>3}W / {_gpu_tdp()}W |  {mem:>5}MiB / {_gpu_mem()}MiB |    {util:>3}%      Default |"
        )
        lines.append(
            "+-----------------------------------------+------------------------+----------------------+"
        )
    return lines


def _synthesize_docker_stage(
    stage: str,
    ctx: dict[str, Any],
    env_vars: dict[str, str],
    exec_wrapper_cmd: str,
) -> list[str] | None:
    clean = _STDERR_REDIR_RE.sub("", stage).strip()
    if not clean:
        return None
    low = clean.lower()
    try:
        tokens = shlex.split(clean)
    except ValueError:
        tokens = clean.split()
    if not tokens:
        return None
    cmd0 = tokens[0].rsplit("/", 1)[-1].lower()
    args = tokens[1:]

    if cmd0 == "chroot" and len(args) >= 2:
        host_mounts = ctx.get("host_mounts") or ()
        depth = int(ctx.get("_chroot_depth") or 0)
        if depth >= state._CHROOT_MAX_DEPTH or posixpath.normpath(args[0]) not in host_mounts:
            return None
        # `chroot / chroot / ... cmd` collapses to a single level in one linear pass
        # instead of re-tokenizing the remaining command once per prefix.
        i = 1
        while (
            i + 1 < len(args)
            and args[i].rsplit("/", 1)[-1].lower() == "chroot"
            and posixpath.normpath(args[i + 1]) in host_mounts
        ):
            i += 2
        if i >= len(args):
            return None
        # Deferred: shell_engine drives this module's stage synthesizer.
        from .shell_engine import _synthesize_docker_segments

        inner_ctx = dict(ctx, is_busybox=False, in_host_root=True, _chroot_depth=depth + 1)
        inner_script, inner_wrapper = _unwrap_docker_cmd(args[i:])
        return _synthesize_docker_segments(
            inner_script[:state._CHROOT_MAX_SCRIPT], inner_ctx, inner_wrapper or exec_wrapper_cmd, env_vars=env_vars
        )

    if cmd0 == "echo":
        idx = 0
        while idx < len(args) and re.fullmatch(r"-[neE]+", args[idx]):
            idx += 1
        raw_out = " ".join(args[idx:])
        return [_expand_echo_text(raw_out, ctx, env_vars, exec_wrapper_cmd)]

    if cmd0 == "id":
        if any(a == "-u" for a in args):
            return ["0"]
        if any(a in ("-un", "-nu") for a in args):
            return ["root"]
        if any(a == "-g" for a in args):
            return ["0"]
        if any(a in ("-gn", "-ng") for a in args):
            return ["root"]
        return [_ALPINE_ROOT_ID if ctx.get("is_busybox") else _GNU_ROOT_ID]

    if cmd0 == "whoami":
        return ["root"]

    uts_name = str(ctx.get("hostname") or state._PROFILE["hostname"])
    if cmd0 == "hostname":
        return [uts_name]

    if cmd0 == "uname":
        if any(a == "-m" for a in args):
            return ["x86_64"]
        if any(a == "-r" for a in args):
            return [str(_hw("kernel"))]
        if any(a == "-s" for a in args):
            return ["Linux"]
        if any(a == "-n" for a in args):
            return [uts_name]
        if not args:
            return ["Linux"]
        return [
            f"Linux {uts_name} {_hw('kernel')} {_hw('kernel_build')} x86_64 GNU/Linux"
        ]

    if cmd0 == "free":
        return _synthesize_free(args, bool(ctx.get("is_busybox")))

    if cmd0 == "nproc":
        return [str(_cpu_count())]

    if cmd0 == "pwd":
        return [str(ctx.get("working_dir") or "/")]

    if cmd0 in ("env", "printenv"):
        env_list = ctx.get("env") or ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"]
        return [str(e) for e in env_list]

    if cmd0 == "nvidia-smi":
        return _synthesize_nvidia_smi(args)

    if cmd0 in ("which", "whereis"):
        found: list[str] = []
        for a in args:
            if a.startswith("-"):
                continue
            b = a.rsplit("/", 1)[-1]
            if b in _KNOWN_HOST_BINS:
                prefix = "/bin/" if b in _BIN_ONLY_CMDS else "/usr/bin/"
                found.append(f"{b}: {prefix}{b}" if cmd0 == "whereis" else f"{prefix}{b}")
        return found if found else None

    if cmd0 == "command" and len(args) >= 2 and args[0] == "-v":
        found = []
        for a in args[1:]:
            b = a.rsplit("/", 1)[-1]
            if b in _KNOWN_HOST_BINS:
                prefix = "/bin/" if b in _BIN_ONLY_CMDS else "/usr/bin/"
                found.append(f"{prefix}{b}")
        return found if found else None

    if cmd0 == "file" and args:
        out_f: list[str] = []
        for a in args:
            if a.startswith("-"):
                continue
            ov = _synth_resolve_overlay_path(a, ctx)
            if ov == "/usr/bin/nvidia-smi":
                out_f.append(f"{a}: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, stripped")
            elif _synth_read_known_file(a, ctx) is not None:
                out_f.append(f"{a}: ASCII text")
            else:
                out_f.append(f"{a}: cannot open `{a}' (No such file or directory)")
        return out_f if out_f else None

    if cmd0 == "stat" and args:
        fmt_size = any(a == "%s" or a == "-c%s" for a in args)
        paths_s = [a for a in args if not a.startswith("-") and a != "%s"]
        out_st: list[str] = []
        for p in paths_s:
            ov = _synth_resolve_overlay_path(p, ctx)
            if ov == "/usr/bin/nvidia-smi":
                sz = _NVIDIA_SMI_FAKE_SIZE
            else:
                data = _synth_read_known_file(p, ctx)
                if data is None:
                    out_st.append(f"stat: cannot statx '{p}': No such file or directory")
                    continue
                sz = len(data)
            if fmt_size:
                out_st.append(str(sz))
            else:
                out_st.append(f"  File: {p}")
                out_st.append(f"  Size: {sz:<14} Blocks: {(sz + 511) // 512:<10} IO Block: 4096   regular file")
        return out_st if out_st else None

    if cmd0 == "wc" and args:
        paths_w = [a for a in args if not a.startswith("-")]
        if paths_w:
            want_c = any(a == "-c" or (a.startswith("-") and "c" in a[1:]) for a in args)
            want_l = any(a == "-l" or (a.startswith("-") and "l" in a[1:]) for a in args)
            out_w: list[str] = []
            for p in paths_w:
                ov = _synth_resolve_overlay_path(p, ctx)
                if ov == "/usr/bin/nvidia-smi":
                    sz, nlines, nwords = _NVIDIA_SMI_FAKE_SIZE, 2400, 14000
                else:
                    data = _synth_read_known_file(p, ctx)
                    if data is None:
                        out_w.append(f"wc: {p}: No such file or directory")
                        continue
                    sz = len(data)
                    nlines = data.count(b"\n")
                    nwords = len(data.split())
                if want_c:
                    out_w.append(f"{sz} {p}")
                elif want_l:
                    out_w.append(f"{nlines} {p}")
                else:
                    out_w.append(f" {nlines} {nwords} {sz} {p}")
            return out_w if out_w else None

    if cmd0 in ("sha256sum", "md5sum") and args:
        out_h: list[str] = []
        for p in args:
            if p.startswith("-"):
                continue
            data = _synth_read_known_file(p, ctx)
            if data is None:
                out_h.append(f"{cmd0}: {p}: No such file or directory")
                continue
            h_hex = hashlib.sha256(data).hexdigest() if cmd0 == "sha256sum" else hashlib.md5(data).hexdigest()
            out_h.append(f"{h_hex}  {p}")
        return out_h if out_h else None

    if cmd0 == "date":
        now_utc = datetime.datetime.now(datetime.UTC)
        if any("+%s" in a for a in args):
            return [str(int(now_utc.timestamp()))]
        return [now_utc.strftime("%a %b %d %H:%M:%S UTC %Y")]

    if cmd0 in ("python", "python3") and "-c" in args:
        c_idx = args.index("-c")
        if c_idx + 1 < len(args):
            py_out, _rc = _extract_python_print_output(args[c_idx + 1])
            return py_out.splitlines() if py_out else []
    if cmd0 in ("python", "python3") and any(a in ("-V", "--version") for a in args):
        return ["Python 3.12.3"]

    if cmd0 == "ps":
        return _synthesize_ps(tokens, ctx, exec_wrapper_cmd)

    if cmd0 == "ls":
        show_all = False
        long_fmt = False
        paths: list[str] = []
        for a in args:
            if a.startswith("--"):
                if a in ("--all", "--almost-all"):
                    show_all = True
                continue
            if a.startswith("-") and a != "-":
                if "l" in a[1:]:
                    long_fmt = True
                if "a" in a[1:] or "A" in a[1:]:
                    show_all = True
                continue
            paths.append(a)
        # Recon-specific ls targets
        if any("/nvidia0" in p.lower() or "nvidiactl" in p.lower() for p in paths):
            return ["/hostdev/nvidia0 /hostdev/nvidiactl"]
        if any("class/drm" in p.lower() for p in paths):
            return ["card0 card1 card2 card3 card4 card5"]
        if any("dev/kvm" in p.lower() for p in paths):
            return [""]
        target = paths[0] if paths else ("/" if ctx.get("in_host_root") else ".")
        host_rel = _match_host_path(target, ctx)
        if host_rel is not None:
            ls_out, ls_rc = _synth_ls_path(
                target,
                show_all=show_all,
                long_fmt=long_fmt,
                is_busybox=bool(ctx.get("is_busybox")),
                ctx=ctx,
            )
            if ls_rc == 0 or ctx.get("report_ls_errors"):
                return ls_out
            return None
        # Also check overlay directly for container-local /tmp or /root writes
        ov_norm = posixpath.normpath(target)
        ov_scope = _overlay_scope(target, ctx)
        if (
            _synth_tmp_get(ov_norm, scope=ov_scope) is not None
            or _synth_tmp_list_dir(ov_norm, scope=ov_scope)
            or _synth_tmp_has_dir(ov_norm, scope=ov_scope)
        ):
            ls_out, ls_rc = _synth_ls_path(
                target,
                show_all=show_all,
                long_fmt=long_fmt,
                is_busybox=bool(ctx.get("is_busybox")),
                ctx=None,
                scope=ov_scope,
            )
            return ls_out if ls_rc == 0 else None
        return None

    if cmd0 == "cat":
        paths = [a for a in args if not a.startswith("-")]
        if not paths:
            return None
        out_lines: list[str] = []
        matched_any = False
        counted = size = 0
        for p in paths:
            size += sum(len(ln) + 1 for ln in out_lines[counted:])
            counted = len(out_lines)
            if size > state._MAX_SYNTH_BYTES:
                break
            p_norm = posixpath.normpath(p)
            p_low = p_norm.lower()
            ov_p = _synth_resolve_overlay_path(p_norm, ctx)
            ov_data = _synth_tmp_get(ov_p, scope=_overlay_scope(p_norm, ctx))
            if ov_data is not None:
                out_lines.extend(ov_data.decode("utf-8", errors="replace").splitlines())
                matched_any = True
                continue
            if p_low == "/proc/1/cgroup":
                out_lines.append("0::/../../init.scope" if ctx.get("pid_mode") == "host" else "0::/")
                matched_any = True
                continue
            if p_low == "/proc/self/cgroup":
                out_lines.append("0::/")
                matched_any = True
                continue
            if "fib_trie" in p_low:
                out_lines.append(f"{state._PROFILE['internal_ip']}/16 {_ib_ip()}/24 172.17.0.1/16")
                matched_any = True
                continue
            if "net/route" in p_low:
                pfx = state._PROFILE["subnet_prefix"]
                out_lines.append(f"default via {pfx}.0.1 dev enp8s0f0np0;{pfx}.0.0/16 dev enp8s0f0np0")
                matched_any = True
                continue
            if "driver/nvidia/version" in p_low:
                out_lines.append(f"NVRM version: NVIDIA UNIX Open Kernel Module for x86_64  {_gpu_driver()}  Release Build")
                matched_any = True
                continue
            if "pci/devices" in p_low:
                out_lines.append(" ".join(["nv"] * 8))
                matched_any = True
                continue
            if p_low == "/proc/sys/kernel/hostname" or (p_low == "/etc/hostname" and not ctx.get("in_host_root")):
                out_lines.append(uts_name)
                matched_any = True
                continue
            if p_low == "/proc/meminfo":
                meminfo = _read_honeyfs_file("proc/meminfo")
                if meminfo is not None:
                    out_lines.extend(meminfo.splitlines())
                    matched_any = True
                    continue
            host_rel = _match_host_path(p_norm, ctx)
            if host_rel is not None and host_rel.startswith("/etc/"):
                rel_etc = host_rel[len("/etc/") :]
                content = _read_honeyfs_etc_file(rel_etc)
                if content is not None:
                    out_lines.extend(content.splitlines())
                    matched_any = True
                    continue
                if rel_etc == "hostname":
                    out_lines.append(state._PROFILE["hostname"])
                    matched_any = True
                    continue
                if rel_etc == "shadow":
                    out_lines.append("root:!:19964:0:99999:7:::")
                    matched_any = True
                    continue
            if host_rel == "/proc/sys/kernel/hostname":
                out_lines.append(state._PROFILE["hostname"])
                matched_any = True
                continue
            known_data = _synth_read_known_file(p_norm, ctx)
            if known_data is not None and ov_p != "/usr/bin/nvidia-smi":
                out_lines.extend(known_data.decode("utf-8", errors="replace").splitlines())
                matched_any = True
                continue
        return out_lines if matched_any else None

    # Fallback recon patterns for non-cat/ls commands (e.g. ip, grep on /sys/bus/pci, curl metadata)
    if "fib_trie" in low or "ip -o addr" in low or re.search(r"\bip\s+a(?:ddr)?\b", low):
        return [f"{state._PROFILE['internal_ip']}/16 {_ib_ip()}/24 172.17.0.1/16"]
    if "net/route" in low or "ip route" in low:
        pfx = state._PROFILE["subnet_prefix"]
        return [f"default via {pfx}.0.1 dev enp8s0f0np0;{pfx}.0.0/16 dev enp8s0f0np0"]
    if "0x10de" in low or "pci/devices" in low:
        return [" ".join(["0x2330:0x030200:0x1641"] * 8) if "subsystem_device" in low else " ".join(["nv"] * 8)]
    if "driver/nvidia/version" in low:
        return [f"NVRM version: NVIDIA UNIX Open Kernel Module for x86_64  {_gpu_driver()}  Release Build"]
    if "/nvidia0" in low or "nvidiactl" in low:
        return ["/hostdev/nvidia0 /hostdev/nvidiactl"]
    if "class/drm" in low:
        return ["card0 card1 card2 card3 card4 card5"]
    if "169.254.169.254" in low:
        return [""]
    if "dev/kvm" in low:
        return [""]
    return None
