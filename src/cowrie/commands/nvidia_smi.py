from __future__ import annotations

import datetime
import random
from typing import Any

from cowrie.commands import hwprofile
from cowrie.shell.command import HoneyPotCommand

DRIVER_VERSION = "550.127.05"
CUDA_VERSION = "12.4"
VBIOS_VERSION = "96.00.89.00.01"

GPUS: list[dict[str, Any]] = [
    {
        "index": 0,
        "name": "NVIDIA H100 80GB HBM3",
        "uuid": "GPU-8c4a19e2-7b11-4d0e-9a52-1f08d3c940a0",
        "serial": "1653923004110",
        "bus_id": "00000000:1B:00.0",
        "temp": 49,
        "power_draw": 312.40,
        "power_limit": 700.00,
        "mem_used": 74812,
        "mem_total": 81559,
        "util_gpu": 41,
        "util_mem": 28,
        "pstate": "P0",
    },
    {
        "index": 1,
        "name": "NVIDIA H100 80GB HBM3",
        "uuid": "GPU-3e71b408-19c4-4a83-b120-6c4d9e8211b1",
        "serial": "1653923004111",
        "bus_id": "00000000:43:00.0",
        "temp": 51,
        "power_draw": 318.15,
        "power_limit": 700.00,
        "mem_used": 74812,
        "mem_total": 81559,
        "util_gpu": 42,
        "util_mem": 29,
        "pstate": "P0",
    },
    {
        "index": 2,
        "name": "NVIDIA H100 80GB HBM3",
        "uuid": "GPU-9f02d841-6a23-4f19-83e4-2b7a5c1902c2",
        "serial": "1653923004112",
        "bus_id": "00000000:52:00.0",
        "temp": 50,
        "power_draw": 315.05,
        "power_limit": 700.00,
        "mem_used": 74812,
        "mem_total": 81559,
        "util_gpu": 40,
        "util_mem": 28,
        "pstate": "P0",
    },
    {
        "index": 3,
        "name": "NVIDIA H100 80GB HBM3",
        "uuid": "GPU-5a18c734-8d05-4e62-a791-4d8e0b3723d3",
        "serial": "1653923004113",
        "bus_id": "00000000:61:00.0",
        "temp": 48,
        "power_draw": 309.80,
        "power_limit": 700.00,
        "mem_used": 74812,
        "mem_total": 81559,
        "util_gpu": 41,
        "util_mem": 27,
        "pstate": "P0",
    },
    {
        "index": 4,
        "name": "NVIDIA H100 80GB HBM3",
        "uuid": "GPU-c264e910-3f48-4b77-9c05-8a1f6d4834e4",
        "serial": "1653923004114",
        "bus_id": "00000000:9D:00.0",
        "temp": 32,
        "power_draw": 68.20,
        "power_limit": 700.00,
        "mem_used": 4,
        "mem_total": 81559,
        "util_gpu": 0,
        "util_mem": 0,
        "pstate": "P0",
    },
    {
        "index": 5,
        "name": "NVIDIA H100 80GB HBM3",
        "uuid": "GPU-71b9a356-2e17-4c91-b543-9e2c7a5945f5",
        "serial": "1653923004115",
        "bus_id": "00000000:C3:00.0",
        "temp": 33,
        "power_draw": 70.10,
        "power_limit": 700.00,
        "mem_used": 4,
        "mem_total": 81559,
        "util_gpu": 0,
        "util_mem": 0,
        "pstate": "P0",
    },
    {
        "index": 6,
        "name": "NVIDIA H100 80GB HBM3",
        "uuid": "GPU-d480f267-5c89-4d30-8e16-3f9b1c6056a6",
        "serial": "1653923004116",
        "bus_id": "00000000:D1:00.0",
        "temp": 31,
        "power_draw": 67.45,
        "power_limit": 700.00,
        "mem_used": 4,
        "mem_total": 81559,
        "util_gpu": 0,
        "util_mem": 0,
        "pstate": "P0",
    },
    {
        "index": 7,
        "name": "NVIDIA H100 80GB HBM3",
        "uuid": "GPU-19e5c678-4a32-4f88-9d27-7b0d2e7167b7",
        "serial": "1653923004117",
        "bus_id": "00000000:DF:00.0",
        "temp": 32,
        "power_draw": 69.05,
        "power_limit": 700.00,
        "mem_used": 4,
        "mem_total": 81559,
        "util_gpu": 0,
        "util_mem": 0,
        "pstate": "P0",
    },
]

GPU_PROCESSES = [
    (0, 18491, "C", "/opt/conda/bin/python3", 74796),
    (1, 18492, "C", "/opt/conda/bin/python3", 74796),
    (2, 18493, "C", "/opt/conda/bin/python3", 74796),
    (3, 18494, "C", "/opt/conda/bin/python3", 74796),
]

commands: dict[str, Any] = {}

# The server of the nvidia-smi invocation being rendered (the reactor runs
# one command at a time), so the process list follows its kills.
_SERVER: Any = None


def _query_field(gpu: dict[str, Any], field: str, nounits: bool) -> str:
    f = field.strip().lower()
    mem_free = gpu["mem_total"] - gpu["mem_used"]
    mapping: dict[str, tuple[str, str]] = {
        "index": (str(gpu["index"]), str(gpu["index"])),
        "name": (gpu["name"], gpu["name"]),
        "gpu_name": (gpu["name"], gpu["name"]),
        "uuid": (gpu["uuid"], gpu["uuid"]),
        "gpu_uuid": (gpu["uuid"], gpu["uuid"]),
        "serial": (gpu["serial"], gpu["serial"]),
        "gpu_serial": (gpu["serial"], gpu["serial"]),
        "pci.bus_id": (gpu["bus_id"], gpu["bus_id"]),
        "gpu_bus_id": (gpu["bus_id"], gpu["bus_id"]),
        "driver_version": (hwprofile.gpu_driver(), hwprofile.gpu_driver()),
        "vbios_version": (VBIOS_VERSION, VBIOS_VERSION),
        "count": (str(len(_base_gpus())), str(len(_base_gpus()))),
        "temperature.gpu": (f"{gpu['temp']}", f"{gpu['temp']}"),
        "utilization.gpu": (f"{gpu['util_gpu']} %", f"{gpu['util_gpu']}"),
        "utilization.memory": (f"{gpu['util_mem']} %", f"{gpu['util_mem']}"),
        "memory.total": (f"{gpu['mem_total']} MiB", f"{gpu['mem_total']}"),
        "memory.used": (f"{gpu['mem_used']} MiB", f"{gpu['mem_used']}"),
        "memory.free": (f"{mem_free} MiB", f"{mem_free}"),
        "power.draw": (f"{gpu['power_draw']:.2f} W", f"{gpu['power_draw']:.2f}"),
        "power.limit": (f"{gpu['power_limit']:.2f} W", f"{gpu['power_limit']:.2f}"),
        "pstate": (gpu["pstate"], gpu["pstate"]),
        "compute_cap": (_cc(gpu), _cc(gpu)),
        "persistence_mode": ("Enabled", "Enabled"),
        "ecc.mode.current": ("Enabled", "Enabled"),
    }
    if f in mapping:
        return mapping[f][1 if nounits else 0]
    return "[N/A]"


def _cc(gpu: dict[str, Any]) -> str:
    return str(hwprofile.gpu_pci_info(gpu["name"])["compute_cap"])


def _gpu_processes(
    selected_ids: set[int], sim_jobs: list[dict[str, Any]] | None = None
) -> list[tuple[int, int, str, str, int]]:
    """(gpu index, pid, type, process name, MiB) of every compute process on
    the selected GPUs: the host's own workload, then jobs the session
    started. The table's Processes section and --query-compute-apps both
    read this, so they always agree."""
    host = None
    if _SERVER is not None:
        from cowrie.shell import gpuproc

        host = gpuproc.gpu_processes(_SERVER, {g["index"]: g["mem_used"] for g in _base_gpus()})
    procs = [p for p in (GPU_PROCESSES if host is None else host) if p[0] in selected_ids]
    for job in sim_jobs or []:
        for gidx in job.get("gpus") or ():
            if gidx in selected_ids:
                procs.append((gidx, int(job["pid"]), "C", str(job["path"]), 62480))
    return procs


# --query-compute-apps fields: header text, and (gpu, process) -> value.
_APP_FIELDS: dict[str, tuple[str, Any]] = {
    "timestamp": ("timestamp", lambda g, p, nu: datetime.datetime.now().strftime("%Y/%m/%d %H:%M:%S.%f")[:-3]),
    "gpu_name": ("gpu_name", lambda g, p, nu: g["name"]),
    "gpu_bus_id": ("gpu_bus_id", lambda g, p, nu: g["bus_id"]),
    "gpu_serial": ("gpu_serial", lambda g, p, nu: g["serial"]),
    "gpu_uuid": ("gpu_uuid", lambda g, p, nu: g["uuid"]),
    "pid": ("pid", lambda g, p, nu: str(p[1])),
    "process_name": ("process_name", lambda g, p, nu: p[3]),
    "name": ("process_name", lambda g, p, nu: p[3]),
    "used_gpu_memory": ("used_gpu_memory [MiB]", lambda g, p, nu: str(p[4]) if nu else f"{p[4]} MiB"),
    "used_memory": ("used_gpu_memory [MiB]", lambda g, p, nu: str(p[4]) if nu else f"{p[4]} MiB"),
}


def _render_table(
    selected: list[dict[str, Any]], sim_jobs: list[dict[str, Any]] | None = None
) -> str:
    now = datetime.datetime.now(datetime.timezone.utc).strftime(
        "%a %b %d %H:%M:%S %Y"
    )
    sep = "+" + "-" * 41 + "+" + "-" * 24 + "+" + "-" * 22 + "+"
    div = "|" + "=" * 41 + "+" + "=" * 24 + "+" + "=" * 22 + "|"
    lines = [
        now,
        "+" + "-" * 89 + "+",
        f"| NVIDIA-SMI {hwprofile.gpu_driver():<14} Driver Version: {hwprofile.gpu_driver():<14} CUDA Version: {hwprofile.gpu_cuda():<16} |",
        "|" + "-" * 41 + "+" + "-" * 24 + "+" + "-" * 22 + "|",
        "| GPU  Name                 Persistence-M | Bus-Id          Disp.A | Volatile Uncorr. ECC |",
        "| Fan  Temp   Perf          Pwr:Usage/Cap |           Memory-Usage | GPU-Util  Compute M. |",
        "|                                         |                        |               MIG M. |",
        div,
    ]
    selected_ids = {g["index"] for g in selected}
    for g in selected:
        idx = g["index"]
        name = g["name"][:22]
        pwr = f"{int(round(g['power_draw']))}W / {int(g['power_limit'])}W"
        mem = f"{g['mem_used']}MiB / {g['mem_total']}MiB"
        util = f"{g['util_gpu']}%"
        lines.append(
            f"| {idx:>3}  {name:<22}         On  |   {g['bus_id']} Off |                    0 |"
        )
        lines.append(
            f"| N/A   {g['temp']:>2}C    {g['pstate']:<4}          {pwr:>12} |   {mem:>20} |     {util:>4}      Default |"
        )
        lines.append(
            "|                                         |                        |             Disabled |"
        )
        lines.append(sep)

    lines.append("")
    lines.append("+" + "-" * 89 + "+")
    lines.append(
        "| Processes:                                                                              |"
    )
    lines.append(
        "|  GPU   GI   CI        PID   Type   Process name                              GPU Memory |"
    )
    lines.append(
        "|        ID   ID                                                               Usage      |"
    )
    lines.append("|" + "=" * 89 + "|")
    procs = _gpu_processes(selected_ids, sim_jobs)
    if procs:
        for gpu_idx, pid, ptype, pname, pmem in procs:
            lines.append(
                f"|  {gpu_idx:>3}   N/A  N/A     {pid:>5}    {ptype:<3}   {pname[:38]:<38}      {pmem:>5}MiB |"
            )
    else:
        lines.append(
            "|  No running processes found                                                             |"
        )
    lines.append("+" + "-" * 89 + "+")
    return "\n".join(lines) + "\n"


def _render_topo() -> str:
    n = len(_base_gpus())
    nics = hwprofile.ib_hca_count()
    cpu = hwprofile.cpu()
    total = hwprofile.cpu_total()
    sockets = max(1, int(cpu.get("sockets", 1) or 1))
    threads = max(1, int(cpu.get("threads_per_core", 1) or 1))
    cores_total = max(1, total // threads)
    cores_per_node = max(1, cores_total // sockets)
    if hwprofile.has_nvswitch():
        link = "NV18"
    elif n > 1 and hwprofile.gpu_pci_info(hwprofile.gpu_model())["class_id"] == "0302":
        link = "NV12"
    else:
        link = "SYS"
    per_node = max(1, -(-n // sockets))

    def numa(i: int) -> int:
        return min(sockets - 1, i // per_node)

    def pci(a: int, b: int) -> str:
        return "NODE" if numa(a) == numa(b) else "SYS"

    cols = [f"GPU{i}" for i in range(n)] + [f"NIC{i}" for i in range(nics)]
    rows = ["\t" + "\t".join(cols) + "\tCPU Affinity\tNUMA Affinity"]
    for i in range(n):
        cells = [" X " if i == j else (link if link != "SYS" else pci(i, j)) for j in range(n)]
        cells += ["PIX" if k == i else pci(i, k) for k in range(nics)]
        lo = numa(i) * cores_per_node
        hi = lo + cores_per_node - 1
        if threads > 1:
            aff = f"{lo}-{hi},{lo + cores_total}-{hi + cores_total}"
        else:
            aff = f"{lo}-{hi}"
        rows.append(f"GPU{i}\t" + "\t".join(cells) + f"\t{aff}\t{numa(i)}")
    for k in range(nics):
        cells = ["PIX" if k == j else pci(k, j) for j in range(n)]
        cells += [" X " if k == m else pci(k, m) for m in range(nics)]
        rows.append(f"NIC{k}\t" + "\t".join(cells))
    rows.append("")
    legend = (
        "Legend:\n"
        "  X    = Self\n"
        "  PIX  = Connection traversing at most a single PCIe bridge\n"
        "  NODE = Connection traversing PCIe as well as the interconnect between PCIe Host Bridges within a NUMA node\n"
        "  SYS  = Connection traversing PCIe as well as the SMP interconnect between NUMA nodes"
    )
    if link.startswith("NV"):
        num = link[2:]
        bw = "900 GB/s" if num == "18" else "600 GB/s"
        legend += f"\n  {link} = Connection traversing a bonded set of {num} NVLinks ({bw} bidirectional)"
    if nics:
        legend += "\n\nNIC Legend:\n\n" + "\n".join(f"  NIC{k}: mlx5_{k}" for k in range(nics))
    rows.append(legend)
    return "\n".join(rows) + "\n"


def _render_query_detail(selected: list[dict[str, Any]]) -> str:
    now = datetime.datetime.now(datetime.timezone.utc).strftime(
        "%a %b %d %H:%M:%S %Y"
    )
    lines = [
        "==============NVSMI LOG==============",
        f"Timestamp                                 : {now}",
        f"Driver Version                            : {hwprofile.gpu_driver()}",
        f"CUDA Version                              : {hwprofile.gpu_cuda()}",
        f"Attached GPUs                             : {len(_base_gpus())}",
    ]
    for g in selected:
        mem_free = g["mem_total"] - g["mem_used"]
        lines.extend(
            [
                f"GPU {g['bus_id']}",
                f"    Product Name                          : {g['name']}",
                "    Product Brand                         : NVIDIA",
                f"    Product Architecture                  : {hwprofile.gpu_pci_info(g['name'])['arch']}",
                "    Persistence Mode                      : Enabled",
                f"    Serial Number                         : {g['serial']}",
                f"    GPU UUID                              : {g['uuid']}",
                f"    Minor Number                          : {g['index']}",
                f"    VBIOS Version                         : {VBIOS_VERSION}",
                "    MultiGPU Board                        : No",
                "    GPU Part Number                       : 699-2G520-0200-000",
                "    PCIe Generation",
                "        Max                               : 5",
                "        Current                           : 5",
                "    Link Width",
                "        Max                               : 16x",
                "        Current                           : 16x",
                f"    Performance State                     : {g['pstate']}",
                "    FB Memory Usage",
                f"        Total                             : {g['mem_total']} MiB",
                "        Reserved                          : 360 MiB",
                f"        Used                              : {g['mem_used']} MiB",
                f"        Free                              : {mem_free} MiB",
                "    ECC Mode",
                "        Current                           : Enabled",
                "        Pending                           : Enabled",
                "    Utilization",
                f"        Gpu                               : {g['util_gpu']} %",
                f"        Memory                            : {g['util_mem']} %",
                "    Temperature",
                f"        GPU Current Temp                  : {g['temp']} C",
                "        GPU Shutdown Temp                 : 95 C",
                "        GPU Max Operating Temp            : 88 C",
                "    GPU Power Readings",
                f"        Power Draw                        : {g['power_draw']:.2f} W",
                f"        Current Power Limit               : {g['power_limit']:.2f} W",
                f"        Max Power Limit                   : {g['power_limit']:.2f} W",
            ]
        )
    return "\n".join(lines) + "\n"


def _base_gpus() -> list[dict[str, Any]]:
    from cowrie.core.node_profile import node_gpu_devices

    from cowrie.core.node_profile import node_gpu_enabled

    if not node_gpu_enabled():
        return []
    profile_devs = node_gpu_devices()
    if not profile_devs:
        return GPUS
    from cowrie.core.node_profile import veneer_profile

    vcfg = veneer_profile().get("services", {}).get("vllm", {}) or {}
    # The vLLM server holds the first tensor_parallel_size GPUs.
    n_busy = int(vcfg.get("tensor_parallel_size") or 0) if vcfg.get("enabled") else 0
    if n_busy <= 0:
        n_busy = max(1, len(profile_devs) // 2)
    util = float(vcfg.get("gpu_memory_utilization") or 0.88)
    out: list[dict[str, Any]] = []
    for d in profile_devs:
        idx = int(d.get("index", len(out)))
        mem_total = int(d.get("memory_mib", 81920))
        tdp = float(d.get("tdp_watts", 700))
        busy = idx < n_busy
        out.append(
            {
                "index": idx,
                "name": str(d.get("model", "NVIDIA H100 80GB HBM3")),
                "uuid": str(d.get("uuid", f"GPU-{idx:08d}")),
                "serial": str(d.get("serial", f"165392300411{idx}")),
                "bus_id": "0000" + str(d.get("pci_bus", "0000:1b:00.0")).upper(),
                "temp": 49 + (idx % 4) if busy else 32 + (idx % 3),
                "power_draw": round(tdp * (0.45 if busy else 0.10), 2),
                "power_limit": tdp,
                "mem_used": int(mem_total * util) if busy else 4,
                "mem_total": mem_total,
                "util_gpu": 40 + (idx % 5) if busy else 0,
                "util_mem": 28 if busy else 0,
                "pstate": "P0",
            }
        )
    return out


def _live_gpus(sim_jobs: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Return a copy of GPUS with subtle realistic thermal, power, and util jitter."""
    active_sim_gpus: set[int] = set()
    for job in sim_jobs or []:
        active_sim_gpus.update(job.get("gpus") or ())
    busy = None
    if _SERVER is not None:
        from cowrie.shell import gpuproc

        busy = gpuproc.busy_gpus(_SERVER)
    out: list[dict[str, Any]] = []
    for base in _base_gpus():
        g = dict(base)
        if busy is not None and g["index"] not in busy and g["util_gpu"] > 0:
            # Its process was killed: the memory is freed, the GPU idles.
            g.update(mem_used=4, util_gpu=0, util_mem=0, temp=33 + g["index"] % 3,
                     power_draw=round(g["power_limit"] * 0.10, 2))
        if g["index"] in active_sim_gpus:
            g["temp"] = random.randint(63, 70)
            g["power_draw"] = round(random.uniform(565.0, 625.0), 2)
            g["util_gpu"] = random.randint(94, 99)
            g["util_mem"] = random.randint(76, 88)
            g["mem_used"] = int(g["mem_total"] * 0.76)
        elif g["util_gpu"] > 0:
            g["temp"] = max(44, min(62, g["temp"] + random.randint(-2, 2)))
            g["power_draw"] = round(
                max(260.0, min(g["power_limit"], g["power_draw"] + random.uniform(-9.5, 9.5))), 2
            )
            g["util_gpu"] = max(25, min(98, g["util_gpu"] + random.randint(-4, 5)))
            g["util_mem"] = max(18, min(60, g["util_mem"] + random.randint(-2, 3)))
        else:
            g["temp"] = max(29, min(36, g["temp"] + random.randint(-1, 1)))
            g["power_draw"] = round(
                max(30.0, min(g["power_limit"] * 0.2, g["power_draw"] + random.uniform(-1.5, 1.5))),
                2,
            )
        out.append(g)
    return out


class Command_nvidia_smi(HoneyPotCommand):
    latency_range = (0.12, 0.23)

    def call(self) -> None:
        if not hwprofile.gpu_enabled() or not _base_gpus():
            hwprofile.command_not_found(self, "nvidia-smi")
            return
        args = list(self.args)
        from cowrie.shell import jobs as jobmod

        global _SERVER
        _SERVER = self.protocol.user.server
        sim_jobs = jobmod.alive(self.protocol.user.server)
        live = _live_gpus(sim_jobs)
        selected = list(live)

        # Parse -i / --id filter
        idx_arg: str | None = None
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-i", "--id") and i + 1 < len(args):
                idx_arg = args[i + 1]
                i += 2
                continue
            if a.startswith("--id="):
                idx_arg = a.split("=", 1)[1]
            elif a.startswith("-i") and len(a) > 2:
                idx_arg = a[2:]
            i += 1

        if idx_arg is not None:
            wanted = {s.strip().lower() for s in idx_arg.split(",") if s.strip()}
            selected = [
                g
                for g in live
                if str(g["index"]) in wanted
                or g["uuid"].lower() in wanted
                or g["bus_id"].lower() in wanted
            ]
            if not selected:
                self.errorWrite(f"No devices were found matching '{idx_arg}'\n")
                self.exit_code = 6
                return

        if any(a in ("-h", "--help") for a in args):
            self.write(
                "NVIDIA System Management Interface -- v" + hwprofile.gpu_driver() + "\n"
                "Usage: nvidia-smi [OPTION1 [ARG1]] [OPTION2 [ARG2]] ...\n"
                "  -L, --list-gpus         Display a list of GPUs connected to the system\n"
                "  -q, --query             Display GPU or Unit info\n"
                "  -i, --id=ID             Target a specific GPU\n"
                "  --query-gpu=...         Information about GPU (use --format=csv)\n"
                "  topo -m                 Display system GPUDirect/NVLink topology matrix\n"
            )
            return

        if any(a in ("--version", "-v") for a in args) and "topo" not in args:
            self.write(
                f"NVIDIA-SMI version  : {hwprofile.gpu_driver()}\n"
                f"NVML version        : {hwprofile.gpu_driver()}\n"
                f"DRIVER version      : {hwprofile.gpu_driver()}\n"
                f"CUDA Version        : {hwprofile.gpu_cuda()}\n"
            )
            return

        if args and args[0] == "topo":
            self.write(_render_topo())
            return

        if any(a in ("-L", "--list-gpus") for a in args):
            for g in selected:
                self.write(f"GPU {g['index']}: {g['name']} (UUID: {g['uuid']})\n")
            return

        query_gpu: str | None = None
        query_apps: str | None = None
        fmt_opts: set[str] = set()
        for idx, a in enumerate(args):
            if a.startswith("--query-gpu="):
                query_gpu = a.split("=", 1)[1]
            elif a == "--query-gpu" and idx + 1 < len(args):
                query_gpu = args[idx + 1]
            elif a.startswith("--query-compute-apps="):
                query_apps = a.split("=", 1)[1]
            elif a == "--query-compute-apps" and idx + 1 < len(args):
                query_apps = args[idx + 1]
            elif a.startswith("--format="):
                fmt_opts = {
                    x.strip().lower() for x in a.split("=", 1)[1].split(",")
                }
            elif a == "--format" and idx + 1 < len(args):
                fmt_opts = {x.strip().lower() for x in args[idx + 1].split(",")}

        if query_gpu is not None:
            fields = [f.strip() for f in query_gpu.split(",") if f.strip()]
            noheader = "noheader" in fmt_opts
            nounits = "nounits" in fmt_opts
            if not noheader:
                self.write(", ".join(fields) + "\n")
            for g in selected:
                vals = [_query_field(g, f, nounits) for f in fields]
                self.write(", ".join(vals) + "\n")
            return

        if query_apps is not None:
            fields = [f.strip() for f in query_apps.split(",") if f.strip()]
            bad = next((f for f in fields if f.lower() not in _APP_FIELDS), None)
            if bad is not None or not fields:
                self.write(f'Field "{bad or query_apps}" is not a valid field to query.\n\n')
                self.exit_code = 2
                return
            if "csv" not in fmt_opts:
                self.write('"--format=" switch is missing. Please try again.\n\n')
                self.exit_code = 2
                return
            nounits = "nounits" in fmt_opts
            if "noheader" not in fmt_opts:
                self.write(", ".join(_APP_FIELDS[f.lower()][0] for f in fields) + "\n")
            by_index = {g["index"]: g for g in selected}
            for proc in _gpu_processes(set(by_index), sim_jobs):
                g = by_index[proc[0]]
                self.write(", ".join(_APP_FIELDS[f.lower()][1](g, proc, nounits) for f in fields) + "\n")
            return

        if any(a in ("-q", "--query") for a in args):
            self.write(_render_query_detail(selected))
            return

        self.write(_render_table(selected, sim_jobs))


commands["/usr/bin/nvidia-smi"] = Command_nvidia_smi
commands["nvidia-smi"] = Command_nvidia_smi
