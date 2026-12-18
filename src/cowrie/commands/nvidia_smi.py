from __future__ import annotations

import datetime
import random
from typing import Any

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
        "driver_version": (DRIVER_VERSION, DRIVER_VERSION),
        "vbios_version": (VBIOS_VERSION, VBIOS_VERSION),
        "count": (str(len(GPUS)), str(len(GPUS))),
        "temperature.gpu": (f"{gpu['temp']}", f"{gpu['temp']}"),
        "utilization.gpu": (f"{gpu['util_gpu']} %", f"{gpu['util_gpu']}"),
        "utilization.memory": (f"{gpu['util_mem']} %", f"{gpu['util_mem']}"),
        "memory.total": (f"{gpu['mem_total']} MiB", f"{gpu['mem_total']}"),
        "memory.used": (f"{gpu['mem_used']} MiB", f"{gpu['mem_used']}"),
        "memory.free": (f"{mem_free} MiB", f"{mem_free}"),
        "power.draw": (f"{gpu['power_draw']:.2f} W", f"{gpu['power_draw']:.2f}"),
        "power.limit": (f"{gpu['power_limit']:.2f} W", f"{gpu['power_limit']:.2f}"),
        "pstate": (gpu["pstate"], gpu["pstate"]),
        "compute_cap": ("9.0", "9.0"),
        "persistence_mode": ("Enabled", "Enabled"),
        "ecc.mode.current": ("Enabled", "Enabled"),
    }
    if f in mapping:
        return mapping[f][1 if nounits else 0]
    return "[N/A]"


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
        f"| NVIDIA-SMI {DRIVER_VERSION:<14} Driver Version: {DRIVER_VERSION:<14} CUDA Version: {CUDA_VERSION:<16} |",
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
    procs = [p for p in GPU_PROCESSES if p[0] in selected_ids]
    for job in sim_jobs or []:
        for gidx in job.get("gpus") or ():
            if gidx in selected_ids:
                procs.append((gidx, int(job["pid"]), "C", str(job["path"])[:38], 62480))
    if procs:
        for gpu_idx, pid, ptype, pname, pmem in procs:
            lines.append(
                f"|  {gpu_idx:>3}   N/A  N/A     {pid:>5}    {ptype:<3}   {pname:<38}      {pmem:>5}MiB |"
            )
    else:
        lines.append(
            "|  No running processes found                                                             |"
        )
    lines.append("+" + "-" * 89 + "+")
    return "\n".join(lines) + "\n"


def _render_topo() -> str:
    cols = [f"GPU{i}" for i in range(8)] + [f"NIC{i}" for i in range(8)]
    header = "\t" + "\t".join(cols) + "\tCPU Affinity\tNUMA Affinity"
    rows = [header]
    for i in range(8):
        cells = []
        for j in range(8):
            cells.append(" X " if i == j else "NV18")
        for n in range(8):
            if n == i:
                cells.append("PIX")
            elif (i < 4 and n < 4) or (i >= 4 and n >= 4):
                cells.append("NODE")
            else:
                cells.append("SYS")
        cpu_aff = "0-55,112-167" if i < 4 else "56-111,168-223"
        numa = "0" if i < 4 else "1"
        rows.append(f"GPU{i}\t" + "\t".join(cells) + f"\t{cpu_aff}\t{numa}")
    rows.append("")
    rows.append(
        "Legend:\n"
        "  X    = Self\n"
        "  PIX  = Connection traversing at most a single PCIe bridge\n"
        "  NODE = Connection traversing PCIe as well as the interconnect between PCIe Host Bridges within a NUMA node\n"
        "  SYS  = Connection traversing PCIe as well as the SMP interconnect between NUMA nodes\n"
        "  NV18 = Connection traversing a bonded set of 18 NVLinks (900 GB/s bidirectional)"
    )
    return "\n".join(rows) + "\n"


def _render_query_detail(selected: list[dict[str, Any]]) -> str:
    now = datetime.datetime.now(datetime.timezone.utc).strftime(
        "%a %b %d %H:%M:%S %Y"
    )
    lines = [
        f"==============NVSMI LOG==============",
        f"Timestamp                                 : {now}",
        f"Driver Version                            : {DRIVER_VERSION}",
        f"CUDA Version                              : {CUDA_VERSION}",
        f"Attached GPUs                             : {len(GPUS)}",
    ]
    for g in selected:
        mem_free = g["mem_total"] - g["mem_used"]
        lines.extend(
            [
                f"GPU {g['bus_id']}",
                f"    Product Name                          : {g['name']}",
                "    Product Brand                         : NVIDIA",
                "    Product Architecture                  : Hopper",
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
                "        Max Power Limit                   : 700.00 W",
            ]
        )
    return "\n".join(lines) + "\n"


def _base_gpus() -> list[dict[str, Any]]:
    from cowrie.core.node_profile import node_gpu_devices

    profile_devs = node_gpu_devices()
    if not profile_devs:
        return GPUS
    out: list[dict[str, Any]] = []
    for d in profile_devs:
        idx = int(d.get("index", len(out)))
        mem_total = int(d.get("memory_mib", 81920))
        tdp = float(d.get("tdp_watts", 700))
        busy = idx < max(1, len(profile_devs) // 2)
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
                "mem_used": int(mem_total * 0.88) if busy else 4,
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
    out: list[dict[str, Any]] = []
    for base in _base_gpus():
        g = dict(base)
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
        from cowrie.core.node_profile import node_gpu_enabled

        if not node_gpu_enabled():
            self.errorWrite("bash: nvidia-smi: command not found\n")
            self.exit_code = 127
            return
        args = list(self.args)
        from cowrie.shell import jobs as jobmod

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
                "NVIDIA System Management Interface -- v" + DRIVER_VERSION + "\n"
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
                f"NVIDIA-SMI version  : {DRIVER_VERSION}\n"
                f"NVML version        : {DRIVER_VERSION}\n"
                f"DRIVER version      : {DRIVER_VERSION}\n"
                f"CUDA Version        : {CUDA_VERSION}\n"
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
        fmt_opts: set[str] = set()
        for idx, a in enumerate(args):
            if a.startswith("--query-gpu="):
                query_gpu = a.split("=", 1)[1]
            elif a == "--query-gpu" and idx + 1 < len(args):
                query_gpu = args[idx + 1]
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

        if any(a in ("-q", "--query") for a in args):
            self.write(_render_query_detail(selected))
            return

        self.write(_render_table(selected, sim_jobs))


commands["/usr/bin/nvidia-smi"] = Command_nvidia_smi
commands["nvidia-smi"] = Command_nvidia_smi
