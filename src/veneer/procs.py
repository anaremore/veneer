"""Procedural ``cmdoutput.json`` (the host's ``ps`` table) from a resolved profile.

Nothing here is static: PIDs follow the persona's CPU count (kernel threads come
first), daemon start times derive from ``boot_offset``, CPU time grows with each
process's lifetime, and only processes of enabled services / present hardware
are listed.
"""

from __future__ import annotations

import hashlib
import time
from datetime import UTC, datetime, tzinfo
from typing import Any

from veneer.entropy import home_dir
from veneer.entropy import rng_for as _rng_for


def _tz(name: str) -> tzinfo:
    try:
        from zoneinfo import ZoneInfo

        return ZoneInfo(name)
    except (ImportError, KeyError, ValueError, OSError):
        return UTC


def ps_start(ts: float, now: float, tz: tzinfo = UTC) -> str:
    """procps START column: HH:MM today, MmmDD this year, else the year."""
    when = datetime.fromtimestamp(ts, tz)
    if now - ts < 86400:
        return when.strftime("%H:%M")
    if datetime.fromtimestamp(now, tz).year == when.year:
        return when.strftime("%b%d")
    return when.strftime("%Y")


def ps_time(seconds: float) -> str:
    """BSD-style cumulative CPU time (MMM:SS) as ``ps aux`` prints it."""
    seconds = max(0, int(seconds))
    return f"{seconds // 60}:{seconds % 60:02d}"


def os_family(profile: dict[str, Any]) -> str:
    os_id = profile["os"]["id"]
    return "rhel" if os_id in ("rocky", "rhel", "almalinux", "centos") else os_id


def is_dgx(profile: dict[str, Any]) -> bool:
    return "DGX" in str(profile["hardware"].get("platform_name", "")).upper()


def has_nvswitch(profile: dict[str, Any]) -> bool:
    gpu = profile["hardware"]["gpu"]
    model = str(gpu.get("model", "")).upper()
    return bool(gpu["enabled"]) and int(gpu["count"]) >= 8 and any(
        m in model for m in ("H100", "H200", "A100")
    )


def docker_installed(profile: dict[str, Any]) -> bool:
    """Mirrors cowrie.commands.hwprofile.docker_installed (GPU hosts ship docker)."""
    return bool(profile["hardware"]["gpu"]["enabled"]) or bool(
        profile["services"]["docker"]["enabled"]
    )


def persistenced_user(profile: dict[str, Any]) -> str:
    return "nvpd" if is_dgx(profile) else "nvidia-persistenced"


def python_bin(profile: dict[str, Any]) -> str:
    rng = _rng_for(profile["seed"], "python-bin")
    home = home_dir(profile["identity"]["admin_user"])
    return rng.choice(
        ("/opt/conda/bin/python3", "/usr/bin/python3", f"{home}/.venv/bin/python3",
         f"{home}/miniconda3/envs/serve/bin/python", "/opt/venv/bin/python3")
    )


def build_process_table(profile: dict[str, Any], now: float | None = None) -> list[dict[str, Any]]:
    """Return the persona's long-running processes in cmdoutput.json row format."""
    now = time.time() if now is None else now
    rng = _rng_for(profile["seed"], "procs")
    tz = _tz(profile["identity"].get("timezone", "UTC"))
    hw = profile["hardware"]
    svc = profile["services"]
    gpu = hw["gpu"]
    fam = os_family(profile)
    admin = profile["identity"]["admin_user"]
    ram_kb = int(hw["ram_gb"]) * 1024 * 1024
    nproc = int(hw["cpu"]["total_vcpus"])
    boot = now - int(profile["os"]["boot_offset"])

    rows: list[dict[str, Any]] = []
    # Kernel threads (added by the shell's ps) occupy the low PIDs.
    pid = nproc * 6 + nproc // 3 + 90 + rng.randint(5, 120)

    def add(user: str, cmd: str, stat_: str, vsz: int, rss: int, cpu: float,
            started: float, fixed_pid: int | None = None, tty: str = "?") -> int:
        nonlocal pid
        if fixed_pid is None:
            pid += rng.randint(1, 37)
            this = pid
        else:
            this = fixed_pid
        vsz_j = int(vsz * rng.uniform(0.9, 1.12))
        rss_j = int(min(rss * rng.uniform(0.85, 1.15), vsz_j or rss))
        elapsed = max(1.0, now - started)
        cpu_j = round(cpu * rng.uniform(0.7, 1.3), 1) if cpu else 0.0
        rows.append(
            {
                "USER": user,
                "PID": this,
                "CPU": cpu_j,
                "MEM": round(100.0 * rss_j / ram_kb, 1) if ram_kb else 0.0,
                "VSZ": vsz_j,
                "RSS": rss_j,
                "TTY": tty,
                "STAT": stat_,
                "START": ps_start(started, now, tz),
                "TIME": ps_time(elapsed * cpu_j / 100.0 + rng.uniform(0, 40)),
                "COMMAND": cmd,
            }
        )
        return this

    def at_boot(lo: float = 2.0, hi: float = 40.0) -> float:
        return boot + rng.uniform(lo, hi)

    add("root", "/sbin/init" if fam != "rhel" else "/usr/lib/systemd/systemd --switched-root "
        "--system --deserialize 31", "Ss", 168000, 13000, 0.0, boot + 0.5, fixed_pid=1)
    add("root", "[kthreadd]", "S", 0, 0, 0.0, boot + 0.5, fixed_pid=2)

    systemd_dir = "/usr/lib/systemd" if fam == "rhel" else "/lib/systemd"
    add("root", f"{systemd_dir}/systemd-journald", "S<s", 90000, 40000, 0.0, at_boot(3, 6))
    add("root", f"{systemd_dir}/systemd-udevd", "Ss", 30000, 7500, 0.0, at_boot(4, 8))
    if fam == "ubuntu":
        add("root", "/sbin/multipathd -d -s", "SLsl", 290000, 27000, 0.0, at_boot(6, 10))
        add("systemd+", "/lib/systemd/systemd-networkd", "Ss", 16500, 8000, 0.0, at_boot(8, 12))
        add("systemd+", "/lib/systemd/systemd-resolved", "Ss", 25500, 13000, 0.0, at_boot(8, 12))
    if fam in ("ubuntu", "debian"):
        add("systemd+", "/lib/systemd/systemd-timesyncd", "Ssl", 89000, 6500, 0.0, at_boot(8, 13))
    else:
        add("chrony", "/usr/sbin/chronyd -F 2", "S", 84000, 3500, 0.0, at_boot(8, 13))
        add("root", "/sbin/auditd", "S<sl", 52000, 4500, 0.0, at_boot(7, 11))
    add("message+" if fam != "rhel" else "dbus",
        "@dbus-daemon --system --address=systemd: --nofork --nopidfile --systemd-activation "
        "--syslog-only", "Ss", 9800, 5600, 0.0, at_boot(12, 16))
    if fam == "ubuntu":
        add("root", "/usr/sbin/irqbalance --foreground", "Ss", 82000, 4200, 0.1, at_boot(12, 16))
        add("root", "/usr/bin/python3 /usr/bin/networkd-dispatcher --run-startup-triggers", "Ss",
            33000, 19500, 0.0, at_boot(12, 16))
        add("root", "/usr/lib/snapd/snapd", "Ssl", 1500000, 32000, 0.0, at_boot(12, 17))
    if fam != "debian":
        add("syslog" if fam == "ubuntu" else "root", "/usr/sbin/rsyslogd -n -iNONE", "Ssl",
            222000, 6000, 0.0, at_boot(12, 17))
    if fam == "rhel":
        add("root", "/usr/sbin/NetworkManager --no-daemon", "Ssl", 260000, 18000, 0.0, at_boot(12, 17))
        add("root", "/usr/bin/python3 -s /usr/sbin/firewalld --nofork --nopid", "Ssl", 42000, 43000,
            0.0, at_boot(12, 17))
        add("root", "/usr/bin/python3 -Es /usr/sbin/tuned -l -P", "Ssl", 340000, 31000, 0.0, at_boot(14, 19))
    add("root", f"{systemd_dir}/systemd-logind", "Ss", 18000, 7800, 0.0, at_boot(13, 18))
    if fam != "debian":
        add("polkitd" if fam == "rhel" else "root",
            "/usr/lib/polkit-1/polkitd --no-debug" if fam == "rhel" else "/usr/libexec/polkitd --no-debug",
            "Ssl", 235000, 8500, 0.0, at_boot(13, 18))
    add("root", "/usr/sbin/cron -f -P" if fam != "rhel" else "/usr/sbin/crond -n", "Ss", 7200, 2800,
        0.0, at_boot(14, 19))
    if svc["ssh"]["enabled"]:
        add("root", "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", "Ss", 15400, 9200, 0.0,
            at_boot(15, 21))
    add("root", "/sbin/agetty -o -p -- \\u --noclear tty1 linux" if fam != "rhel"
        else "/sbin/agetty -o -p -- \\u --noclear - linux", "Ss+", 6200, 1100, 0.0, at_boot(15, 21),
        tty="tty1")
    if fam == "ubuntu":
        add("root", "/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown "
            "--wait-for-signal", "Ssl", 110000, 21000, 0.0, at_boot(16, 22))

    if gpu["enabled"]:
        user = persistenced_user(profile)
        add(user, f"/usr/bin/nvidia-persistenced --user {user}", "Ss", 19500, 5800, 0.0, at_boot(18, 30))
        if has_nvswitch(profile):
            add("root", "/usr/bin/nv-fabricmanager -c /usr/share/nvidia/nvswitch/fabricmanager.cfg",
                "Ssl", 1480000, 98000, 0.3, at_boot(20, 34))
        if svc["dcgm"]["enabled"]:
            add("root", "/usr/bin/nv-hostengine -n --service-account nvidia-dcgm", "Ssl", 884000,
                61000, 0.4, at_boot(22, 36))

    vllm = svc["vllm"]
    in_docker = docker_installed(profile) and vllm["enabled"] and rng.random() < 0.6
    if docker_installed(profile):
        add("root", "/usr/bin/containerd", "Ssl", 2400000, 52000, 0.2, at_boot(20, 35))
        # A daemon that answers on :2375 was started with a TCP listener.
        tcp = " -H tcp://0.0.0.0:2375" if 2375 in (svc.get("beacon_ports") or ()) else ""
        add("root", f"/usr/bin/dockerd -H fd://{tcp} --containerd=/run/containerd/containerd.sock", "Ssl",
            2800000, 98000, 0.1, at_boot(22, 38))
    if svc["dcgm"]["enabled"] and gpu["enabled"]:
        add("root", "/usr/bin/dcgm-exporter -f /etc/dcgm-exporter/dcp-metrics-included.csv", "Ssl",
            1250000, 42000, 0.5, at_boot(25, 45))

    # User-started services: later than boot, at least a day before now.
    def later() -> float:
        span = max(3600.0, (now - 86400) - (boot + 3600))
        return boot + 3600 + rng.uniform(0, span)

    if vllm["enabled"]:
        started = later()
        tp = int(vllm.get("tensor_parallel_size", 1))
        args = (
            f"-m vllm.entrypoints.openai.api_server --model {vllm['model_path']} "
            f"--served-model-name {vllm['primary_model']} --tensor-parallel-size {tp} "
            f"--max-model-len {vllm.get('max_model_len', 32768)} "
            f"--gpu-memory-utilization {vllm.get('gpu_memory_utilization', 0.9)} "
            f"--host 0.0.0.0 --port {vllm['port']}"
        )
        if in_docker:
            seed = str(profile.get("seed", "0"))
            cid = hashlib.sha256(f"veneer:{seed}:container:vllm".encode()).hexdigest()
            add("root", f"/usr/bin/containerd-shim-runc-v2 -namespace moby -id {cid} "
                "-address /run/containerd/containerd.sock", "Sl", 720000, 12500, 0.0, started - 2)
            user, py = "root", "python3"
        else:
            user, py = admin, python_bin(profile)
        add(user, f"{py} {args}", "Sl", 40000000, 6000000, 180.0, started)
        for i in range(1, tp):
            add(user, f"VLLM::Worker_TP{i}", "Sl", 30000000, 4800000, 95.0, started + 20)

    if svc["ray"]["enabled"]:
        started = later()
        py = python_bin(profile)
        site = py.rsplit("/bin/", 1)[0] + "/lib/python3.10/site-packages"
        stamp = datetime.fromtimestamp(started, tz).strftime("%Y-%m-%d_%H-%M-%S")
        session = f"/tmp/ray/session_{stamp}_{rng.randint(100000, 999999)}_{pid + 1}"
        add(admin, f"{site}/ray/core/src/ray/gcs/gcs_server --log_dir={session}/logs "
            f"--config_list=eyJvYmplY3Rfc3BpbGxpbmdfY29uZmlnIjogIiJ9 --gcs_server_port=6379 "
            f"--metrics-agent-port={rng.randint(50000, 65000)} --node-ip-address="
            f"{profile['identity']['internal_ip']} --session-name={session.rsplit('/', 1)[-1]}",
            "Sl", 2100000, 120000, 1.2, started)
        add(admin, f"{py} -u {site}/ray/dashboard/dashboard.py --host=0.0.0.0 "
            f"--port={svc['ray']['port']} --port-retries=0 --temp-dir=/tmp/ray "
            f"--log-dir={session}/logs --session-dir={session} --gcs-address="
            f"{profile['identity']['internal_ip']}:6379", "Sl", 3100000, 210000, 0.8, started + 3)
        add(admin, f"{site}/ray/core/src/ray/raylet/raylet --raylet_socket_name={session}/sockets/raylet "
            f"--store_socket_name={session}/sockets/plasma_store --node_ip_address="
            f"{profile['identity']['internal_ip']} --num_prestart_python_workers={min(nproc, 64)}",
            "Sl", 5500000, 260000, 1.5, started + 4)

    if svc["jupyter"]["enabled"]:
        started = later()
        py = python_bin(profile)
        add(admin, f"{py} {py.rsplit('/', 1)[0]}/jupyter-lab --no-browser --ip=0.0.0.0 "
            f"--port={svc['jupyter']['port']}", "Ssl", 920000, 140000, 0.3, started)

    if svc["ollama"]["enabled"]:
        started = later()
        add("ollama", "/usr/local/bin/ollama serve", "Ssl", 6400000, 620000, 0.4, at_boot(25, 60))
        if gpu["enabled"] and rng.random() < 0.6:
            blob = "".join(rng.choice("0123456789abcdef") for _ in range(64))
            layers = rng.choice((33, 41, 49, 65, 81))
            add("ollama", f"/tmp/ollama{rng.randint(10**8, 10**9)}/runners/cuda_v12/ollama_llama_server "
                f"--model /usr/share/ollama/.ollama/models/blobs/sha256-{blob} --ctx-size 8192 "
                f"--batch-size 512 --n-gpu-layers {layers} --threads {max(1, nproc // 2)} "
                f"--parallel 4 --port {rng.randint(33000, 45000)}", "Sl", 28000000, 1900000, 3.5,
                max(started, now - rng.uniform(600, 4 * 3600)))

    if svc["mcp"]["enabled"]:
        started = later()
        add(admin, rng.choice(("node /opt/mcp-server/dist/index.js --transport sse",
                               f"{python_bin(profile)} -m uvicorn mcp_gateway:app --host 0.0.0.0 "
                               f"--port {svc['mcp']['port']}")),
            "Ssl", 1100000, 85000, 0.2, started)

    if rng.random() < 0.55:
        name = rng.choice(("main", "work", "0", "train", "serve", "ops", admin))
        add(admin, f"tmux new -s {name}", "Ss", 12000, 4500, 0.0, later())

    rows.sort(key=lambda r: r["PID"])
    return rows


def render_cmdoutput(profile: dict[str, Any], now: float | None = None) -> dict[str, Any]:
    return {"command": {"ps": build_process_table(profile, now)}}
