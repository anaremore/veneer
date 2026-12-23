# SPDX-License-Identifier: BSD-3-Clause

"""Parallel, stateful fleet health & threat-intel digest for Veneer honeypot nodes.

Queries all configured sensors in parallel over SSH, tracks a per-sensor
timestamp watermark, per-log ``(inode, byte offset)`` watermarks (so a run never re-parses a
log from byte 0; a rotated or truncated log restarts cleanly) and seen-SHA256 set in
``var/fleet_digest_state.json``
(gitignored), separates Tier-1 high-signal findings from background bot noise,
accumulates sanitized 14-day stats, and optionally posts formatted embeds to a
Discord webhook.

Setup:
  1. Create ``var/fleet_nodes.json`` (gitignored) with your sensors:
     {
       "ssh_key": "~/.ssh/your_key",
       "ssh_user": "root",
       "ssh_port": 22,
       "log_dir": "/opt/veneer/data/ssh/log",
       "beacon_log_dir": "/opt/veneer/data/beacon/log",
       "services": ["veneer-ssh", "veneer-beacon", "veneer-elf-emu"],
       "skip_ips": ["127.0.0.1", "YOUR_HOME_IP"],
       "noise_ips": [],
       "noise_creds": ["contec/contec"],
       "nodes": [
         {"name": "SENSOR-1", "ssh_host": "192.0.2.10", "public_ips": ["192.0.2.10"]}
       ]
     }
     Per-node "log_dir", "beacon_log_dir", "services", "ssh_user" and "ssh_port" override
     the globals. A pre-0.2.0 "log_dir" (/opt/veneer/data/log) is mapped to the split
     ssh/log + beacon/log layout automatically.
  2. Environment overrides (all optional):
     VENEER_FLEET_NODES       path to the nodes JSON   (default: var/fleet_nodes.json)
     VENEER_FLEET_STATE       path to the state JSON   (default: var/fleet_digest_state.json)
     VENEER_LOG_DIR           sensor log dir for --local and default remote log_dir
                              (default: /opt/veneer/data/log)
     VENEER_SERVICES          comma-separated systemd units to health-check
     VENEER_DIGEST_TIMEOUT    per-node SSH query timeout in seconds (default: 45)
     VENEER_DIGEST_BEACON_MAX_BYTES
                              newest bytes of each beacon.jsonl* parsed (default: 64 MiB;
                              rotated beacon.jsonl.N[.gz] untouched since --since are skipped)
     VENEER_DISCORD_WEBHOOK   Discord webhook URL (never commit it)
  3. Run:
     python scripts/fleet_digest.py                # since last watermark
     python scripts/fleet_digest.py --since 24h    # last 24 hours
     python scripts/fleet_digest.py --report       # cumulative sanitized stats
     python scripts/fleet_digest.py --discord      # post digest to Discord
     python scripts/fleet_digest.py --discord --alerts-only
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import io
import json
import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_NODES_FILE = Path(
    os.environ.get("VENEER_FLEET_NODES", "") or ROOT / "var" / "fleet_nodes.json"
)
DEFAULT_STATE_FILE = Path(
    os.environ.get("VENEER_FLEET_STATE", "") or ROOT / "var" / "fleet_digest_state.json"
)
DEFAULT_WEBHOOK_FILE = ROOT / "var" / "discord_webhook.txt"
DEFAULT_LOG_DIR = os.environ.get("VENEER_LOG_DIR", "").strip() or "/opt/veneer/data/log"


def _env_int(name: str, default: int, minimum: int) -> int:
    try:
        return max(int(os.environ.get(name, "").strip() or default), minimum)
    except ValueError:
        return default


# Per-node SSH query timeout (seconds); large sensors need more than the old 25s.
DIGEST_TIMEOUT = _env_int("VENEER_DIGEST_TIMEOUT", 45, 5)
# Newest bytes of each beacon.jsonl(.N) parsed per run (huge logs are tail-read).
BEACON_MAX_BYTES = _env_int("VENEER_DIGEST_BEACON_MAX_BYTES", 64 * 1024 * 1024, 1024 * 1024)
DEFAULT_SERVICES = [
    s.strip()
    for s in os.environ.get("VENEER_SERVICES", "veneer-ssh,veneer-beacon,veneer-elf-emu").split(",")
    if s.strip()
]

# Remote Python snippet piped over SSH (zero temp files on the VPS). _remote_script()
# prepends the PAYLOAD assignment, so nothing variable-length goes on a command line.
_REMOTE_PY = r'''
import collections, datetime, glob, gzip, json, os, re, subprocess

cfg = json.loads(PAYLOAD)
SINCE = cfg["since"]
SKIP_IPS = set(cfg["skip_ips"])
KNOWN_SHAS = set(cfg["known_shas"])
LOG_DIR = cfg["log_dir"].rstrip("/")
BEACON_LOG_DIR = (cfg.get("beacon_log_dir") or "").rstrip("/")
# Veneer >= 0.2.0 splits logs per role: <data>/ssh/log/cowrie.json and
# <data>/beacon/log/beacon.jsonl. Accept the old <data>/log, <data> itself, or a
# role dir, so a digest configured before the split keeps reading live logs.
_base = LOG_DIR
for _suffix in ("/ssh/log", "/log"):
    if _base.endswith(_suffix):
        _base = _base[: -len(_suffix)]
        break
if os.path.isdir(_base + "/ssh/log") and (
    LOG_DIR == _base + "/ssh/log" or not os.path.isfile(LOG_DIR + "/cowrie.json")
):
    LOG_DIR = _base + "/ssh/log"
    BEACON_LOG_DIR = BEACON_LOG_DIR or _base + "/beacon/log"
BEACON_LOG_DIR = BEACON_LOG_DIR or LOG_DIR
SERVICES = list(cfg["services"])
NOISE_IPS = set(cfg.get("noise_ips") or [])
NOISE_CREDS = set(cfg.get("noise_creds") or [])
# Only the newest BEACON_MAX_BYTES of a (huge) beacon log are parsed per file.
BEACON_MAX_BYTES = max(int(cfg.get("beacon_max_bytes") or 64 * 1024 * 1024), 1024 * 1024)
# Per-file (inode, byte offset) watermarks from the last run: resume there instead of
# re-parsing whole logs. A changed inode (rotation) or a shrunk file restarts at byte 0.
USE_OFFSETS = bool(cfg.get("use_offsets"))
OFFSETS_IN = {str(k): v for k, v in (cfg.get("offsets") or {}).items()
              if isinstance(v, list) and len(v) == 2 and all(isinstance(x, int) for x in v)}
_BY_INODE = {v[0]: v[1] for v in OFFSETS_IN.values() if v[0]}
OFFSETS_OUT = {fp: v for fp, v in OFFSETS_IN.items() if os.path.isfile(fp)}
_DEFERRED = {}

def _resume_offset(fp, st):
    prev = OFFSETS_IN.get(fp)
    if prev and prev[0] == st.st_ino:
        off = prev[1]
    elif st.st_ino and st.st_ino in _BY_INODE:  # same file, renamed by log rotation
        off = _BY_INODE[st.st_ino]
    else:
        return 0
    return off if 0 <= off <= st.st_size else 0

def tracked_lines(fp, max_bytes=0):
    """``(line_start, text)`` for each complete line of ``fp`` past its watermark.

    The new watermark is the end of the last complete line, or the start of the first line
    passed to ``defer()`` (an event past CUTOFF, left for the next run).
    """
    try:
        fb = open(fp, "rb")
    except OSError:
        return
    with fb:
        st = os.fstat(fb.fileno())
        start = _resume_offset(fp, st) if USE_OFFSETS else 0
        if max_bytes and st.st_size - start > max_bytes:
            fb.seek(st.st_size - max_bytes)
            fb.readline()
            start = fb.tell()
        fb.seek(start)
        pos = start
        for raw in fb:
            if not raw.endswith(b"\n"):
                break  # a line still being written: picked up next run
            yield pos, raw.decode("utf-8", "replace")
            pos += len(raw)
        held = _DEFERRED.pop(fp, None)
        OFFSETS_OUT[fp] = [st.st_ino, pos if held is None else min(held, pos)]

def defer(fp, line_start):
    if fp not in _DEFERRED or line_start < _DEFERRED[fp]:
        _DEFERRED[fp] = line_start

# Fixed before any log is read and used as the next watermark for both logs. Events past
# it are left for the next run, so one log can never advance the watermark past events
# the other has not been read for. The 2s margin covers lines still being written.
UTC = datetime.timezone.utc
CUTOFF = (datetime.datetime.now(UTC) - datetime.timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

def utc_ts(ts):
    """Rewrite a non-UTC offset (cowrie without TZ=UTC) so string comparison is valid."""
    m = re.search(r"([+-]\d\d):?(\d\d)$", ts)
    if not m or m.group(1)[1:] + m.group(2) == "0000":
        return ts
    try:
        dt = datetime.datetime.strptime(ts[:m.start()][:26], "%Y-%m-%dT%H:%M:%S.%f")
    except ValueError:
        return ts
    off = datetime.timedelta(hours=int(m.group(1)[1:]), minutes=int(m.group(2)))
    dt = dt + off if m.group(1)[0] == "-" else dt - off
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

def run_out(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=6).stdout.strip()
    except Exception:
        return ""

svcs = {s: run_out(["systemctl", "is-active", s]) for s in SERVICES}
mem_line = run_out(["bash", "-c", "free -m | awk '/Mem:/ {print $2, $3, $7}'"]).split()
disk_line = run_out(["bash", "-c", "df -h / | awk 'NR==2 {print $4, $5}'"]).split()
j_errs = "0"
if SERVICES:
    j_errs = run_out(
        ["journalctl"] + [a for s in SERVICES for a in ("-u", s)]
        + ["--since", "2 hours ago", "--no-pager", "-o", "cat"]
    )
    j_errs = str(len(re.findall(
        r"AttributeError|NameError|TypeError|KeyError|SyntaxError|ImportError", j_errs
    )))

# Collect SSH honeypot logs covering SINCE date..today
cfiles = sorted(glob.glob(LOG_DIR + "/cowrie.json.*")) + [LOG_DIR + "/cowrie.json"]
since_day = SINCE[:10]
cfiles = [f for f in cfiles if os.path.exists(f) and (f.endswith("cowrie.json") or f[-10:] >= since_day)]

logins_total = 0
failed_total = 0
unique_ssh_ips = set()
noise = collections.Counter()
cmds_by_ip = collections.defaultdict(list)
new_files = []
all_files = []
elf_emus = []

BOT_SESSION_RE = re.compile(
    r"check_[0-9a-f]{32}|_filter_|/sys/class/dmi/id/sys_vendor|chattr -ia \.ssh|"
    r"AAAAB3NzaC1yc2EAAAABJQAAAQEArDp4|dota3\.tar\.gz|locate D877F783D5D3EF8Cs|"
    r"/ip cloud print|command -v uname >/dev/null"
)

for cf in cfiles:
    for line_start, line in tracked_lines(cf):
        if not line.strip():
            continue
        try:
            e = json.loads(line)
        except Exception:
            continue
        ts = utc_ts(e.get("timestamp", ""))
        if ts > CUTOFF:
            defer(cf, line_start)
            continue
        if ts <= SINCE:
            continue
        ip = e.get("src_ip", "")
        if ip in SKIP_IPS:
            continue
        eid = e.get("eventid", "")
        if eid == "cowrie.login.failed":
            failed_total += 1
        elif eid == "cowrie.login.success":
            logins_total += 1
            unique_ssh_ips.add(ip)
            cred = f"{e.get('username', '')}/{e.get('password', '')}"
            if ip in NOISE_IPS:
                noise[ip] += 1
            elif cred in NOISE_CREDS:
                noise[cred] += 1
        elif eid == "cowrie.command.input":
            unique_ssh_ips.add(ip)
            cmd = e.get("input", "")
            if ip in NOISE_IPS:
                continue
            cmds_by_ip[ip].append((ts[:19], cmd[:200]))
        elif eid in ("cowrie.session.file_download", "cowrie.session.file_upload"):
            sha = e.get("shasum", "")
            rec = {"ts": ts[:19], "ip": ip, "event": eid.rsplit(".", 1)[-1], "name": e.get("filename") or e.get("url") or "", "sha": sha[:16]}
            all_files.append(rec)
            if sha and sha[:16] not in KNOWN_SHAS:
                new_files.append(rec)
        elif eid == "cowrie.elf.emulated":
            elf_emus.append({
                "ts": ts[:19], "ip": ip, "arch": e.get("arch"), "status": e.get("status"),
                "rc": e.get("exit_code"), "stdout_len": e.get("stdout_len"),
                "connects": e.get("connects") or [],
            })

# Classify SSH command IPs: whole-session bot template vs potential interactive human
ssh_humans = []
ssh_bots = collections.Counter()
for ip, clist in cmds_by_ip.items():
    joined = "\n".join(c for _, c in clist)
    if BOT_SESSION_RE.search(joined) or (len(clist) == 1 and re.match(r"^(/bin/\./)?uname\b|^echo OK$", clist[0][1])):
        ssh_bots[ip] += len(clist)
    else:
        ssh_humans.append({"ip": ip, "count": len(clist), "first": clist[0][0], "last": clist[-1][0], "samples": [c for _, c in clist[:6]]})

# AI/GPU Beacon
blog = BEACON_LOG_DIR + "/beacon.jsonl"
beacon_total = 0
beacon_by_svc = collections.Counter()
beacon_ips = set()
canary_hits = []
docker_loads = []
docker_escapes = []
ray_jobs = []
ws_sessions = collections.defaultdict(list)
cred_hunts = collections.Counter()
CRED_RE = re.compile(r"(\.gemini|\.antigravity|antigravity|gcloud|\.aws|\.ssh|\.kube|\.env|credentials|oauth|token|secret)", re.I)

def _since_epoch():
    try:
        dt = datetime.datetime.strptime(SINCE[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=UTC)
    except ValueError:
        return 0.0
    return dt.timestamp() - 86400  # a day of slack for clock/timezone skew

def beacon_lines(base):
    """Lines of beacon.jsonl plus rotations (beacon.jsonl.1, .2.gz, -20250101, ...).

    Files untouched since SINCE are skipped; plain files larger than
    BEACON_MAX_BYTES are read from their tail only (first partial line dropped).
    """
    since_epoch = _since_epoch()
    found = []
    for fp in glob.glob(glob.escape(base) + "*"):
        try:
            if os.path.isfile(fp) and os.path.getmtime(fp) >= since_epoch:
                found.append((os.path.getmtime(fp), fp))
        except OSError:
            continue
    for _mtime, fp in sorted(found):
        try:
            if fp.endswith(".gz"):
                with gzip.open(fp, "rt", errors="replace") as gz:
                    for line in gz:
                        yield fp, None, line
                continue
            for line_start, line in tracked_lines(fp, BEACON_MAX_BYTES):
                yield fp, line_start, line
        except (OSError, EOFError):
            continue

for bfp, line_start, line in beacon_lines(blog):
    if not line.strip():
        continue
    try:
        e = json.loads(line)
    except Exception:
        continue
    ts = e.get("timestamp", "") or e.get("ts", "")
    if ts > CUTOFF:
        if line_start is not None:
            defer(bfp, line_start)
        continue
    if ts <= SINCE:
        continue
    ip = e.get("src_ip", "") or e.get("ip", "")
    if ip in SKIP_IPS:
        continue
    if e.get("event") == "http_raw_request":
        continue
    beacon_total += 1
    beacon_ips.add(ip)
    svc = str(e.get("service") or e.get("port") or "unknown")
    beacon_by_svc[svc] += 1
    ev = e.get("event", "")
    path = str(e.get("path", ""))
    if e.get("canary_hit") or ev == "canary_hit":
        canary_hits.append({"ts": ts[:19], "ip": ip, "svc": svc, "path": path, "auth": e.get("auth_prefix", "")})
    if ev == "docker_image_load":
        docker_loads.append({"ts": ts[:19], "ip": ip, "size": e.get("size", 0), "sha": str(e.get("sha256", ""))[:16], "saved": e.get("saved_path", "")})
    if ev == "docker_post" and (e.get("docker_binds") or "/exec" in path):
        docker_escapes.append({"ts": ts[:19], "ip": ip, "path": path, "image": e.get("docker_image", ""), "cmd": str(e.get("docker_cmd") or "")[:140]})
    if ev == "ray_job_submit" or (svc == "ray_8265" and e.get("method") == "POST" and "/api/jobs" in path):
        ray_jobs.append({"ts": ts[:19], "ip": ip, "entrypoint": str(e.get("ray_entrypoint") or e.get("body_preview") or "")[:140]})
    if ev == "websocket_frame":
        ws_sessions[ip].append((ts[:19], path, str(e.get("frame", ""))[:180]))
    m = CRED_RE.search(path)
    if m:
        cred_hunts[m.group(1).lower()] += 1

print(json.dumps({
    "latest_ts": max(SINCE, CUTOFF),
    "offsets": OFFSETS_OUT,
    "health": {
        "services": svcs,
        "mem_total_mb": int(mem_line[0]) if len(mem_line) >= 3 else 0,
        "mem_avail_mb": int(mem_line[2]) if len(mem_line) >= 3 else 0,
        "disk_free": disk_line[0] if len(disk_line) >= 2 else "?",
        "disk_pct": disk_line[1] if len(disk_line) >= 2 else "?",
        "journal_errs": int(j_errs) if j_errs.isdigit() else 0,
    },
    "ssh": {
        "logins": logins_total,
        "failed": failed_total,
        "unique_ips": len(unique_ssh_ips),
        "noise": dict(noise),
        "bot_cmd_ips": len(ssh_bots),
        "humans": ssh_humans,
        "new_files": new_files,
        "total_files": len(all_files),
        "elf_emus": elf_emus,
    },
    "beacon": {
        "total": beacon_total,
        "unique_ips": len(beacon_ips),
        "by_svc": dict(beacon_by_svc),
        "canary_hits": canary_hits,
        "docker_loads": docker_loads,
        "docker_escapes": docker_escapes[:10],
        "ray_jobs": ray_jobs[:20],
        "ray_jobs_total": len(ray_jobs),
        "ws_sessions": {ip: {"count": len(v), "samples": v[:4]} for ip, v in ws_sessions.items()},
        "cred_hunts": dict(cred_hunts.most_common(8)),
    },
}))
'''


def _parse_since(spec: str, saved_since: str | None) -> str:
    now = datetime.datetime.now(datetime.UTC)
    if spec == "last":
        if saved_since:
            return saved_since
        return (now - datetime.timedelta(hours=6)).strftime("%Y-%m-%dT%H:%M:%S")
    if spec == "all":
        return "2020-01-01T00:00:00"
    m = re.fullmatch(r"(\d+)([mhd])", spec.strip().lower())
    if m:
        n, unit = int(m.group(1)), m.group(2)
        delta = {"m": datetime.timedelta(minutes=n), "h": datetime.timedelta(hours=n), "d": datetime.timedelta(days=n)}[unit]
        return (now - delta).strftime("%Y-%m-%dT%H:%M:%S")
    return spec


def _redact(text: str, redact_ips: set[str]) -> str:
    """Replace whole IPs / hostnames only (10.0.0.1 must not eat 10.0.0.12 or 110.0.0.1)."""
    for ip in sorted(redact_ips, key=len, reverse=True):
        if not ip or ip == "127.0.0.1":
            continue
        if re.fullmatch(r"[\d.]+", ip):
            pattern = rf"(?<![\d.]){re.escape(ip)}(?![\d])"
        else:
            pattern = rf"(?<![\w.-]){re.escape(ip)}(?![\w-])"
        text = re.sub(pattern, "[REDACTED]", text)
    return text


def _remote_payload(
    since: str,
    skip_ips: list[str],
    known_shas: list[str],
    opts: dict[str, Any],
    offsets: dict[str, list[int]] | None = None,
) -> str:
    """JSON handed to the sensor script; ``offsets`` (path -> [inode, byte offset]) resumes logs."""
    return json.dumps(
        {
            "offsets": dict(offsets or {}),
            "use_offsets": offsets is not None,
            "since": since,
            "skip_ips": skip_ips,
            "known_shas": known_shas,
            "log_dir": str(opts.get("log_dir") or DEFAULT_LOG_DIR),
            "beacon_log_dir": str(opts.get("beacon_log_dir") or ""),
            "services": list(opts.get("services") or DEFAULT_SERVICES),
            "noise_ips": list(opts.get("noise_ips") or []),
            "noise_creds": list(opts.get("noise_creds") or []),
            "beacon_max_bytes": int(opts.get("beacon_max_bytes") or BEACON_MAX_BYTES),
        }
    )


def _remote_script(payload: str) -> str:
    """Sensor script with its JSON payload embedded, to be fed to ``python3 -`` on stdin."""
    return f"PAYLOAD = {payload!r}\n{_REMOTE_PY}"


def _query_node(
    node: dict[str, Any],
    ssh_key: str,
    ssh_user: str,
    ssh_port: int,
    since: str,
    skip_ips: list[str],
    known_shas: list[str],
    opts: dict[str, Any],
    offsets: dict[str, list[int]] | None = None,
) -> tuple[str, dict[str, Any]]:
    name = node["name"]
    host = node["ssh_host"]
    payload = _remote_payload(since, skip_ips, known_shas, opts, offsets)
    cmd = [
        "ssh",
        "-i", os.path.expanduser(ssh_key),
        "-p", str(ssh_port),
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=10",
        f"{ssh_user}@{host}",
        "tr -d '\\r' | python3 -",
    ]
    try:
        proc = subprocess.run(
            cmd,
            input=_remote_script(payload),
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            timeout=DIGEST_TIMEOUT,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode != 0:
            return name, {"error": proc.stderr.strip() or f"ssh_rc={proc.returncode}"}
        return name, json.loads(proc.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return name, {"error": str(exc)}


def _query_local(
    name: str,
    since: str,
    skip_ips: list[str],
    known_shas: list[str],
    opts: dict[str, Any],
    offsets: dict[str, list[int]] | None = None,
) -> tuple[str, dict[str, Any]]:
    payload = _remote_payload(since, skip_ips, known_shas, opts, offsets)
    try:
        proc = subprocess.run(
            [sys.executable, "-"],
            input=_remote_script(payload),
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            timeout=25,
            check=False,
        )
        if proc.returncode != 0:
            return name, {"error": proc.stderr.strip() or f"local_rc={proc.returncode}"}
        return name, json.loads(proc.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return name, {"error": str(exc)}


def _has_activity(results: dict[str, dict[str, Any]]) -> bool:
    if _has_tier1(results):
        return True
    for data in results.values():
        if "error" in data:
            return True
        if data["ssh"]["logins"] > 0 or data["beacon"]["total"] > 0:
            return True
    return False


def _has_tier1(results: dict[str, dict[str, Any]]) -> bool:
    for data in results.values():
        if "error" in data:
            return True
        h = data["health"]
        if any(v != "active" for v in h["services"].values()) or h["journal_errs"] > 0:
            return True
        s, b = data["ssh"], data["beacon"]
        if (
            s["humans"]
            or s["new_files"]
            or s["elf_emus"]
            or b["canary_hits"]
            or b["docker_loads"]
            or b["docker_escapes"]
            or b.get("ray_jobs")
            or b["ws_sessions"]
        ):
            return True
    return False


def _format_console(results: dict[str, dict[str, Any]], since_map: dict[str, str], redact_ips: set[str]) -> str:
    lines: list[str] = []
    now_str = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M UTC")
    lines.append(f"=== Veneer Fleet Digest ({now_str}) ===")
    for name, data in results.items():
        lines.append(f"\n[{name}] (since {since_map.get(name, '?')[:19]}Z)")
        if "error" in data:
            lines.append(f"  ERROR: {data['error']}")
            continue
        h, s, b = data["health"], data["ssh"], data["beacon"]
        bad_svcs = [k for k, v in h["services"].items() if v != "active"]
        svc_str = f"ALL {len(h['services'])} ACTIVE" if not bad_svcs else f"DOWN: {bad_svcs}"
        lines.append(
            f"  Health: {svc_str} | RAM avail {h['mem_avail_mb']}/{h['mem_total_mb']}MB | "
            f"Disk {h['disk_free']} free ({h['disk_pct']}) | Errs(2h)={h['journal_errs']}"
        )
        # Tier-1 highlights
        t1: list[str] = []
        if b["canary_hits"]:
            t1.append(f"CANARY HIT x{len(b['canary_hits'])}: {b['canary_hits'][:2]}")
        if s["elf_emus"]:
            t1.append(f"ELF EMULATED x{len(s['elf_emus'])}: {s['elf_emus'][:3]}")
        if b["docker_loads"]:
            t1.append(f"DOCKER IMAGE LOAD x{len(b['docker_loads'])}: {b['docker_loads'][:2]}")
        if b["ws_sessions"]:
            ws_desc = ", ".join(f"{ip}({v['count']} frames)" for ip, v in b["ws_sessions"].items())
            t1.append(f"JUPYTER WS LIVE: {ws_desc}")
        if b["docker_escapes"]:
            ips = sorted({x["ip"] for x in b["docker_escapes"]})
            t1.append(f"DOCKER ESCAPE/EXEC x{len(b['docker_escapes'])} from {ips}")
        if b.get("ray_jobs"):
            r_ips = sorted({x["ip"] for x in b["ray_jobs"]})
            r_total = b.get("ray_jobs_total", len(b["ray_jobs"]))
            t1.append(f"RAY JOB SUBMIT x{r_total} from {r_ips}")
        if s["humans"]:
            for hu in s["humans"]:
                t1.append(f"SSH INTERACTIVE: {hu['ip']} ({hu['count']} cmds, sample={hu['samples'][:2]})")
        if s["new_files"]:
            t1.append(f"NEW PAYLOAD SHAs x{len(s['new_files'])}: {[(x['ip'], x['name'], x['sha']) for x in s['new_files'][:4]]}")

        if t1:
            lines.append("  [TIER-1 ALERTS]")
            for item in t1:
                lines.append(f"    * {item}")
        else:
            lines.append("  [TIER-1] None")

        noise_str = ", ".join(f"{k} x{v}" for k, v in s["noise"].items()) or "none"
        lines.append(
            f"  SSH: logins={s['logins']} (unique_ips={s['unique_ips']}, failed={s['failed']}, "
            f"files={s['total_files']}, bot_cmd_ips={s['bot_cmd_ips']}, noise: {noise_str})"
        )
        lines.append(
            f"  Beacon: total={b['total']} (unique_ips={b['unique_ips']}, by_svc={b['by_svc']})"
            + (f" | cred_hunts={b['cred_hunts']}" if b["cred_hunts"] else "")
        )
    return _redact("\n".join(lines), redact_ips)


def _fmt_kv(d: dict[str, int], *, code: bool = False, limit: int = 8) -> str:
    items = list(d.items())[:limit]
    if not items:
        return "none"
    if code:
        return " · ".join(f"`{k}`\u00d7{v}" for k, v in items)
    return " · ".join(f"{k}: {v:,}" for k, v in items)


def _post_discord(
    webhook_url: str,
    results: dict[str, dict[str, Any]],
    redact_ips: set[str],
    window_label: str = "since last check",
) -> None:
    has_alert = _has_tier1(results)
    color = 0xE74C3C if has_alert else 0x2ECC71
    fields = []
    for name, data in results.items():
        if "error" in data:
            fields.append({"name": f"❌ {name}", "value": _redact(data["error"][:900], redact_ips), "inline": False})
            continue
        h, s, b = data["health"], data["ssh"], data["beacon"]
        bad = [k for k, v in h["services"].items() if v != "active"]
        health_icon = "🟢" if (not bad and h["journal_errs"] == 0) else "🔴"
        svc_txt = f"All {len(h['services'])} active" if not bad else f"DOWN: {', '.join(bad)}"
        err_txt = f" · ⚠️ {h['journal_errs']} errs" if h["journal_errs"] else ""
        parts = [
            f"{health_icon} **Health:** {svc_txt} · RAM {h['mem_avail_mb']:,} MB free · Disk {h['disk_free']} free ({h['disk_pct']}){err_txt}",
            f"🔐 **SSH:** {s['logins']:,} logins ({s['unique_ips']} IPs) · {s['failed']:,} failed · {s['total_files']} files · {len(s['elf_emus'])} ELF emu",
        ]
        if b["total"]:
            svc_clean = {k.split("_")[0]: v for k, v in b["by_svc"].items()}
            parts.append(f"📡 **Beacon:** {b['total']:,} reqs ({b['unique_ips']} IPs) — {_fmt_kv(svc_clean)}")
        else:
            parts.append("📡 **Beacon:** 0 reqs")

        if b["canary_hits"]:
            c_ips = ", ".join(f"`{x['ip']}`" for x in b["canary_hits"][:4])
            parts.append(f"🚨 **Canary Hit ({len(b['canary_hits'])}):** {c_ips}")
        if s["elf_emus"]:
            e_desc = " | ".join(
                f"`{x['ip']}` ({x['arch']}, rc={x['rc']}, {x['stdout_len']}B"
                + (f", net={x['connects']}" if x["connects"] else "")
                + ")"
                for x in s["elf_emus"][:3]
            )
            parts.append(f"🧬 **ELF Emulated:** {e_desc}")
        if b["docker_loads"]:
            d_desc = " | ".join(
                f"`{x['ip']}` · {x['size'] / 1048576:.2f} MB · `{x['sha'][:12]}`"
                + (" ✅" if x.get("saved") else "")
                for x in b["docker_loads"][:2]
            )
            parts.append(f"🐳 **Docker Image Load:** {d_desc}")
        if b["docker_escapes"]:
            d_ips = ", ".join(f"`{ip}`" for ip in sorted({x["ip"] for x in b["docker_escapes"]})[:5])
            parts.append(f"🐳 **Docker Escape/Exec ({len(b['docker_escapes'])}):** {d_ips}")
        if b.get("ray_jobs"):
            r_ips = ", ".join(f"`{ip}`" for ip in sorted({x["ip"] for x in b["ray_jobs"]})[:5])
            r_total = b.get("ray_jobs_total", len(b["ray_jobs"]))
            parts.append(f"⚡ **Ray Job Submit ({r_total}):** {r_ips}")
        if b["ws_sessions"]:
            ws_ips = " · ".join(f"`{ip}` ({v['count']})" for ip, v in list(b["ws_sessions"].items())[:5])
            parts.append(f"👤 **Jupyter WS Live:** {ws_ips}")
        if s["humans"]:
            h_desc = " | ".join(
                f"`{hu['ip']}` ({hu['count']} cmds)" for hu in s["humans"][:4]
            )
            parts.append(f"👤 **SSH Novel/Interactive:** {h_desc}")
        if s["new_files"]:
            seen_shas = list(dict.fromkeys(x["sha"][:12] for x in s["new_files"] if x.get("sha")))
            parts.append(f"📦 **New Payloads ({len(seen_shas)}):** " + ", ".join(f"`{x}`" for x in seen_shas[:5]))
        if b["cred_hunts"]:
            parts.append(f"🔑 **Cred Hunts:** {_fmt_kv(b['cred_hunts'], code=True, limit=6)}")

        fields.append({"name": f"🖥️ {name}", "value": _redact("\n".join(parts)[:1024], redact_ips), "inline": False})

    if len(results) == 1:
        only_name = next(iter(results))
        title = f"🚨 {only_name} — Tier-1 Findings" if has_alert else f"✅ {only_name} — Hourly Check"
    else:
        title = "🚨 Veneer Fleet — Tier-1 Findings" if has_alert else "✅ Veneer Fleet — Hourly Check (All Quiet)"

    payload = {
        "username": "Veneer Fleet",
        "embeds": [
            {
                "title": title,
                "color": color,
                "fields": fields,
                "footer": {"text": f"Window: {window_label} · Own IPs auto-redacted"},
                "timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
            }
        ],
    }
    req = urllib.request.Request(
        webhook_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "VeneerFleetDigest/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        if resp.status not in (200, 204):
            raise RuntimeError(f"Discord HTTP {resp.status}")


def _save_state(
    state_path: Path,
    state: dict[str, Any],
    ordered: dict[str, dict[str, Any]],
    known_shas: set[str],
    *,
    accumulate: bool,
) -> None:
    """Advance watermarks, known SHAs and (for --since last) the cumulative rollup."""
    watermarks = state.setdefault("watermarks", {})
    cum = state.setdefault("cumulative", {"ssh_logins": 0, "ssh_failed": 0, "beacon_reqs": 0, "elf_emus": 0, "docker_loads": 0, "canary_hits": 0})
    offsets = state.setdefault("offsets", {})
    for name, data in ordered.items():
        if "error" in data:
            continue
        if data.get("latest_ts"):
            watermarks[name] = data["latest_ts"]
        if isinstance(data.get("offsets"), dict):
            offsets[name] = data["offsets"]
        for f in data["ssh"]["new_files"]:
            if f.get("sha"):
                known_shas.add(f["sha"])
        if accumulate:
            cum["ssh_logins"] += data["ssh"]["logins"]
            cum["ssh_failed"] += data["ssh"]["failed"]
            cum["beacon_reqs"] += data["beacon"]["total"]
            cum["elf_emus"] += len(data["ssh"]["elf_emus"])
            cum["docker_loads"] += len(data["beacon"]["docker_loads"])
            cum["canary_hits"] += len(data["beacon"]["canary_hits"])
    state["known_shas"] = sorted(known_shas)
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")


def main() -> None:
    # Attacker-controlled text must never crash a cp1252 console or a C-locale cron job.
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

    parser = argparse.ArgumentParser(description="Parallel stateful Veneer honeypot fleet digest")
    parser.add_argument("--nodes", default=str(DEFAULT_NODES_FILE))
    parser.add_argument("--state", default=str(DEFAULT_STATE_FILE))
    parser.add_argument("--local", action="store_true", help="Run directly on a VPS against local logs (no SSH)")
    parser.add_argument("--name", default="", help="Sensor display name for --local mode (defaults to hostname)")
    parser.add_argument(
        "--skip-ips",
        default=os.environ.get("VENEER_FLEET_SKIP_IPS", "127.0.0.1"),
        help="Comma-separated IPs to skip and redact in --local mode",
    )
    parser.add_argument("--log-dir", default=DEFAULT_LOG_DIR, help="Sensor log directory for --local mode")
    parser.add_argument(
        "--beacon-log-dir",
        default="",
        help="Beacon log directory for --local mode (default: found from --log-dir; "
        "the split <data>/ssh/log + <data>/beacon/log layout is detected automatically)",
    )
    parser.add_argument("--since", default="last", help="Watermark ('last', '1h', '24h', 'all', or ISO timestamp)")
    parser.add_argument("--no-save", action="store_true", help="Do not advance watermark/state")
    parser.add_argument("--discord", action="store_true", help="Post digest to Discord webhook")
    parser.add_argument("--discord-webhook", default="", help="Override Discord webhook URL")
    parser.add_argument("--webhook-file", default=str(DEFAULT_WEBHOOK_FILE), help="File containing Discord webhook URL")
    parser.add_argument("--alerts-only", action="store_true", help="With --discord, only post on Tier-1/health alerts")
    parser.add_argument("--skip-empty", action="store_true", help="With --discord, skip posting when 0 logins, 0 beacon reqs, and healthy")
    parser.add_argument("--report", action="store_true", help="Print cumulative sanitized rollup stats from state")
    args = parser.parse_args()

    state_path = Path(args.state)
    state: dict[str, Any] = {}
    if state_path.exists():
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            state = {}

    if args.report:
        print(json.dumps(state.get("cumulative", {}), indent=2))
        return

    watermarks: dict[str, str] = state.setdefault("watermarks", {})
    saved_offsets: dict[str, dict[str, list[int]]] = state.setdefault("offsets", {})
    known_shas: set[str] = set(state.get("known_shas", []))

    def node_offsets(name: str) -> dict[str, list[int]] | None:
        # Byte watermarks only make sense when resuming from the last run.
        return dict(saved_offsets.get(name) or {}) if args.since == "last" else None

    since_map: dict[str, str] = {}
    ordered: dict[str, dict[str, Any]] = {}

    if args.local:
        import socket

        node_name = args.name.strip() or socket.gethostname()
        skip_ips = [ip.strip() for ip in args.skip_ips.split(",") if ip.strip()]
        if "127.0.0.1" not in skip_ips:
            skip_ips.append("127.0.0.1")
        redact_ips = set(skip_ips)
        since = _parse_since(args.since, watermarks.get(node_name))
        since_map[node_name] = since
        local_opts = {
            "log_dir": args.log_dir,
            "beacon_log_dir": args.beacon_log_dir,
            "services": DEFAULT_SERVICES,
            "noise_creds": ["contec/contec"],
        }
        _, res = _query_local(node_name, since, skip_ips, sorted(known_shas), local_opts,
                              node_offsets(node_name))
        ordered[node_name] = res
    else:
        nodes_path = Path(args.nodes)
        if not nodes_path.exists():
            sys.exit(f"Missing {nodes_path}. Create it with your sensors (gitignored).")
        cfg = json.loads(nodes_path.read_text(encoding="utf-8"))
        ssh_key = cfg["ssh_key"]
        ssh_user = str(cfg.get("ssh_user", "root"))
        ssh_port = int(cfg.get("ssh_port", 22))
        global_opts = {
            k: cfg[k]
            for k in ("log_dir", "beacon_log_dir", "services", "noise_ips", "noise_creds")
            if k in cfg
        }
        skip_ips = list(cfg.get("skip_ips", ["127.0.0.1"]))
        redact_ips = set(skip_ips)
        for n in cfg["nodes"]:
            redact_ips.add(n["ssh_host"])
            redact_ips.update(n.get("public_ips", []))
            skip_ips.extend(n.get("public_ips", []))
            skip_ips.append(n["ssh_host"])

        results: dict[str, dict[str, Any]] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(cfg["nodes"]))) as ex:
            futs = []
            for node in cfg["nodes"]:
                since = _parse_since(args.since, watermarks.get(node["name"]))
                since_map[node["name"]] = since
                node_opts = {**global_opts, **{k: node[k] for k in global_opts.keys() | {"log_dir", "beacon_log_dir", "services"} if k in node}}
                futs.append(
                    ex.submit(
                        _query_node,
                        node,
                        str(node.get("ssh_key", ssh_key)),
                        str(node.get("ssh_user", ssh_user)),
                        int(node.get("ssh_port", ssh_port)),
                        since,
                        skip_ips,
                        sorted(known_shas),
                        node_opts,
                        node_offsets(node["name"]),
                    )
                )
            for fut in concurrent.futures.as_completed(futs):
                name, res = fut.result()
                results[name] = res

        # Preserve node order from config
        ordered = {n["name"]: results[n["name"]] for n in cfg["nodes"] if n["name"] in results}

    print(_format_console(ordered, since_map, redact_ips))

    if args.discord:
        webhook_path = Path(args.webhook_file)
        webhook = (
            args.discord_webhook
            or os.environ.get("VENEER_DISCORD_WEBHOOK", "").strip()
            or os.environ.get("DISCORD_WEBHOOK_URL", "").strip()
            or (webhook_path.read_text(encoding="utf-8").strip() if webhook_path.exists() else "")
        )
        if not webhook:
            sys.exit(f"No Discord webhook configured. Save URL to {webhook_path} or set VENEER_DISCORD_WEBHOOK.")
        if args.alerts_only and not _has_tier1(ordered):
            print("\n[Discord] Skipped (--alerts-only and no Tier-1 alerts).")
        elif args.skip_empty and not _has_activity(ordered):
            print("\n[Discord] Skipped (--skip-empty and 0 activity, all healthy).")
        else:
            wlabel = "since last check" if args.since == "last" else f"last {args.since}"
            try:
                _post_discord(webhook, ordered, redact_ips, window_label=wlabel)
            except (OSError, RuntimeError) as exc:
                sys.exit(f"Discord post failed: {exc}. State not saved; the next run will retry this window.")
            print("\n[Discord] Digest posted.")

    # Only reached once any requested Discord post succeeded (or was deliberately skipped).
    if not args.no_save:
        _save_state(state_path, state, ordered, known_shas, accumulate=args.since == "last")


if __name__ == "__main__":
    main()
