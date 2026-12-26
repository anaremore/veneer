"""Replays of honeypot-detection probes captured on live sensors.

Each probe here is a check a real operator ran to tell an emulated GPU host
from a real one, with the answer a real Ubuntu 22.04 / H100 host gives. A
probe a sensor once failed must never fail again, so every new detection
script seen in the logs belongs in this file alongside its fix.

Commands are sanitized: no sensor hostnames, IPs or attacker callback hosts.
Runs the Cowrie shell against a freshly compiled dgx-h100-8x persona, in a
subprocess when the interpreter running pytest has no Twisted (see
tests/test_stealth.py).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest

from veneer.schema import load_persona

REPO_ROOT = Path(__file__).resolve().parent.parent
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

_HARNESS = r'''
import json, re, sys
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

server = FakeServer()
server.fs.arch = server.arch
with open(sys.argv[1], encoding="utf-8") as f:
    server.process = json.load(f)["command"]["ps"]
proto = HoneyPotInteractiveProtocol(FakeAvatar(server))
tr = FakeTransport("", "31337")
proto.makeConnection(tr)
tr.clear()
prompt = re.compile(rb"[^\n]*@[^\n]*[#$] $")
out = {}
for c in json.loads(sys.argv[2]):
    proto.lineReceived(c.encode() + b"\n")
    out[c] = prompt.sub(b"", tr.value()).decode("utf-8", "replace")
    tr.clear()
proto.connectionLost()
print("@@JSON@@" + json.dumps(out))
'''

# The GPU-authenticity checklist from 2026-12-24 (rotating paramiko clients),
# minus its out-of-band callback, plus the tells it exposed.
CHECKLIST = [
    "which nvidia-smi",
    "file $(which nvidia-smi) 2>/dev/null",
    "sha256sum $(which nvidia-smi) 2>/dev/null",
    "dpkg -S $(which nvidia-smi) 2>/dev/null | head -2",
    "ls /sys/dev/char/195:0/uevent 2>&1",
    "nvidia-smi --query-gpu=index,uuid,memory.used,utilization.gpu --format=csv,noheader",
    "nvidia-smi --query-compute-apps=pid,process_name,used_memory --format=csv,noheader",
    "ps -eo pid,etime,args --sort=-pcpu | head -18",
]

EXTRA = [
    "ls -l /usr/bin/nvidia-smi",
    "wc -c < /usr/bin/nvidia-smi",
    "cp /usr/bin/nvidia-smi /tmp/nsmi && sha256sum /tmp/nsmi",
    "sha256sum /usr/bin/nvidia-persistenced /usr/bin/lsblk",
    "nvidia-smi",
    "nvidia-smi --query-compute-apps=pid,used_memory --format=csv",
    "nvidia-smi --query-compute-apps=bogus --format=csv; echo rc=$?",
    "ps -eo pid,etimes,comm --sort=-etimes",
    "ps -o pid,nosuchfield; echo rc=$?",
    "ps -o pid,psr,lstart -p 1",
    "dpkg -S /bin/bash /usr/bin/bash; echo rc=$?",
    "dpkg -L nosuchpkg; echo rc=$?",
    "dpkg -l",
    "dpkg; echo rc=$?",
    "dpkg --version",
]


def _cowrie_python() -> str | None:
    import importlib.util
    import sys

    try:
        if importlib.util.find_spec("twisted.conch") is not None:
            return sys.executable
    except (ImportError, ValueError):
        pass
    cand = os.environ.get("VENEER_COWRIE_PYTHON", "")
    return cand if cand and Path(cand).is_file() else None


@pytest.fixture(scope="module")
def probe(tmp_path_factory: pytest.TempPathFactory) -> tuple[dict[str, str], dict[str, Any]]:
    py = _cowrie_python()
    if py is None:
        pytest.skip("Twisted not available (set VENEER_COWRIE_PYTHON to a Cowrie interpreter)")
    from veneer.compiler import compile_persona

    base = tmp_path_factory.mktemp("h100-probe")
    spec = load_persona(REPO_ROOT / "presets" / "dgx-h100-8x.yaml")
    spec.seed = "5" * 32
    prof = compile_persona(spec, REPO_ROOT, base / "runtime", base / "data")
    rt = base / "runtime"
    env = dict(os.environ)
    env.update(
        {
            "VENEER_PROFILE": str(rt / "profile.json"),
            "PYTHONPATH": str(REPO_ROOT / "src") + os.pathsep + env.get("PYTHONPATH", ""),
            "COWRIE_HONEYPOT_DATA_PATH": "data",
            "COWRIE_SHELL_FILESYSTEM": str(rt / "fs.pickle"),
            "COWRIE_HONEYPOT_TXTCMDS_PATH": str(rt / "txtcmds"),
            "PYTHONIOENCODING": "utf-8",
        }
    )
    proc = subprocess.run(
        [py, "-c", _HARNESS, str(rt / "cmdoutput.json"), json.dumps(CHECKLIST + EXTRA)],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=300,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr[-4000:]
    assert "Traceback" not in proc.stderr, proc.stderr[-4000:]
    marker = proc.stdout.rfind("@@JSON@@")
    assert marker >= 0, proc.stdout[-2000:] + proc.stderr[-2000:]
    return json.loads(proc.stdout[marker + len("@@JSON@@") :]), prof


def _sha(text: str) -> str:
    return text.split()[0] if text.split() else ""


def test_listed_binaries_read_as_elf_images_of_their_size(probe: tuple[dict[str, str], Any]) -> None:
    """2026-12-24: `file` said "empty" and sha256sum gave the empty-file hash
    while ls listed 914832 bytes."""
    out, _ = probe
    assert "ELF 64-bit LSB" in out["file $(which nvidia-smi) 2>/dev/null"]
    digest = _sha(out["sha256sum $(which nvidia-smi) 2>/dev/null"])
    assert re.fullmatch(r"[0-9a-f]{64}", digest) and digest != EMPTY_SHA256
    size = out["ls -l /usr/bin/nvidia-smi"].split()[4]
    assert out["wc -c < /usr/bin/nvidia-smi"].strip() == size
    assert _sha(out["cp /usr/bin/nvidia-smi /tmp/nsmi && sha256sum /tmp/nsmi"]) == digest
    # Every other content-less binary too: the GPU stack and txtcmds.
    for line in out["sha256sum /usr/bin/nvidia-persistenced /usr/bin/lsblk"].splitlines():
        assert _sha(line) != EMPTY_SHA256, line


def test_dpkg_knows_who_owns_the_gpu_binaries(probe: tuple[dict[str, str], Any]) -> None:
    """2026-12-24: `dpkg -S` printed dpkg's version banner."""
    out, prof = probe
    major = str(prof["hardware"]["gpu"]["driver_version"]).split(".")[0]
    owner = f"nvidia-utils-{major}-server"
    assert out["dpkg -S $(which nvidia-smi) 2>/dev/null | head -2"].strip() == f"{owner}: /usr/bin/nvidia-smi"
    assert re.search(rf"^ii  {re.escape(owner)}\s", out["dpkg -l"], re.M)
    # Merged /usr: packages record /bin/bash, so the /usr/bin spelling misses.
    search = out["dpkg -S /bin/bash /usr/bin/bash; echo rc=$?"]
    assert "bash: /bin/bash" in search
    assert "no path found matching pattern /usr/bin/bash" in search and "rc=1" in search
    assert "is not installed" in out["dpkg -L nosuchpkg; echo rc=$?"]
    bare = out["dpkg; echo rc=$?"]
    assert "need an action option" in bare and "rc=2" in bare
    assert "Debian 'dpkg' package management program" not in bare
    assert out["dpkg --version"].startswith("Debian 'dpkg' package management program version")


def test_compute_apps_query_matches_the_table(probe: tuple[dict[str, str], Any]) -> None:
    """2026-12-24: --query-compute-apps was ignored and the full table printed."""
    out, _ = probe
    rows = out["nvidia-smi --query-compute-apps=pid,process_name,used_memory --format=csv,noheader"]
    assert "NVIDIA-SMI" not in rows and "+---" not in rows
    apps = [r.split(", ") for r in rows.strip().splitlines()]
    assert apps and all(len(a) == 3 and a[0].isdigit() and a[2].endswith(" MiB") for a in apps)
    table_pids = set(re.findall(r"^\|\s+\d+\s+N/A\s+N/A\s+(\d+)\s", out["nvidia-smi"], re.M))
    assert {a[0] for a in apps} == table_pids
    header = out["nvidia-smi --query-compute-apps=pid,used_memory --format=csv"].splitlines()[0]
    assert header == "pid, used_gpu_memory [MiB]"
    bad = out["nvidia-smi --query-compute-apps=bogus --format=csv; echo rc=$?"]
    assert 'Field "bogus" is not a valid field to query.' in bad and "rc=2" in bad


def test_ps_output_fields(probe: tuple[dict[str, str], Any]) -> None:
    """2026-12-24: `ps -eo pid,etime,args` silently dropped etime."""
    out, _ = probe
    lines = out["ps -eo pid,etime,args --sort=-pcpu | head -18"].splitlines()
    assert lines[0].split() == ["PID", "ELAPSED", "COMMAND"]
    etimes = {}
    for line in out["ps -eo pid,etimes,comm --sort=-etimes"].splitlines()[1:]:
        pid, secs, *_ = line.split()
        etimes[int(pid)] = int(secs)
    # Nothing on the host is older than init; kernel threads came up with it.
    assert max(etimes.values()) == etimes[1]
    assert etimes[1] - etimes[3] <= 2
    unknown = out["ps -o pid,nosuchfield; echo rc=$?"]
    assert 'unknown user-defined format specifier "nosuchfield"' in unknown and "rc=1" in unknown
    # A real field ps does not compute still prints, never errors.
    assert out["ps -o pid,psr,lstart -p 1"].splitlines()[0].split()[:2] == ["PID", "PSR"]


def test_nvidia_char_devices_have_no_sysfs_entries(probe: tuple[dict[str, str], Any]) -> None:
    """The NVIDIA driver registers its 195:* and nvidia-uvm char devices
    without sysfs class devices (nvidia-modprobe creates the /dev nodes,
    since udev never sees them), so /sys/dev/char/195:0 is absent on real
    hosts too. Keep it absent: inventing it would be the tell."""
    out, _ = probe
    assert "No such file or directory" in out["ls /sys/dev/char/195:0/uevent 2>&1"]


def test_checklist_shows_no_known_tells(probe: tuple[dict[str, str], Any]) -> None:
    out, _ = probe
    text = "\n".join(out[c] for c in CHECKLIST)
    for tell in (EMPTY_SHA256, ": empty", "Debian 'dpkg' package management program", "command not found"):
        assert tell not in text, tell
