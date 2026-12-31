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

import base64
import io
import json
import os
import re
import subprocess
import tarfile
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


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _tgz(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o755, 1_700_000_000
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


# A miner-benchmark script captured on 2026-12-24 (rotating paramiko
# clients), with its curl download of the release tarball replaced by a
# stand-in archive placed beforehand. The sensor answered it with a parse
# error for ${PIPESTATUS[0]} and ran none of its lines.
MINER = b"\x7fELF\x02\x01\x01" + b"\0" * 120
BENCH_TGZ = _tgz({"wildrig-multi-0.40.8/wildrig-multi": MINER, "wildrig-multi-0.40.8/README": b"x\n"})
BENCH_SH = b"""set -x
W=/tmp/.wr
mkdir -p $W
tar -xzf /tmp/w.tgz -C $W
B=$(find $W -type f -name wildrig-multi | head -1)
chmod +x "$B"
"$B" --benchmark --algo kawpow 2>&1 | tail -30
echo BENCH_RC=${PIPESTATUS[0]}
"""
BENCH = (
    f"echo {_b64(BENCH_TGZ)} | base64 -d > /tmp/w.tgz; "
    f"echo {_b64(BENCH_SH)} | base64 -d > /tmp/bench.sh; bash /tmp/bench.sh; echo rc=$?"
)


def _script(path: str, body: bytes, tail: str = "; echo rc=$?") -> str:
    """Write ``body`` to ``path`` through base64 (one input line) and run it."""
    return f"echo {_b64(body)} | base64 -d > {path}; bash {path}{tail}"


SCRIPTS = [
    BENCH,
    "sha256sum /tmp/.wr/wildrig-multi-0.40.8/wildrig-multi",
    "mkdir -p /tmp/st && tar -xzf /tmp/w.tgz --directory=/tmp/st --strip-components=1 && ls /tmp/st",
    "tar -xzf /tmp/w.tgz -C /tmp/no/such/dir; echo rc=$?",
    _script("/tmp/se.sh", b"echo before\necho )\necho after\n"),
    _script("/tmp/sq.sh", b'echo before\necho "open\necho after\n'),
    _script("/tmp/s1.sh", b"echo one; echo )\n"),
    _script("/tmp/ln.sh", b"true\ntrue\n/nope/a | cat\n( /nope/b )\necho $(/nope/c)\n", ""),
    "false | true | (exit 3); echo ${PIPESTATUS[0]} ${PIPESTATUS[1]} ${PIPESTATUS[2]} ${#PIPESTATUS[@]}",
    "false | true; echo ${PIPESTATUS[@]}; echo ${PIPESTATUS[@]}",
    "! false | false; echo $? ${PIPESTATUS[*]}",
    "x=hi; i=1; true | false; echo ${x[0]} ${#x[@]} [${x[1]}] ${PIPESTATUS[$i]} ${PIPESTATUS[-1]}",
    "sleep 1 & wait; echo rc=$?",
    # 2026-12-27 miner deploy: nested defaults, delete paths, bash -n, hostname.
    "NVD_MASK=; MASK=${NVD_MASK:-${MASK_NAME:-nv-hostd}}; echo X=$MASK",
    "MASK_NAME=mm; echo ${NVD_MASK:-${MASK_NAME:-nv-hostd}} ${UNSET_Q-$HOME} ${HOME:+set} ${NOPE:+x}end",
    'U=krx; echo "${NVD_LOGIN:-$U.${WORKER:-$(hostname -s)}}"',
    "echo x > /tmp/x1.sh; unlink /tmp/x1.sh; echo rc=$?; ls /tmp/x1.sh 2>&1; unlink /tmp/x1.sh; echo rc=$?",
    "unlink /tmp; echo rc=$?; unlink a b; echo rc=$?",
    "echo q > /tmp/x2.sh; python3 -c \"import os;print('EX',os.path.exists('/tmp/x2.sh'));os.remove('/tmp/x2.sh');print('EX',os.path.exists('/tmp/x2.sh'))\"",
    "python3 -c \"import os;os.remove('/tmp/x2.sh')\"; echo rc=$?",
    "mkdir -p /tmp/.pr1/a && echo z > /tmp/.pr1/a/f; python3 -c \"import shutil;shutil.rmtree('/tmp/.pr1',ignore_errors=True)\"; ls -d /tmp/.pr1 2>&1",
    "printf 'touch /tmp/n1-ran\\n' > /tmp/n1.sh; bash -n /tmp/n1.sh; echo rc=$?; ls /tmp/n1-ran 2>&1",
    "hostname -s; hostname -f; hostname -d; hostname -I; hostname -x; echo rc=$?",
    # 2026-12-27 miner launcher: local, multi-line arrays, "${a[@]}", ${@:n}.
    _script(
        "/tmp/ml.sh",
        b'start() {\n  local plan="$1" ids="" flags="" tok\n  for tok in $plan; do\n'
        b'    ids="${ids:+$ids,}${tok%%:*}"; flags="$flags --pl${tok%%:*} ${tok##*:}"\n  done\n'
        b'  local args=(\n    --algo "${ALGO:-pearl}"  # comment\n    --gpu-id "$ids"\n'
        b"    $flags\n    --log \"a b\"\n  )\n"
        b"  bash -c 'printf \"<%s>\" \"$1\" \"${@:3}\"; echo' _ X \"${args[@]}\"\n"
        b'  echo n=${#args[@]} ids=$ids\n}\nstart "0:350 1:300"; echo plan=${plan-unset}\n',
    ),
    "x=outer; g(){ local x=inner y; echo in=$x y=${y-unset}; }; g; echo out=$x; local z=1; echo rc=$?",
    "a=(); a[5]=five; a+=(six); echo ${!a[@]} \"${a[@]}\" ${#a[@]} ${a[-1]}; unset 'a[5]'; declare -p a",
    "declare -A m=([k1]=v1 [k2]=\"v 2\"); k=k2; m[k3]=v3; echo \"${m[$k]}\" ${#m[@]}; declare -p m",
    "s=ab; s+=cd; declare -i n=2+3; n+=1; echo $s $n; declare -p s n; declare -z q; echo rc=$?",
    "readonly R=1; R=2; echo rc=$?; unset R; echo rc=$?; declare 1x=2; echo rc=$?",
    "w=hello; e=(a b c); echo ${w:1:3} ${w: -2} ${w:1:-1}; set -- p q r s; echo ${@:2} \"${@:2:2}\"; echo \"${e[@]}\" | wc -w",
]


def _ar(members: list[tuple[str, bytes]]) -> bytes:
    out = b"!<arch>\n"
    for name, data in members:
        out += f"{name:<16}{1_700_000_000:<12}{0:<6}{0:<6}{0o100644:<8o}{len(data):<10}`\n".encode()
        out += data + (b"\n" if len(data) % 2 else b"")
    return out


def _deb(package: str, version: str, files: dict[str, bytes]) -> bytes:
    control = (
        f"Package: {package}\nVersion: {version}\nArchitecture: amd64\n"
        f"Maintainer: Example <pkg@example.invalid>\nDescription: test package\n"
    ).encode()
    return _ar([
        ("debian-binary", b"2.0\n"),
        ("control.tar.gz", _tgz({"./control": control})),
        ("data.tar.gz", _tgz({f"./{k.lstrip('/')}": v for k, v in files.items()})),
    ])


# 2026-12-30 tell-hunting session: an operator installed a system-info tool
# from its release .deb, asked dpkg and tar to prove they work, rebooted,
# killed the GPU jobs and set up a desktop. Every answer below is the one a
# real jammy host gives.
FF_DEB = _deb("fastfetch", "2.34.0", {
    "/usr/bin/fastfetch": b"\x7fELF\x02\x01\x01" + b"\0" * 64 + b"fastfetch 2.34.0\0--logo\0" + b"\0" * 64,
    "/usr/share/man/man1/fastfetch.1.gz": b"x",
})
# The SSH banner, `ssh -V` and dpkg must all name the same OpenSSH build.
BANNER = [
    "ssh -V",
    "dpkg -l openssh-server openssh-client | grep ^ii",
]

# Every place a host names its kernel must name the same build.
KERNEL = [
    "uname -r; uname -v",
    "cat /proc/version",
    "dmesg | head -2",
    "cat /proc/cmdline",
    "sysctl -n kernel.osrelease kernel.version",
    "cat /proc/sys/kernel/osrelease /proc/sys/kernel/version",
    "dpkg -l 'linux-image*' 'linux-modules*' | grep ^ii",
    "ls /boot /lib/modules",
]

# One PID per daemon in every tool that names it; a killed daemon stops listening.
PIDS = [
    "ps -eo pid,args | grep -E 'sshd: /usr/sbin|/usr/bin/dockerd|/usr/bin/containerd$|nv-hostengine|vllm.entrypoints' | grep -v grep",
    "netstat -tlnp",
    "lsof -nP -i",
    "systemctl status ssh docker containerd nvidia-dcgm | grep 'Main PID'",
    "cat /run/sshd.pid /run/docker.pid; pidof sshd",
    "kill -9 $(pgrep -f vllm.entrypoints); netstat -tlnp | grep -c ':8000 '; lsof -nP -i | grep -c ':8000 '",
]

# Per-sensor network identity: ip, ifconfig and ibstat describe the same NICs.
NET = [
    "ip -br addr",
    "ip -br link",
    "ifconfig",
    "ibstat | grep 'Node GUID' | head -1",
    "ip link show ibp25s0",
]

# Container-escape checks: everything says host PID 1, initial namespaces.
ESCAPE = [
    "cat /proc/1/cgroup",
    "readlink /proc/self/ns/pid /proc/1/ns/pid /proc/self/ns/mnt /proc/1/ns/mnt",
    "cat /proc/self/maps",
    "readlink /proc/self/exe /proc/1/exe",
    "grep 'Max processes' /proc/self/limits; ulimit -u",
    "cat /proc/self/environ | tr '\\0' '\\n' | grep -c '^USER=root$'",
    "ls /proc/self/fd",
]

TELLS = [
    f"echo {_b64(FF_DEB)} | base64 -d > /tmp/ff.deb; dpkg-deb -f /tmp/ff.deb Package Version; dpkg-deb -c /tmp/ff.deb | wc -l",
    "dpkg -i /tmp/ff.deb; echo rc=$?",
    "dpkg -l fastfetch | tail -1; dpkg -L fastfetch | grep bin/; fastfetch --version",
    "dpkg -i /etc/hostname; echo rc=$?; dpkg -i /tmp/none.deb; echo rc=$?",
    "apt-get -qq install -y eza; echo rc=$?",
    "apt-get install -y no-such-pkg-zz; echo rc=$?",
    "add-apt-repository -y -n ppa:zhangsongcui3371/fastfetch >/dev/null; echo rc=$?; ls /etc/apt/sources.list.d/",
    "tar --version | head -1; tar -f /tmp/x.tar; echo rc=$?",
    "printf 'hello\\n' > /tmp/g.txt; gzip -t /tmp/g.txt; echo rc=$?; ls /tmp/g.txt",
    "python3 -c 'import sys; print(sys.version_info[:2]); sys.exit(4)'; echo rc=$?",
    "python3 -c 'open(\"/nonexistent/f\")'; echo rc=$?",
    "printf 'def f(n):\\n    return 10 // n\\nprint(f(2))\\nf(0)\\n' > /tmp/t.py; python3 /tmp/t.py; echo rc=$?",
    "echo 'print(sum(i * i for i in range(4)))' | python3",
    "python3 -c 'import os; s = os.stat(\"/etc/hostname\"); print(s.st_size == len(open(\"/etc/hostname\").read()))'",
    "ls -l /usr/bin/python3 | grep -o 'python3 -> .*'; python3 --version",
    "yes | head -2; yes no | head -1",
    "wget --version | head -1; systemctl --version | head -1; systemctl list-jobs",
    "sysctl -w vm.swappiness=1; cat /proc/sys/vm/swappiness 2>/dev/null; echo 1 > /proc/sys/kernel/sysrq; sysctl -n kernel.sysrq",
    "ls -l /sbin/reboot /usr/sbin/shutdown | grep -o '/[a-z/]* -> .*'",
    "ldd /bin/bash | grep -c libc.so.6; ldd /etc/hostname; echo rc=$?",
    "strings -n 6 /etc/passwd | head -1",
    "script -q -c 'echo inside' /dev/null",
    "grep -c ' - ' /proc/self/mountinfo",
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
            "COWRIE_HONEYPOT_DOWNLOAD_PATH": str(base / "downloads"),
            "COWRIE_SHELL_SSH_VERSION": prof["os"]["ssh_version"],
        }
    )
    (base / "downloads").mkdir()
    proc = subprocess.run(
        [py, "-c", _HARNESS, str(rt / "cmdoutput.json"), json.dumps(CHECKLIST + EXTRA + SCRIPTS + TELLS + BANNER + KERNEL + PIDS + NET + ESCAPE)],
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


def test_captured_benchmark_script_runs_to_the_end(probe: tuple[dict[str, str], Any]) -> None:
    out, _ = probe
    trace = out[BENCH]
    assert "syntax error" not in trace and "bad substitution" not in trace
    assert "+ tar -xzf /tmp/w.tgz -C /tmp/.wr" in trace
    assert "+ B=/tmp/.wr/wildrig-multi-0.40.8/wildrig-multi" in trace
    # A truncated ELF fails as the kernel fails it; PIPESTATUS carries that.
    assert "/tmp/bench.sh: line 7: /tmp/.wr/wildrig-multi-0.40.8/wildrig-multi" in trace
    assert re.search(r"^BENCH_RC=126$", trace, re.M)
    assert trace.rstrip().endswith("rc=0")


def test_tar_extracts_member_bytes(probe: tuple[dict[str, str], Any]) -> None:
    """Extracted files used to be size-only shells: they hashed as empty and
    did not count as uploaded."""
    import hashlib

    out, _ = probe
    assert _sha(out["sha256sum /tmp/.wr/wildrig-multi-0.40.8/wildrig-multi"]) == hashlib.sha256(MINER).hexdigest()
    stripped = out["mkdir -p /tmp/st && tar -xzf /tmp/w.tgz --directory=/tmp/st --strip-components=1 && ls /tmp/st"]
    assert stripped.split() == ["README", "wildrig-multi"]
    missing = out["tar -xzf /tmp/w.tgz -C /tmp/no/such/dir; echo rc=$?"]
    assert "tar: /tmp/no/such/dir: Cannot open: No such file or directory" in missing and "rc=2" in missing


def test_script_runs_the_lines_before_a_syntax_error(probe: tuple[dict[str, str], Any]) -> None:
    """bash reads a script one command at a time: the lines before a syntax
    error run, then it reports the error and stops with status 2."""
    out, _ = probe
    paren = next(v for k, v in out.items() if "/tmp/se.sh" in k)
    assert paren.splitlines() == [
        "before",
        "/tmp/se.sh: line 2: syntax error near unexpected token `)'",
        "/tmp/se.sh: line 2: `echo )'",
        "rc=2",
    ]
    quote = next(v for k, v in out.items() if "/tmp/sq.sh" in k)
    assert quote.startswith("before\n") and "after" not in quote and "rc=2" in quote
    # Within one line the whole line is parsed first: nothing on it runs.
    same_line = next(v for k, v in out.items() if "/tmp/s1.sh" in k)
    assert "one" not in same_line.split() and "rc=2" in same_line


def test_errors_name_the_script_line(probe: tuple[dict[str, str], Any]) -> None:
    out, _ = probe
    text = next(v for k, v in out.items() if "/tmp/ln.sh" in k)
    for line, name in ((3, "a"), (4, "b"), (5, "c")):
        assert f"/tmp/ln.sh: line {line}: /nope/{name}: No such file or directory" in text


def test_pipestatus_and_array_subscripts(probe: tuple[dict[str, str], Any]) -> None:
    out, _ = probe

    def answer(cmd_prefix: str) -> list[str]:
        return next(v for k, v in out.items() if k.startswith(cmd_prefix)).splitlines()

    assert answer("false | true | (exit 3)") == ["1 0 3 3"]
    # Each pipeline resets it; the echo itself is a one-stage pipeline.
    assert answer("false | true; echo ${PIPESTATUS[@]}") == ["1 0", "0"]
    assert answer("! false | false") == ["0 1 1"]
    # A scalar is a one-element array; out-of-range is empty; negative
    # indices count from the end.
    assert answer("x=hi; i=1") == ["hi 1 [] 1 1"]
    assert answer("sleep 1 & wait") == ["rc=0"]


def test_miner_deploy_shell_tells(probe: tuple[dict[str, str], Any]) -> None:
    out, prof = probe

    def answer(cmd_prefix: str) -> list[str]:
        return next(v for k, v in out.items() if k.startswith(cmd_prefix)).splitlines()

    host = prof["identity"]["hostname"]
    assert answer("NVD_MASK=; MASK=") == ["X=nv-hostd"]
    assert answer("MASK_NAME=mm;") == ["mm /root set end"]
    assert answer("U=krx;")[0].startswith("krx.") and "-s" not in answer("U=krx;")[0]
    assert answer("echo x > /tmp/x1.sh; unlink") == [
        "rc=0",
        "ls: cannot access '/tmp/x1.sh': No such file or directory",
        "unlink: cannot unlink '/tmp/x1.sh': No such file or directory",
        "rc=1",
    ]
    assert answer("unlink /tmp;") == [
        "unlink: cannot unlink '/tmp': Is a directory",
        "rc=1",
        "unlink: extra operand 'b'",
        "Try 'unlink --help' for more information.",
        "rc=1",
    ]
    assert answer("echo q > /tmp/x2.sh; python3") == ["EX True", "EX False"]
    assert answer("python3 -c \"import os;os.remove")[-2:] == [
        "FileNotFoundError: [Errno 2] No such file or directory: '/tmp/x2.sh'",
        "rc=1",
    ]
    assert answer("mkdir -p /tmp/.pr1/a") == ["ls: cannot access '/tmp/.pr1': No such file or directory"]
    assert answer("printf 'touch /tmp/n1-ran") == [
        "rc=0",
        "ls: cannot access '/tmp/n1-ran': No such file or directory",
    ]
    lines = answer("hostname -s;")
    # The harness server keeps its own name; -f/-d come from /etc/hosts.
    assert "-s" not in lines[0] and lines[-1] == "rc=1"
    assert any(line.startswith("hostname: invalid option -- 'x'") for line in lines)
    assert host  # profile compiled


def test_miner_launcher_arrays_and_locals(probe: tuple[dict[str, str], Any]) -> None:
    """The launcher a miner deploy runs: `local`, a multi-line array with a
    word-split element, "${args[@]}" and bash -c's "${@:3}", then the
    declaration builtins and array forms around it, as bash prints them."""
    out, _ = probe

    def answer(cmd_prefix: str) -> list[str]:
        return next(v for k, v in out.items() if k.startswith(cmd_prefix)).splitlines()

    launcher = next(v for k, v in out.items() if "/tmp/ml.sh" in k).splitlines()
    assert launcher == [
        # $0 is "_", $1 "X", $2 "--algo": "${@:3}" starts at the value.
        "<X><pearl><--gpu-id><0,1><--pl0><350><--pl1><300><--log><a b>",
        "n=10 ids=0,1",
        "plan=unset",
        "rc=0",
    ]
    assert answer("x=outer; g()") == [
        "in=inner y=unset",
        "out=outer",
        "-bash: local: can only be used in a function",
        "rc=1",
    ]
    assert answer("a=(); a[5]=five") == [
        "5 6 five six 2 six",
        'declare -a a=([6]="six")',
    ]
    assert answer("declare -A m=") == [
        "v 2 3",
        'declare -A m=([k1]="v1" [k2]="v 2" [k3]="v3" )',
    ]
    assert answer("s=ab; s+=cd") == [
        "abcd 6",
        'declare -- s="abcd"',
        'declare -i n="6"',
        "-bash: declare: -z: invalid option",
        "declare: usage: declare [-aAfFgiIlnrtux] [name[=value] ...] or declare -p [-aAfFilnrtux] [name ...]",
        "rc=2",
    ]
    assert answer("readonly R=1") == [
        "-bash: R: readonly variable",
        "rc=1",
        "-bash: unset: R: cannot unset: readonly variable",
        "rc=1",
        "-bash: declare: `1x=2': not a valid identifier",
        "rc=1",
    ]
    assert answer("w=hello; e=(a b c)") == ["ell lo ell", "q r s q r", "3"]


def test_tell_hunting_answers(probe: tuple[dict[str, str], Any]) -> None:
    """What the 2026-12-30 operator checked, answered as jammy answers it."""
    out, _ = probe

    def answer(cmd: str) -> list[str]:
        return out[cmd].splitlines()

    assert answer(TELLS[0]) == ["Package: fastfetch", "Version: 2.34.0", "2"]
    assert answer(TELLS[1])[0] == "Selecting previously unselected package fastfetch."
    assert answer(TELLS[1])[-3:] == [
        "Setting up fastfetch (2.34.0) ...",
        "Processing triggers for man-db (2.10.2-1) ...",
        "rc=0",
    ]
    listed = answer(TELLS[2])
    assert listed[0].split()[:3] == ["ii", "fastfetch", "2.34.0"]
    assert listed[1:] == ["/usr/bin/fastfetch", "fastfetch 2.34.0 (x86_64)"]
    assert answer(TELLS[3]) == [
        "dpkg-deb: error: '/etc/hostname' is not a Debian format archive",
        "dpkg: error processing archive /etc/hostname (--install):",
        " dpkg-deb --control subprocess returned error exit status 2",
        "Errors were encountered while processing:",
        " /etc/hostname",
        "rc=1",
        "dpkg: error: cannot access archive '/tmp/none.deb': No such file or directory",
        "rc=2",
    ]
    # eza is not in jammy (nor fastfetch, without its PPA); -qq keeps the error.
    assert answer(TELLS[4]) == ["E: Unable to locate package eza", "rc=100"]
    assert answer(TELLS[5])[-2:] == ["E: Unable to locate package no-such-pkg-zz", "rc=100"]
    assert answer(TELLS[6])[0] == "rc=0"
    assert "zhangsongcui3371-ubuntu-fastfetch-jammy.list" in answer(TELLS[6])
    assert answer(TELLS[7]) == [
        "tar (GNU tar) 1.34",
        "tar: You must specify one of the '-Acdtrux', '--delete' or '--test-label' options",
        "Try 'tar --help' or 'tar --usage' for more information.",
        "rc=2",
    ]
    assert answer(TELLS[8]) == ["gzip: /tmp/g.txt: not in gzip format", "rc=1", "/tmp/g.txt"]
    assert answer(TELLS[9]) == ["(3, 10)", "rc=4"]
    assert answer(TELLS[10]) == [
        "Traceback (most recent call last):",
        '  File "<string>", line 1, in <module>',
        "FileNotFoundError: [Errno 2] No such file or directory: '/nonexistent/f'",
        "rc=1",
    ]
    assert answer(TELLS[11]) == [
        "5",
        "Traceback (most recent call last):",
        '  File "/tmp/t.py", line 4, in <module>',
        "    f(0)",
        '  File "/tmp/t.py", line 2, in f',
        "    return 10 // n",
        "ZeroDivisionError: integer division or modulo by zero",
        "rc=1",
    ]
    assert answer(TELLS[12]) == ["14"]
    assert answer(TELLS[13]) == ["True"]
    assert answer(TELLS[14]) == ["python3 -> python3.10", "Python 3.10.12"]
    assert answer(TELLS[15]) == ["y", "y", "no"]
    assert answer(TELLS[16]) == ["GNU Wget 1.21.2 built on linux-gnu.", "systemd 249 (249.11-0ubuntu3.12)", "No jobs running."]
    assert answer(TELLS[17]) == ["vm.swappiness = 1", "1"] or answer(TELLS[17]) == ["vm.swappiness = 1", "1", "1"]
    assert answer(TELLS[18]) == ["/sbin/reboot -> /bin/systemctl", "/usr/sbin/shutdown -> /bin/systemctl"]
    assert answer(TELLS[19]) == ["1", "\tnot a dynamic executable", "rc=1"]
    assert answer(TELLS[20]) == ["root:x:0:0:root:/root:/bin/bash"]
    assert answer(TELLS[21]) == ["inside"]
    assert int(answer(TELLS[22])[0]) >= 8


def test_openssh_build_agrees_with_the_banner(probe: tuple[dict[str, str], Any]) -> None:
    """A banner refreshed to the current build while dpkg still listed an old
    one would let `dpkg -l openssh-server` contradict what port 22 sent."""
    out, prof = probe
    banner = prof["os"]["ssh_banner"]
    upstream, rev = re.fullmatch(r"SSH-2\.0-OpenSSH_(\S+) Ubuntu-(\S+)", banner).groups()
    assert out[BANNER[0]].strip() == prof["os"]["ssh_version"]
    rows = out[BANNER[1]].splitlines()
    assert [r.split()[1] for r in rows] == ["openssh-client", "openssh-server"]
    assert all(r.split()[2] == f"1:{upstream}-{rev}" for r in rows), rows


def test_kernel_build_agrees_everywhere(probe: tuple[dict[str, str], Any]) -> None:
    """uname, /proc, dmesg, sysctl and dpkg name one kernel build, and that
    build comes from the refreshed table with its real builder and compiler."""
    out, prof = probe
    osi = prof["os"]
    rel, uts = osi["kernel_version"], osi["kernel_build_string"]
    assert out[KERNEL[0]].splitlines() == [rel, uts.rstrip()]
    proc_version = f"Linux version {rel} ({osi['kernel_builder']}) ({osi['kernel_compiler']}) {uts}"
    assert osi["kernel_builder"].startswith("buildd@") and "gcc" in osi["kernel_compiler"]
    assert out[KERNEL[1]].rstrip("\n") == proc_version
    first, second = out[KERNEL[2]].splitlines()
    assert first == f"[    0.000000] {proc_version}".rstrip()
    assert second == f"[    0.000000] Command line: {out[KERNEL[3]].strip()}"
    assert out[KERNEL[4]].splitlines() == [rel, uts.rstrip()]
    assert out[KERNEL[5]].splitlines() == [rel, uts.rstrip()]
    rows = out[KERNEL[6]].splitlines()
    assert [r.split()[1] for r in rows] == [f"linux-image-{rel}", f"linux-modules-{rel}"]
    m = re.match(r"#(\S+?)-Ubuntu ", uts)
    assert all(r.split()[2] == f"{rel.rsplit('-', 1)[0]}.{m.group(1)}" for r in rows), rows
    assert f"vmlinuz-{rel}" in out[KERNEL[7]] and rel in out[KERNEL[7]].split("/lib/modules:")[-1]



def test_daemon_pids_agree_across_tools(probe: tuple[dict[str, str], Any]) -> None:
    """2026-12-31 review: sshd was 1204 in netstat/lsof, 1690 in systemctl and
    /run/sshd.pid, and something else again in ps."""
    out, _ = probe
    ps = {}
    for line in out[PIDS[0]].splitlines():
        pid, args = line.split(None, 1)
        key = ("sshd" if args.startswith("sshd:") else "dockerd" if "dockerd" in args
               else "containerd" if args.startswith("/usr/bin/containerd") else "nv-hostengine" if "nv-hostengine" in args else "vllm")
        ps.setdefault(key, int(pid))
    assert set(ps) == {"sshd", "dockerd", "containerd", "nv-hostengine", "vllm"}
    netstat = out[PIDS[1]]
    assert re.search(rf"0\.0\.0\.0:22 .* LISTEN +{ps['sshd']}/sshd", netstat)
    assert re.search(rf":2375 .* LISTEN +{ps['dockerd']}/dockerd", netstat)
    assert re.search(rf":8000 .* LISTEN +{ps['vllm']}/python3", netstat)
    assert re.search(rf"127\.0\.0\.1:5555 .* LISTEN +{ps['nv-hostengine']}/", netstat)
    lsof = out[PIDS[2]]
    assert re.search(rf"^sshd +{ps['sshd']} ", lsof, re.M) and re.search(rf"^dockerd +{ps['dockerd']} ", lsof, re.M)
    mains = re.findall(r"Main PID: (\d+) \((\S+)\)", out[PIDS[3]])
    assert mains == [(str(ps["sshd"]), "sshd"), (str(ps["dockerd"]), "dockerd"),
                     (str(ps["containerd"]), "containerd"), (str(ps["nv-hostengine"]), "nv-hostengine")]
    files = out[PIDS[4]].split()
    assert files[:2] == [str(ps["sshd"]), str(ps["dockerd"])] and str(ps["sshd"]) in files[2:]
    assert out[PIDS[5]].split()[-2:] == ["0", "0"]


def test_network_identity_is_per_sensor_and_agrees(probe: tuple[dict[str, str], Any]) -> None:
    """2026-12-31 review: every sensor had MAC b8:ce:f6:4a:91:08, IB address
    192.168.100.11 and the same GUIDs; ip and ifconfig listed different NICs."""
    out, _ = probe
    brief = out[NET[0]]
    assert "b8:ce:f6:4a:91:08" not in out[NET[1]] + out[NET[2]]
    eth = re.search(r"^enp8s0f0np0 +UP +(\S+)/16", brief, re.M)
    assert eth and f"inet {eth.group(1)}  netmask 255.255.0.0" in out[NET[2]]
    mac = re.search(r"^enp8s0f0np0 +UP +(\S+)", out[NET[1]], re.M)
    assert mac and f"ether {mac.group(1)}" in out[NET[2]]
    ib = re.search(r"^ibp25s0 +UP +(192\.168\.100\.\d+)/24", brief, re.M)
    assert ib and f"inet {ib.group(1)}" in out[NET[2]]
    guid = re.search(r"Node GUID: 0x([0-9a-f]{16})", out[NET[3]])
    assert guid
    g = guid.group(1)
    assert ":".join(g[i : i + 2] for i in range(0, 16, 2)) in out[NET[4]]
    assert sorted(re.findall(r"^(\w+): flags", out[NET[2]], re.M)) == sorted(
        line.split()[0] for line in brief.splitlines() if line.strip()
    )


def test_proc_reads_like_the_host_not_a_container(probe: tuple[dict[str, str], Any]) -> None:
    """2026-12-31 review: /proc/1/cgroup, /proc/self/maps and environ were
    empty and ns/ had no links -- an empty /proc/1/cgroup reads as a sandbox."""
    out, _ = probe
    assert out[ESCAPE[0]].strip() == "0::/init.scope"
    ns = out[ESCAPE[1]].split()
    assert ns == ["pid:[4026531836]", "pid:[4026531836]", "mnt:[4026531841]", "mnt:[4026531841]"]
    maps = out[ESCAPE[2]]
    assert "/usr/bin/cat" in maps and "libc.so.6" in maps and "[vsyscall]" in maps
    assert "python" not in maps
    assert out[ESCAPE[3]].split() == ["/usr/bin/bash", "/usr/lib/systemd/systemd"]
    limits = out[ESCAPE[4]].split()
    assert limits[2] == limits[3] == limits[-1]
    assert out[ESCAPE[5]].strip() == "1"
    assert out[ESCAPE[6]].split()[:3] == ["0", "1", "2"]
