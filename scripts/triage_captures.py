#!/usr/bin/env python3
"""Read-only static triage of files captured by deployed Veneer sensors.

Sensors are reached over the operator's admin SSH and configured only through
the environment (never commit live IPs or key paths):

  VENEER_NODES     Comma-separated ``label=host`` pairs, e.g.
                   ``sensor-1=192.0.2.10,sensor-2=192.0.2.11`` (required).
  VENEER_SSH_KEY         Private key for the admin sshd (optional; ssh defaults otherwise).
  VENEER_ADMIN_SSH_PORT  Admin (real) sshd port (default 22022). The legacy
                         VENEER_SSH_PORT is honoured only when VENEER_ADMIN_SSH_PORT
                         is unset; note that elsewhere VENEER_SSH_PORT means the
                         *honeypot* port, so prefer VENEER_ADMIN_SSH_PORT.
  VENEER_SSH_USER        Admin login (default root).
  VENEER_DOWNLOAD_DIR    Comma-separated remote capture directories (default: the SSH
                         captures in /opt/veneer/data/downloads and
                         /opt/veneer/data/ssh/downloads, plus the beacon's docker-load
                         captures in /opt/veneer/data/beacon/downloads).

Inspects every captured file in the remote capture directories strictly
read-only (never executes captured artifacts):
  - File type, size, Shannon entropy
  - Runtime/packer/family signatures (UPX, Go/CGO, Rust, GCC, XMRig/RandomX, PAM, CUDA)
  - Plaintext scan for Monero wallets and stratum/pool IOCs, plus a single-byte
    XOR scan (keys 0x01..0xff, first 2 MB) for wallets in ELFs > 50 KB that carry
    no plaintext wallet

Remote output is attacker-influenced (file names, ``file`` descriptions), so every
terminal control character is escaped before it is printed.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from collections.abc import Sequence

_UNSAFE_TERM_RE = re.compile("[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def term_safe(text: object) -> str:
    """Escape every terminal control character as a visible ``\\xNN``/``\\uNNNN``."""

    def _esc(m: re.Match[str]) -> str:
        cp = ord(m.group(0))
        return f"\\x{cp:02x}" if cp <= 0xFF else f"\\u{cp:04x}"

    return _UNSAFE_TERM_RE.sub(_esc, str(text))


def _nodes() -> list[tuple[str, str]]:
    nodes = []
    for item in os.environ.get("VENEER_NODES", "").split(","):
        label, sep, host = item.partition("=")
        if sep and label.strip() and host.strip():
            nodes.append((label.strip(), host.strip()))
    return nodes


DEFAULT_DOWNLOAD_DIR = "/opt/veneer/data/downloads"
# SSH captures (legacy and per-role layout) and the beacon's docker-load captures.
DEFAULT_DOWNLOAD_DIRS = (
    DEFAULT_DOWNLOAD_DIR,
    "/opt/veneer/data/ssh/downloads",
    "/opt/veneer/data/beacon/downloads",
)

# DOWNLOAD_DIRS is substituted as a Python literal (repr of a list of str), inside a quoted
# heredoc, so the values can neither break out into the shell nor into code.
REMOTE_SCRIPT_TEMPLATE = r'''
python3 - << 'PY'
import glob, math, os, re, subprocess

DOWNLOAD_DIRS = @DOWNLOAD_DIRS@
files = sorted(
    {
        os.path.realpath(p)
        for d in DOWNLOAD_DIRS
        for p in glob.glob(os.path.join(glob.escape(d), "*"))
    },
    key=os.path.getmtime,
    reverse=True,
)
if not files:
    print("  (no captured files)")
    raise SystemExit(0)

SIGS = [
    b"UPX!", b"_cgo_", b"Go build", b"rustc", b"GCC:",
    b"xmrig", b"RandomX", b"stratum", b"monero",
    b"libpam.so", b"libcurl", b"socks5", b"nvidia-smi", b"memfd_create",
]
XMR_RE = re.compile(rb"(?<![1-9A-HJ-NP-Za-km-z])[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?![1-9A-HJ-NP-Za-km-z])")
POOL_RE = re.compile(rb"(?:stratum\+(?:tcp|ssl)://|[a-z0-9.-]+\.(?:supportxmr|hashvault|minexmr|moneroocean|c3pool|nanopool|herominers|2miners)\.com:\d{2,5})", re.I)

for path in files:
    if not os.path.isfile(path):
        continue
    name = os.path.basename(path)
    data = open(path, "rb").read()
    size = len(data)
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    ent = -sum((c / size) * math.log2(c / size) for c in counts if c) if size else 0.0
    try:
        ftype = subprocess.check_output(["file", "-b", path], text=True, errors="ignore").strip()
    except FileNotFoundError:
        if data[:4] == b"\x7fELF":
            ftype = "ELF 64-bit binary" if len(data) > 4 and data[4] == 2 else "ELF binary"
        elif data[:2] == b"#!":
            ftype = "shell script"
        else:
            ftype = "data"
    hits = [s.decode() for s in SIGS if s in data]
    wallets = sorted({m.group(0).decode("ascii", "ignore") for m in XMR_RE.finditer(data)})
    pools = sorted({m.group(0).decode("ascii", "ignore") for m in POOL_RE.finditer(data)})

    # Single-byte XOR scan for obfuscated Monero addresses (ELF > 50KB, no plaintext wallet).
    # bytes.translate with a per-key table XORs at C speed, so all 255 keys stay cheap.
    xor_wallets = []
    if not wallets and size > 50_000 and data[:4] == b"\x7fELF":
        head = data[:2_000_000]
        for key in range(0x01, 0x100):
            m = XMR_RE.search(head.translate(bytes(b ^ key for b in range(256))))
            if m:
                xor_wallets.append(f"xor=0x{key:02x}:{m.group(0).decode('ascii', 'ignore')}")

    where = os.path.basename(os.path.dirname(os.path.dirname(path)))
    print(f"  [{where}/{name[:12]}] {size:,} B | ent={ent:.2f} | {ftype[:90]}")
    if hits:
        print(f"    sigs: {', '.join(hits)}")
    if wallets:
        print(f"    xmr_wallets: {', '.join(wallets[:3])}")
    if xor_wallets:
        print(f"    xor_wallets: {', '.join(xor_wallets[:3])}")
    if pools:
        print(f"    pools: {', '.join(pools[:5])}")
PY
'''


def remote_script(download_dirs: str | Sequence[str] = DEFAULT_DOWNLOAD_DIRS) -> str:
    """Remote triage script scanning ``download_dirs`` (absolute, no control characters)."""
    dirs = [download_dirs] if isinstance(download_dirs, str) else list(download_dirs)
    if not dirs:
        raise ValueError("at least one capture directory is required")
    for d in dirs:
        if not isinstance(d, str) or not d.startswith("/") or _UNSAFE_TERM_RE.search(d):
            raise ValueError(f"VENEER_DOWNLOAD_DIR must be an absolute path: {d!r}")
    return REMOTE_SCRIPT_TEMPLATE.replace("@DOWNLOAD_DIRS@", repr(dirs), 1)


def download_dirs_from_env(value: str) -> list[str]:
    """``VENEER_DOWNLOAD_DIR`` (comma-separated) or the default capture directories."""
    dirs = [d.strip() for d in value.split(",") if d.strip()]
    return dirs or list(DEFAULT_DOWNLOAD_DIRS)


# Backwards-compatible module constant (default capture directories).
REMOTE_SCRIPT = remote_script()


def _admin_port() -> str:
    return (
        os.environ.get("VENEER_ADMIN_SSH_PORT", "").strip()
        or os.environ.get("VENEER_SSH_PORT", "").strip()
        or "22022"
    )


def main() -> int:
    nodes = _nodes()
    if not nodes:
        print("Set VENEER_NODES='label=host[,label=host...]' (see module docstring).", file=sys.stderr)
        return 2
    key = os.environ.get("VENEER_SSH_KEY", "").strip()
    port = _admin_port()
    user = os.environ.get("VENEER_SSH_USER", "").strip() or "root"
    try:
        script = remote_script(download_dirs_from_env(os.environ.get("VENEER_DOWNLOAD_DIR", "")))
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    for label, host in nodes:
        print("=" * 78)
        print(term_safe(f"{label} [{host}] — Static Triage (Read-Only)"))
        print("=" * 78)
        cmd = ["ssh", *(["-i", key] if key else []), "-p", port,
               "-o", "ConnectTimeout=8", "-o", "BatchMode=yes",
               f"{user}@{host}", "tr -d '\\r' | bash -s"]
        res = subprocess.run(cmd, input=script, text=True, capture_output=True, check=False)
        if res.stdout:
            print("\n".join(term_safe(line) for line in res.stdout.rstrip().splitlines()))
        if res.returncode != 0 and res.stderr:
            print(f"  [ssh error] {term_safe(res.stderr.strip())}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
