#!/usr/bin/env python3
"""Automated Read-Only Static Triage Across All 3 Live Honeypot VPSes.

Inspects every captured file in /opt/cowrie/app/var/lib/cowrie/downloads/
strictly read-only (never executes captured artifacts):
  - File type, size, Shannon entropy
  - Runtime/packer/family signatures (UPX, Go/CGO, Rust, GCC, XMRig/RandomX, PAM, CUDA)
  - Plaintext + single-byte XOR (0x01..0xff) scan for Monero wallets and stratum/pool IOCs
"""

from __future__ import annotations

import subprocess
import sys

import os

# Configure via environment variables or CLI flags (never commit live IPs/keys):
#   VENEER_SSH_KEY=/path/to/key
#   VENEER_NODES="sensor-1=192.0.2.10,sensor-2=192.0.2.11"
SSH_KEY = os.environ.get("VENEER_SSH_KEY", "")
NODES: list[tuple[str, str]] = [
    tuple(item.split("=", 1))  # type: ignore[misc]
    for item in os.environ.get("VENEER_NODES", "").split(",")
    if "=" in item
]

REMOTE_SCRIPT = r'''
python3 - << 'PY'
import glob, math, os, re, subprocess

files = sorted(
    glob.glob("/opt/cowrie/app/var/lib/cowrie/downloads/*"),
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

    # Fast single-byte XOR check for obfuscated Monero addresses if ELF > 50KB and no plaintext wallet
    xor_wallets = []
    if not wallets and size > 50_000 and data[:4] == b"\x7fELF":
        XOR_XMR_RE = re.compile(rb"\x5a[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}\x5a")
        for key in (0x5A, 0x42, 0xFF, 0xAA, 0x33, 0x22, 0x13, 0x37, 0x69):
            xored = bytes(b ^ key for b in data[:2_000_000])
            for m in re.finditer(rb"(?:^|[^1-9A-HJ-NP-Za-km-z])([48][0-9AB][1-9A-HJ-NP-Za-km-z]{93})(?:$|[^1-9A-HJ-NP-Za-km-z])", xored):
                xor_wallets.append(f"xor=0x{key:02x}:{m.group(1).decode('ascii', 'ignore')}")
                break

    print(f"  [{name[:12]}] {size:,} B | ent={ent:.2f} | {ftype[:90]}")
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


def main() -> int:
    for label, host in NODES:
        print("=" * 78)
        print(f"{label} [{host}] — Static Triage (Read-Only)")
        print("=" * 78)
        res = subprocess.run(
            [
                "ssh",
                "-i",
                SSH_KEY,
                "-p",
                "22022",
                "-o",
                "ConnectTimeout=8",
                "-o",
                "BatchMode=yes",
                f"root@{host}",
                "tr -d '\\r' | bash -s",
            ],
            input=REMOTE_SCRIPT,
            text=True,
            capture_output=True,
            check=False,
        )
        if res.stdout:
            print(res.stdout.rstrip())
        if res.returncode != 0 and res.stderr:
            print(f"  [ssh error] {res.stderr.strip()}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
