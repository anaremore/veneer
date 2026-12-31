#!/usr/bin/env python3
"""Refresh src/veneer/os_versions.py with the OpenSSH builds each distro ships.

A persona's SSH banner (and ``ssh -V``, ``dpkg -l openssh-*``) names one exact
OpenSSH package build. A list frozen at one point in time ages into a tell: a
host that answers with a two-year-old patch level stands out from a scan of real
servers. This script asks the distros' own archives which builds are current and
rewrites the table that fresh personas draw from.

Sources (all public, read-only, no credentials):
  - Ubuntu: Launchpad's published-sources API (Updates and Security pockets).
  - Debian: snapshot.debian.org's version history, plus sources.debian.org for
    the OpenSSL build ``ssh -V`` reports.
  - OpenSSL release dates: the VERSION.dat file in the openssl/openssl tag.

Running sensors are not affected: the installer pins each sensor's banner into
its persona.yaml, so a refreshed table only changes personas drawn afterwards.

Usage: python scripts/refresh_os_versions.py [--check]
  --check   exit 1 if the table is out of date, without writing it.
"""

from __future__ import annotations

import argparse
import json
import re
import runpy
import sys
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

TARGET = Path(__file__).resolve().parent.parent / "src" / "veneer" / "os_versions.py"
KEEP = 6  # builds kept per distro: a real fleet spreads over the last few
TIMEOUT = 30
_UA = "veneer-os-versions/1"

# OpenSSL as `ssh -V` prints it on Ubuntu: Ubuntu backports fixes without
# changing the upstream version string, so it stays at the release's own.
_UBUNTU = {
    "ubuntu-22.04": ("jammy", "8.9p1", "OpenSSL 3.0.2 15 Mar 2022"),
    "ubuntu-24.04": ("noble", "9.6p1", "OpenSSL 3.0.13 30 Jan 2024"),
}
_DEBIAN = {"debian-12": ("bookworm", "9.2p1", "deb12u")}


def _get(url: str) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": _UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        body = resp.read()
    return json.loads(body) if body.lstrip()[:1] in (b"{", b"[") else body.decode()


def _rev_key(rev: str) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", rev))


def ubuntu_builds(series: str, upstream: str) -> list[str]:
    """Debian revisions (e.g. ``3ubuntu0.18``) published to a series' Updates or
    Security pocket, oldest first."""
    q = urllib.parse.urlencode({
        "ws.op": "getPublishedSources",
        "source_name": "openssh",
        "exact_match": "true",
        "distro_series": f"https://api.launchpad.net/1.0/ubuntu/{series}",
        "ws.size": "300",
    })
    data = _get(f"https://api.launchpad.net/1.0/ubuntu/+archive/primary?{q}")
    revs = set()
    for entry in data.get("entries", []):
        if entry.get("pocket") not in ("Updates", "Security"):
            continue
        m = re.fullmatch(rf"1:{re.escape(upstream)}-(\S+)", str(entry.get("source_package_version", "")))
        if m:
            revs.add(m.group(1))
    return sorted(revs, key=_rev_key)


def debian_builds(upstream: str, marker: str) -> list[str]:
    data = _get("https://snapshot.debian.org/mr/package/openssh/")
    revs = set()
    for row in data.get("result", []):
        m = re.fullmatch(rf"1:{re.escape(upstream)}-(\S*{marker}\d+)", str(row.get("version", "")))
        if m:
            revs.add(m.group(1))
    return sorted(revs, key=_rev_key)


def debian_openssl(suite: str) -> str:
    """``OpenSSL 3.0.20 <date>`` for the libssl a fully updated host of ``suite`` runs."""
    data = _get("https://sources.debian.org/api/src/openssl/")
    best = None
    for v in data.get("versions", []):
        if suite in v.get("suites", []):
            up = str(v["version"]).split("-", 1)[0]
            if best is None or _rev_key(up) > _rev_key(best):
                best = up
    if best is None:
        raise RuntimeError(f"no openssl found in {suite}")
    dat = _get(f"https://raw.githubusercontent.com/openssl/openssl/openssl-{best}/VERSION.dat")
    m = re.search(r'RELEASE_DATE="([^"]+)"', str(dat))
    if not m:
        raise RuntimeError(f"no RELEASE_DATE for openssl {best}")
    return f"OpenSSL {best} {m.group(1)}"


def collect() -> dict[str, list[tuple[str, str]]]:
    table: dict[str, list[tuple[str, str]]] = {}
    for profile, (series, upstream, openssl) in _UBUNTU.items():
        revs = ubuntu_builds(series, upstream)[-KEEP:]
        table[profile] = [(f"SSH-2.0-OpenSSH_{upstream} Ubuntu-{r}", f"OpenSSH_{upstream} Ubuntu-{r}, {openssl}") for r in revs]
    for profile, (suite, upstream, marker) in _DEBIAN.items():
        openssl = debian_openssl(suite)
        revs = debian_builds(upstream, marker)[-KEEP:]
        table[profile] = [(f"SSH-2.0-OpenSSH_{upstream} Debian-{r}", f"OpenSSH_{upstream} Debian-{r}, {openssl}") for r in revs]
    for profile, builds in table.items():
        if len(builds) < 2:
            raise RuntimeError(f"{profile}: only {len(builds)} builds found; refusing to write a thin table")
    return table


def render(table: dict[str, list[tuple[str, str]]], updated: str) -> str:
    lines = [
        '"""OpenSSH builds each OS profile currently ships, oldest first.',
        "",
        "GENERATED by scripts/refresh_os_versions.py from the distros' archives; do not",
        "edit by hand. Fresh personas draw their SSH banner from here (weighted towards",
        "the newest build); running sensors keep the banner pinned in their persona.yaml.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        f'UPDATED = "{updated}"',
        "",
        "SSH_BUILDS: dict[str, tuple[tuple[str, str], ...]] = {",
    ]
    for profile in sorted(table):
        lines.append(f'    "{profile}": (')
        for banner, version in table[profile]:
            lines.append(f'        ("{banner}", "{version}"),')
        lines.append("    ),")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _current_table() -> dict[str, list[tuple[str, str]]] | None:
    if not TARGET.exists():
        return None
    ns = runpy.run_path(str(TARGET))
    return {k: [tuple(b) for b in v] for k, v in ns["SSH_BUILDS"].items()}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--check", action="store_true", help="exit 1 if out of date; write nothing")
    args = ap.parse_args()
    table = collect()
    current = _current_table()
    if current is not None and {k: [tuple(b) for b in v] for k, v in table.items()} == current:
        print("os_versions.py is current")
        return 0
    if args.check:
        print("os_versions.py is out of date")
        return 1
    TARGET.write_text(render(table, datetime.now(UTC).strftime("%Y-%m-%d")), encoding="utf-8", newline="\n")
    for profile, builds in sorted(table.items()):
        print(f"{profile}: {builds[0][0]} .. {builds[-1][0]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
