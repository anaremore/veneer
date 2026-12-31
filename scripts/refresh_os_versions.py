#!/usr/bin/env python3
"""Refresh src/veneer/os_versions.py with the OpenSSH and kernel builds each distro ships.

A persona's SSH banner (and ``ssh -V``, ``dpkg -l openssh-*``) names one exact
OpenSSH package build, and ``uname``/``/proc/version`` name one exact kernel
build. A list frozen at one point in time ages into a tell: a host that answers
with a two-year-old patch level stands out from a scan of real servers. This
script asks the distros' own archives which builds are current and rewrites the
table that fresh personas draw from.

Kernel entries are read from each build's own linux-headers package
(include/generated/compile.h and utsversion.h), so ``uname -v``, the build host
and the compiler line are the exact strings the real kernel reports. Kernel
entries are append-only: a sensor pinned to a build keeps resolving it after the
build drops out of the current set.

Sources (all public, read-only, no credentials):
  - Ubuntu: Launchpad's published-sources API (Updates and Security pockets).
  - Debian: snapshot.debian.org's version history, plus sources.debian.org for
    the OpenSSL build ``ssh -V`` reports.
  - OpenSSL release dates: the VERSION.dat file in the openssl/openssl tag.
  - Kernel strings: linux-headers .debs from Launchpad's librarian and
    snapshot.debian.org (a few MB each, fetched only for builds not yet in the
    table; .zst members need the ``zstd`` binary).

Running sensors are not affected: the installer pins each sensor's banner into
its persona.yaml, so a refreshed table only changes personas drawn afterwards.

Usage: python scripts/refresh_os_versions.py [--check]
  --check   exit 1 if the table is out of date, without writing it.
"""

from __future__ import annotations

import argparse
import io
import json
import re
import runpy
import struct
import subprocess
import sys
import tarfile
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

TARGET = Path(__file__).resolve().parent.parent / "src" / "veneer" / "os_versions.py"
KEEP = 6  # builds kept per distro: a real fleet spreads over the last few
TIMEOUT = 60
_UA = "veneer-os-versions/1"

# OpenSSL as `ssh -V` prints it on Ubuntu: Ubuntu backports fixes without
# changing the upstream version string, so it stays at the release's own.
_UBUNTU = {
    "ubuntu-22.04": ("jammy", "8.9p1", "OpenSSL 3.0.2 15 Mar 2022"),
    "ubuntu-24.04": ("noble", "9.6p1", "OpenSSL 3.0.13 30 Jan 2024"),
}
_DEBIAN = {"debian-12": ("bookworm", "9.2p1", "deb12u")}

# Kernel sources per profile: (Launchpad source, series, how many current builds).
# Jammy GPU hosts run the GA 5.15 kernel or the 6.8 HWE kernel.
_UBUNTU_KERNELS = {
    "ubuntu-22.04": (("linux", "jammy", 4), ("linux-hwe-6.8", "jammy", 2)),
    "ubuntu-24.04": (("linux", "noble", KEEP),),
}
_DEBIAN_KERNELS = {"debian-12": (r"6\.1\.\d+-\d+", KEEP)}

# Kernels personas drew before the table existed (entropy's frozen legacy
# lists). Recorded from their real headers too, so a sensor pinned to one
# reports the true builder and compiler in /proc/version.
_LEGACY_UBUNTU_KERNELS = {
    "ubuntu-22.04": (("linux", "jammy", "5.15.0-119.129"), ("linux", "jammy", "5.15.0-122.132"),
                     ("linux", "jammy", "5.15.0-125.135"), ("linux-hwe-6.8", "jammy", "6.8.0-45.45~22.04.1")),
    "ubuntu-24.04": (("linux", "noble", "6.8.0-45.45"), ("linux", "noble", "6.8.0-48.48"), ("linux", "noble", "6.8.0-49.49")),
}
_LEGACY_DEBIAN_KERNELS = {"debian-12": ("6.1.106-3", "6.1.112-1", "6.1.119-1")}

Kernel = tuple[str, str, str, int]  # (uname -v, builder, compiler, published epoch)


def _fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": _UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return bytes(resp.read())


def _get(url: str) -> Any:
    body = _fetch(url)
    return json.loads(body) if body.lstrip()[:1] in (b"{", b"[") else body.decode()


def _epoch(stamp: str) -> int:
    return int(datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp())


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


def _ar_member(deb: bytes, prefix: str) -> tuple[str, bytes]:
    if not deb.startswith(b"!<arch>\n"):
        raise ValueError("not an ar archive")
    off = 8
    while off + 60 <= len(deb):
        name = deb[off : off + 16].decode().strip().rstrip("/")
        size = int(deb[off + 48 : off + 58].decode().strip())
        body = deb[off + 60 : off + 60 + size]
        if name.startswith(prefix):
            return name, body
        off += 60 + size + (size & 1)
    raise ValueError(f"no {prefix} member")


def _data_tar(deb: bytes) -> tarfile.TarFile:
    name, data = _ar_member(deb, "data.tar")
    if name.endswith(".zst"):
        data = subprocess.run(["zstd", "-dc"], input=data, capture_output=True, check=True).stdout
    return tarfile.open(fileobj=io.BytesIO(data), mode="r:*")


def _uts_from_headers(deb: bytes) -> dict[str, str]:
    """The #defines of include/generated/{compile,utsversion}.h in a headers .deb."""
    defs: dict[str, str] = {}
    with _data_tar(deb) as tar:
        for member in tar:
            if member.name.endswith(("include/generated/compile.h", "include/generated/utsversion.h")):
                fh = tar.extractfile(member)
                text = fh.read().decode() if fh else ""
                defs.update(re.findall(r'#define\s+(\w+)\s+"([^"]*)"', text))
    return defs


def _uts_from_image(deb: bytes) -> str:
    """uname -v from the version string a bzImage's setup header points at
    ("<release> (<by>@<host>) <uts version>")."""
    with _data_tar(deb) as tar:
        for member in tar:
            if "/boot/vmlinuz-" in member.name:
                fh = tar.extractfile(member)
                img = fh.read() if fh else b""
                if img[0x202:0x206] != b"HdrS":
                    break
                ptr = struct.unpack_from("<H", img, 0x20E)[0] + 0x200
                banner = img[ptr : img.index(b"\0", ptr)].decode()
                return banner.split(") ", 1)[1]
    raise ValueError("no bzImage version string")


def _entry(defs: dict[str, str], uts: str | None, published: int) -> Kernel:
    try:
        return (uts or defs["UTS_VERSION"], f"{defs['LINUX_COMPILE_BY']}@{defs['LINUX_COMPILE_HOST']}", defs["LINUX_COMPILER"], published)
    except KeyError as exc:
        raise ValueError(f"headers lack {exc}") from None


def ubuntu_kernels(source: str, series: str, count: int, version: str | None = None) -> list[tuple[str, str, int]]:
    """(uname -r, package version, published epoch) of a kernel source's newest
    builds (or one ``version``) in a series' Updates/Security pockets, oldest first."""
    params = {
        "ws.op": "getPublishedSources",
        "source_name": source,
        "exact_match": "true",
        "distro_series": f"https://api.launchpad.net/1.0/ubuntu/{series}",
        "ws.size": "300",
    }
    if version:
        params["version"] = version
    q = urllib.parse.urlencode(params)
    data = _get(f"https://api.launchpad.net/1.0/ubuntu/+archive/primary?{q}")
    seen: dict[str, int] = {}
    for entry in data.get("entries", []):
        ver = str(entry.get("source_package_version", ""))
        if entry.get("pocket") not in ("Updates", "Security") or not entry.get("date_published"):
            continue
        if re.fullmatch(r"\d+\.\d+\.\d+-\d+\.\d+(~\d+\.\d+\.\d+)?", ver):
            seen[ver] = min(seen.get(ver, 2**62), _epoch(entry["date_published"]))
    newest = sorted(seen.items(), key=lambda kv: kv[1])[-count:]
    return [(re.match(r"\d+\.\d+\.\d+-\d+", ver).group(0) + "-generic", ver, ts) for ver, ts in newest]


def ubuntu_kernel_entry(release: str, version: str, published: int) -> Kernel:
    files = "https://launchpad.net/ubuntu/+archive/primary/+files"
    defs = _uts_from_headers(_fetch(f"{files}/linux-headers-{release}_{version}_amd64.deb"))
    uts = None
    if "UTS_VERSION" not in defs:  # 6.x headers drop utsversion.h; the image still carries it
        uts = _uts_from_image(_fetch(f"{files}/linux-image-unsigned-{release}_{version}_amd64.deb"))
    return _entry(defs, uts, published)


def debian_kernels(pattern: str, count: int) -> list[tuple[str, str, str, int]]:
    """(uname -r, package version, headers file hash, first-seen epoch), oldest first."""
    data = _get("https://snapshot.debian.org/mr/package/linux/")
    versions = sorted((r["version"] for r in data.get("result", []) if re.fullmatch(pattern, r["version"])), key=_rev_key)
    return [debian_kernel(ver) for ver in versions[-count:]]


def debian_kernel(ver: str) -> tuple[str, str, str, int]:
    """(uname -r, package version, headers file hash, first-seen epoch) of one build."""
    pkgs = _get(f"https://snapshot.debian.org/mr/package/linux/{ver}/binpackages").get("result", [])
    name = next(p["name"] for p in pkgs if re.fullmatch(r"linux-headers-\d+\.\d+\.\d+-\d+-amd64", p["name"]))
    files = _get(f"https://snapshot.debian.org/mr/binary/{name}/{ver}/binfiles?fileinfo=1")
    digest = next(r["hash"] for r in files["result"] if r["architecture"] == "amd64")
    first = min(i["first_seen"] for i in files["fileinfo"][digest])
    seen = int(datetime.strptime(first, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC).timestamp())
    return name.removeprefix("linux-headers-"), ver, digest, seen


def collect(known_kernels: dict[str, dict[str, Kernel]]) -> dict[str, Any]:
    ssh: dict[str, list[tuple[str, str]]] = {}
    for profile, (series, upstream, openssl) in _UBUNTU.items():
        revs = ubuntu_builds(series, upstream)[-KEEP:]
        ssh[profile] = [(f"SSH-2.0-OpenSSH_{upstream} Ubuntu-{r}", f"OpenSSH_{upstream} Ubuntu-{r}, {openssl}") for r in revs]
    for profile, (suite, upstream, marker) in _DEBIAN.items():
        openssl = debian_openssl(suite)
        revs = debian_builds(upstream, marker)[-KEEP:]
        ssh[profile] = [(f"SSH-2.0-OpenSSH_{upstream} Debian-{r}", f"OpenSSH_{upstream} Debian-{r}, {openssl}") for r in revs]
    for profile, builds in ssh.items():
        if len(builds) < 2:
            raise RuntimeError(f"{profile}: only {len(builds)} builds found; refusing to write a thin table")

    kernels = {k: dict(v) for k, v in known_kernels.items()}
    current: dict[str, list[tuple[int, str]]] = {}
    for profile, sources in _UBUNTU_KERNELS.items():
        table = kernels.setdefault(profile, {})
        for source, series, count in sources:
            for release, version, published in ubuntu_kernels(source, series, count):
                if release not in table:
                    table[release] = ubuntu_kernel_entry(release, version, published)
                current.setdefault(profile, []).append((table[release][3], release))
    for profile, (pattern, count) in _DEBIAN_KERNELS.items():
        table = kernels.setdefault(profile, {})
        for release, _version, digest, seen in debian_kernels(pattern, count):
            if release not in table:
                table[release] = _entry(_uts_from_headers(_fetch(f"https://snapshot.debian.org/file/{digest}")), None, seen)
            current.setdefault(profile, []).append((table[release][3], release))
    for profile, legacy in _LEGACY_UBUNTU_KERNELS.items():
        table = kernels.setdefault(profile, {})
        for source, series, version in legacy:
            for release, ver, published in ubuntu_kernels(source, series, 1, version):
                if release not in table:
                    table[release] = ubuntu_kernel_entry(release, ver, published)
    for profile, versions in _LEGACY_DEBIAN_KERNELS.items():
        table = kernels.setdefault(profile, {})
        for ver in versions:
            release, _v, digest, seen = debian_kernel(ver)
            if release not in table:
                table[release] = _entry(_uts_from_headers(_fetch(f"https://snapshot.debian.org/file/{digest}")), None, seen)
    for profile, rows in current.items():
        if len(rows) < 2:
            raise RuntimeError(f"{profile}: only {len(rows)} kernels found; refusing to write a thin table")
    return {
        "SSH_BUILDS": ssh,
        "KERNEL_BUILDS": kernels,
        "KERNEL_CURRENT": {p: [r for _ts, r in sorted(rows)] for p, rows in current.items()},
    }


def _s(text: str) -> str:
    return json.dumps(text)


def render(tables: dict[str, Any], updated: str) -> str:
    lines = [
        '"""OpenSSH and kernel builds each OS profile ships.',
        "",
        "GENERATED by scripts/refresh_os_versions.py from the distros' archives; do not",
        "edit by hand. Fresh personas draw their SSH banner and kernel from the current",
        "builds (weighted towards the newest); running sensors keep the ones pinned in",
        "their persona.yaml. KERNEL_BUILDS is append-only so pinned kernels keep resolving.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        f"UPDATED = {_s(updated)}",
        "",
        "# (banner, ssh -V), oldest first.",
        "SSH_BUILDS: dict[str, tuple[tuple[str, str], ...]] = {",
    ]
    for profile in sorted(tables["SSH_BUILDS"]):
        lines.append(f"    {_s(profile)}: (")
        for banner, version in tables["SSH_BUILDS"][profile]:
            lines.append(f"        ({_s(banner)}, {_s(version)}),")
        lines.append("    ),")
    lines += ["}", "", "# uname -r -> (uname -v, builder, compiler, published epoch).", "KERNEL_BUILDS: dict[str, dict[str, tuple[str, str, str, int]]] = {"]
    for profile in sorted(tables["KERNEL_BUILDS"]):
        lines.append(f"    {_s(profile)}: {{")
        for release, (uts, builder, compiler, published) in sorted(tables["KERNEL_BUILDS"][profile].items(), key=lambda kv: kv[1][3]):
            lines.append(f"        {_s(release)}: ({_s(uts)}, {_s(builder)}, {_s(compiler)}, {published}),")
        lines.append("    },")
    lines += ["}", "", "# The builds fresh personas draw from, oldest first.", "KERNEL_CURRENT: dict[str, tuple[str, ...]] = {"]
    for profile in sorted(tables["KERNEL_CURRENT"]):
        lines.append(f"    {_s(profile)}: (")
        lines += [f"        {_s(r)}," for r in tables["KERNEL_CURRENT"][profile]]
        lines.append("    ),")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _normal(tables: dict[str, Any]) -> dict[str, Any]:
    return {
        "SSH_BUILDS": {k: [tuple(b) for b in v] for k, v in tables.get("SSH_BUILDS", {}).items()},
        "KERNEL_BUILDS": {k: {r: tuple(e) for r, e in v.items()} for k, v in tables.get("KERNEL_BUILDS", {}).items()},
        "KERNEL_CURRENT": {k: list(v) for k, v in tables.get("KERNEL_CURRENT", {}).items()},
    }


def _current_tables() -> dict[str, Any]:
    if not TARGET.exists():
        return _normal({})
    return _normal(runpy.run_path(str(TARGET)))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--check", action="store_true", help="exit 1 if out of date; write nothing")
    args = ap.parse_args()
    current = _current_tables()
    tables = _normal(collect(current["KERNEL_BUILDS"]))
    if tables == current:
        print("os_versions.py is current")
        return 0
    if args.check:
        print("os_versions.py is out of date")
        return 1
    TARGET.write_text(render(tables, datetime.now(UTC).strftime("%Y-%m-%d")), encoding="utf-8", newline="\n")
    for profile, builds in sorted(tables["SSH_BUILDS"].items()):
        print(f"{profile}: {builds[0][0]} .. {builds[-1][0]}")
    for profile, rels in sorted(tables["KERNEL_CURRENT"].items()):
        print(f"{profile}: kernels {', '.join(rels)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
