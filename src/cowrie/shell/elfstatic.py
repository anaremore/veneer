# SPDX-License-Identifier: BSD-3-Clause

"""
What an uploaded program says about itself, read without running it.

Most miners and bots dropped on the host are dynamically linked, too big,
or built with Go or Rust, so the emulator skips them. Those binaries still
contain their configuration as plain bytes: the stratum pool, the wallet,
the algorithm, the C2 address. ``analyze`` collects those strings so they
can be logged as a ``cowrie.elf.analyzed`` event, and says what kind of
job the program looks like so ``ps``/``nvidia-smi`` show it doing the
right thing even when it was started with no telling flags.

Only regular expressions over the printable strings in the file, never
executed or unpacked. It takes a second or more on a large binary, so the
shell runs it off the reactor thread.
"""

from __future__ import annotations

import re
from typing import Any

# Scan at most this much of a file; miners are a few MiB, larger blobs are
# usually archives or bundled runtimes where the config sits near the start
# or not at all.
MAX_SCAN = 64 * 1024 * 1024
# Printable text kept from that: a miner's config strings sit in .rodata,
# early in the file; an archive or script with megabytes of text gets cut.
MAX_TEXT = 8 * 1024 * 1024
# Entries kept per list, and characters per entry.
MAX_ITEMS = 10
MAX_LEN = 200

_POOL_URL = re.compile(
    rb"\b(?:stratum2?\+(?:tcp|ssl|tls)|stratum|ethproxy|nicehash\+tcp)://"
    rb"[A-Za-z0-9._-]{3,253}(?::\d{2,5})?",
    re.I,
)
_POOL_HOST = re.compile(
    rb"(?<![A-Za-z0-9._-])(?:[A-Za-z0-9-]{1,63}\.){0,4}(?:supportxmr|moneroocean|nanopool|2miners|herominers"
    rb"|c3pool|hashvault|unmineable|f2pool|nicehash|ethermine|minexmr|xmrpool"
    rb"|kryptex|woolypooly|flexpool|hiveon|zergpool|zpool|miningpoolhub"
    rb"|antpool|viabtc|k1pool|xmrfast|gulf\.moneroocean)\.(?:com|net|org|stream"
    rb"|io|pro|fi|me|eu|cc)(?::\d{2,5})?\b",
    re.I,
)
_WALLETS = (
    ("xmr", re.compile(rb"(?<![0-9A-Za-z])[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}(?:[1-9A-HJ-NP-Za-km-z]{11})?(?![0-9A-Za-z])")),
    ("eth", re.compile(rb"(?<![0-9A-Za-z])0x[0-9a-fA-F]{40}(?![0-9A-Za-z])")),
    ("btc", re.compile(rb"(?<![0-9a-z])bc1[ac-hj-np-z02-9]{25,59}(?![0-9a-z])")),
)
_CPU_ALGOS = (
    "rx/0", "rx/wow", "rx/arq", "rx/graft", "rx/sfx", "rx/keva", "randomx",
    "cn/r", "cn/half", "cn/gpu", "cn-heavy", "cn/upx2", "cryptonight", "argon2",
    "ghostrider", "yespower", "astrobwt", "panthera", "verushash",
)
_GPU_ALGOS = (
    "kawpow", "ethash", "etchash", "autolykos2", "kheavyhash", "karlsenhash",
    "octopus", "firopow", "progpow", "zelhash", "beamhash", "equihash", "cuckatoo",
    "blake3", "dynexsolve", "nexapow", "sha512256d",
)
_ALGO = re.compile(
    rb"(?<![A-Za-z0-9])(" + b"|".join(re.escape(a.encode()) for a in _CPU_ALGOS + _GPU_ALGOS) + rb")(?![A-Za-z0-9])",
    re.I,
)
_FAMILY = re.compile(
    rb"(XMRig-CUDA|XMRig|xmrig|xmr-stak(?:-rx)?|cpuminer-opt|cpuminer-multi|lolMiner|T-Rex|NBMiner"
    rb"|GMiner|SRBMiner-MULTI|TeamRedMiner|BzMiner|Rigel|OneZeroMiner|PhoenixMiner|ethminer"
    rb"|Kinsing|kdevtmpfsi|Mirai|Gafgyt|Tsunami|XorDDoS)[ /_-]?v?(\d+\.\d+(?:\.\d+)?)?"
)
_GPU_LIBS = {
    b"libcuda.so": "cuda",
    b"libnvrtc": "nvrtc",
    b"libnvidia-ml.so": "nvml",
    b"cuInit": "cuda",
    b"libOpenCL.so": "opencl",
    b"clGetPlatformIDs": "opencl",
}
_URL = re.compile(rb"\bhttps?://[A-Za-z0-9.-]{4,253}(?::\d{2,5})?(?:/[^\s<>\"'`\x00-\x1f\x7f-\xff]{0,120})?")
_ENDPOINT = re.compile(rb"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}(?![\d])")
# Hosts every toolchain or library embeds; never the operator's.
_BENIGN_HOSTS = re.compile(
    rb"//(?:[\w.-]*\.)?(?:gnu\.org|golang\.org|go\.dev|github\.com/golang|rust-lang\.org"
    rb"|openssl\.org|curl\.se|curl\.haxx\.se|www\.w3\.org|xml\.org|example\.com|ubuntu\.com"
    rb"|debian\.org|kernel\.org|sourceware\.org|apache\.org|mozilla\.org|xmrig\.com/docs"
    rb"|ocsp\.|crl\.|pki\.goog|digicert\.com|letsencrypt\.org|sectigo\.com|globalsign\.com"
    rb"|translationproject\.org|debuginfod\.|bugs\.launchpad\.net|gnupg\.org|freedesktop\.org"
    rb"|cwe\.mitre\.org|info-zip\.org|xiph\.org|perl\.org|tukaani\.org|upx\.sf\.net"
    rb"|upx\.github\.io|sourceforge\.net|python\.org|schemas\.)",
    re.I,
)
# Printable runs, as strings(1) finds them; every pattern scans only these.
_STRINGS = re.compile(rb"[\x20-\x7e]{4,}")
# A literal x.x.x.x:port that is really a version or a format template.
_NOT_ENDPOINT = re.compile(rb"^(?:0\.|127\.|255\.|1\.0\.0\.|2\.0\.0\.)")


def _collect(pattern: re.Pattern[bytes], data: bytes, *, skip: re.Pattern[bytes] | None = None) -> list[str]:
    out: list[str] = []
    for match in pattern.finditer(data):
        found = match.group(0)
        if skip is not None and skip.search(found):
            continue
        text = found.decode("ascii", "replace")[:MAX_LEN]
        if text not in out:
            out.append(text)
            if len(out) >= MAX_ITEMS:
                break
    return out


def _valid_ip(endpoint: str) -> bool:
    host = endpoint.rsplit(":", 1)[0]
    return all(int(part) <= 255 for part in host.split("."))


def analyze(raw: bytes) -> dict[str, Any]:
    """The indicators in ``raw``; every list is empty when there are none."""
    data = b"\n".join(_STRINGS.findall(raw, 0, MAX_SCAN))[:MAX_TEXT]
    pools = _collect(_POOL_URL, data)
    for host in _collect(_POOL_HOST, data):
        if not any(host.lower() in p.lower() for p in pools) and len(pools) < MAX_ITEMS:
            pools.append(host)
    wallets: list[str] = []
    for coin, pattern in _WALLETS:
        wallets += [f"{coin}:{w}" for w in _collect(pattern, data)]
    algos = sorted({m.group(1).decode().lower() for m in _ALGO.finditer(data)})[:MAX_ITEMS]
    versions: dict[str, str] = {}
    for match in _FAMILY.finditer(data):
        name = match.group(1).decode()
        if name not in versions and len(versions) >= MAX_ITEMS:
            continue
        if not versions.get(name):
            versions[name] = match.group(2).decode() if match.group(2) else ""
    families = [f"{n}/{v}" if v else n for n, v in versions.items()]
    if not pools and not any(f.startswith(_MINER_FAMILIES) for f in families):
        # 0x and 40 hex digits is also a hash or key constant (gpg has
        # several); only next to a pool or a miner is it a wallet.
        wallets = [w for w in wallets if not w.startswith("eth:")]
    gpu = sorted({tag for marker, tag in _GPU_LIBS.items() if marker in data})
    urls = _collect(_URL, data, skip=_BENIGN_HOSTS)
    endpoints = [
        e for e in _collect(_ENDPOINT, data, skip=_NOT_ENDPOINT) if _valid_ip(e)
    ]
    packed = "upx" if b"UPX!" in raw[:4096] or b"$Info: This file is packed with the UPX" in data else ""
    return {
        "pools": pools,
        "wallets": wallets[:MAX_ITEMS],
        "algos": algos,
        "families": families,
        "gpu": gpu,
        "urls": urls,
        "endpoints": endpoints,
        "packed": packed,
        "kind": job_kind(pools=pools, wallets=wallets, algos=algos, families=families, gpu=gpu),
    }


_GPU_FAMILIES = ("XMRig-CUDA", "lolMiner", "T-Rex", "NBMiner", "GMiner", "TeamRedMiner",
                 "BzMiner", "Rigel", "OneZeroMiner", "PhoenixMiner", "ethminer")
_MINER_FAMILIES = (*_GPU_FAMILIES, "XMRig", "xmrig", "xmr-stak", "cpuminer", "SRBMiner", "Kinsing", "kdevtmpfsi")


def job_kind(*, pools: list[str], wallets: list[str], algos: list[str], families: list[str], gpu: list[str]) -> str | None:
    """'gpu-miner', 'cpu-miner', or None when nothing marks it a miner."""
    if any(f.startswith(_GPU_FAMILIES) for f in families):
        return "gpu-miner"
    if any(f.startswith(_MINER_FAMILIES) for f in families):
        # XMRig and friends carry their GPU backends' strings but mine on
        # the CPU unless told otherwise.
        return "cpu-miner"
    # Algorithm names alone prove little: crypto libraries carry argon2,
    # blake3 and equihash too.
    if not (pools or wallets):
        return None
    if gpu and any(a in _GPU_ALGOS for a in algos):
        return "gpu-miner"
    return "cpu-miner"


def has_indicators(result: dict[str, Any]) -> bool:
    return any(result[k] for k in ("pools", "wallets", "algos", "families", "gpu", "urls", "endpoints", "packed"))
