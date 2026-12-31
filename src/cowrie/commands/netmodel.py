"""The host's network interfaces, one model for `ip`, `ifconfig`, `netstat -r`
and `ibstat`.

Every identifier here (MACs, InfiniBand GUIDs and address, traffic counters)
derives from the persona seed: static values would be the same on every sensor
and match the public repository. Interfaces follow the hardware: InfiniBand
only with HCAs, docker0 only where Docker is installed.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from typing import Any

from cowrie.commands import hwprofile
from cowrie.core.node_profile import node_internal_ip, node_subnet_prefix, veneer_profile

PRIMARY = "enp8s0f0np0"
IB = "ibp25s0"


@dataclass
class Iface:
    name: str
    kind: str  # loopback | ether | infiniband | bridge
    mtu: int
    up: bool
    hwaddr: str
    addrs: list[tuple[str, int]] = field(default_factory=list)  # (ipv4, prefix)
    ll6: str = ""
    rx_packets: int = 0
    rx_bytes: int = 0
    tx_packets: int = 0
    tx_bytes: int = 0
    qlen: int = 1000


def _seed() -> str:
    prof = veneer_profile()
    return str(prof.get("seed") or prof.get("identity", {}).get("hostname") or "veneer")


def _h(*parts: object) -> int:
    return int(hashlib.sha256(":".join(map(str, (_seed(), *parts))).encode()).hexdigest()[:12], 16)


def _bytes_hex(n: int, count: int) -> list[str]:
    return [f"{(n >> (8 * i)) & 0xFF:02x}" for i in range(count)]


def primary_mac() -> str:
    mac = str(veneer_profile().get("identity", {}).get("primary_mac") or "")
    if mac.count(":") == 5:
        return mac.lower()
    return "b8:ce:f6:" + ":".join(_bytes_hex(_h("mac"), 3))


def ib_guid(index: int = 0) -> str:
    """ConnectX node GUID: the vendor OUI, 03:00, then a per-card serial."""
    oui = primary_mac().split(":")[:3]
    serial = (_h("ib-guid") & 0xFFFFF0) + index
    return "".join(oui) + "0300" + f"{serial:06x}"


def ib_ip() -> str:
    return f"192.168.100.{11 + _h('ib-ip') % 200}"


def docker0_mac() -> str:
    return "02:42:" + ":".join(_bytes_hex(_h("docker0"), 4))


def link_local(mac: str) -> str:
    o = mac.split(":")
    first = int(o[0], 16) ^ 0x02
    groups = (f"{first:02x}{o[1]}", f"{o[2]}ff", f"fe{o[3]}", f"{o[4]}{o[5]}")
    return "fe80::" + ":".join(g.lstrip("0") or "0" for g in groups)


def _uptime(protocol: Any) -> float:
    try:
        return max(60.0, time.time() - float(protocol.boot_time()))
    except Exception:
        return 86400.0 * 30


def _counters(name: str, uptime: float, rate_bps: tuple[int, int], pkt: int) -> tuple[int, int, int, int]:
    """(rx_packets, rx_bytes, tx_packets, tx_bytes) grown since boot at a
    per-sensor average rate, so they increase between two looks."""
    lo, hi = rate_bps
    rx_rate = lo + _h(name, "rx") % (hi - lo)
    tx_rate = int(rx_rate * (0.6 + (_h(name, "tx") % 50) / 100))
    rx_b, tx_b = int(rx_rate * uptime), int(tx_rate * uptime)
    return rx_b // pkt, rx_b, tx_b // pkt, tx_b


def interfaces(protocol: Any) -> list[Iface]:
    prof = veneer_profile()
    up = _uptime(protocol)
    ip = node_internal_ip()
    out = [Iface("lo", "loopback", 65536, True, "00:00:00:00:00:00", [("127.0.0.1", 8)])]
    lo = _counters("lo", up, (900, 4000), 620)
    out[0].rx_packets, out[0].rx_bytes, out[0].tx_packets, out[0].tx_bytes = lo[0], lo[1], lo[0], lo[1]

    mac = primary_mac()
    prefix = 16 if prof else 24
    eth = Iface(PRIMARY, "ether", 1500, True, mac, [(ip, prefix)], link_local(mac))
    eth.rx_packets, eth.rx_bytes, eth.tx_packets, eth.tx_bytes = _counters(PRIMARY, up, (40_000, 900_000), 1270)
    out.append(eth)

    if hwprofile.ib_hca_count() if prof else True:
        ib = Iface(IB, "infiniband", 4092, True,
                   "00:00:09:49:fe:80:00:00:00:00:00:00:" + ":".join(ib_guid()[i:i + 2] for i in range(0, 16, 2)),
                   [(ib_ip(), 24)], qlen=256)
        ib.rx_packets, ib.rx_bytes, ib.tx_packets, ib.tx_bytes = _counters(IB, up, (2_000_000, 40_000_000), 3800)
        out.append(ib)

    if hwprofile.docker_installed():
        d = Iface("docker0", "bridge", 1500, False, docker0_mac(), [("172.17.0.1", 16)], qlen=0)
        d.rx_packets, d.rx_bytes, d.tx_packets, d.tx_bytes = _counters("docker0", up, (20, 400), 118)
        out.append(d)
    return out


def subnet() -> str:
    return f"{node_subnet_prefix()}.0.0/16"


def gateway() -> str:
    return f"{node_subnet_prefix()}.0.1"


def brd(addr: str, prefix: int) -> str:
    parts = addr.split(".")
    keep = prefix // 8
    return ".".join(parts[:keep] + ["255"] * (4 - keep))


def netmask(prefix: int) -> str:
    bits = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    return ".".join(str((bits >> s) & 0xFF) for s in (24, 16, 8, 0))


def human(n: int) -> str:
    """net-tools' "(61.2 GB)" rendering."""
    for unit, size in (("TB", 10**12), ("GB", 10**9), ("MB", 10**6), ("KB", 10**3)):
        if n >= size:
            return f"{n / size:.1f} {unit}"
    return f"{n:.1f} B"
