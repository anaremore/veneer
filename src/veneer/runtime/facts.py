"""Keyed per-deployment identifiers and the compiled ``facts.json`` persona view.

Every identifier an attacker could correlate across sensors (boot id, Docker engine id,
...) is derived with ``HMAC-SHA256(seed, label)``. The seed is secret and unique per
deployment, so knowing a hostname (which is public) never lets anyone predict, or
cross-match, these values. Never derive them from ``sha256(hostname)`` or ``md5(hostname)``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any
from uuid import UUID

FACTS_SCHEMA_VERSION = 1
FACTS_NAME = "facts.json"
# Keys a role's view must never carry (secrets/canaries the role does not need).
_ROLE_DROPS: dict[str, tuple[str, ...]] = {
    "ssh": (),
    "beacon": ("canaries", "ssh_host_keys"),
}

_UUID4_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
_ENGINE_ID_RE = re.compile(r"^[0-9A-F]{4}(?::[0-9A-F]{4}){11}$")

# Monotonic reference for uptime: the moment this process imported the module.
_MONO_START = time.monotonic()


def hmac_hex(seed: str, label: str, length: int = 64) -> str:
    """``length`` lowercase hex digits of ``HMAC-SHA256(seed, label)`` (extended by counter).

    The first 64 digits are exactly the HMAC of ``label``; longer outputs append
    ``HMAC(seed, label || 0x00 || n)`` blocks.
    """
    if not seed:
        raise ValueError("hmac_hex requires a non-empty seed (identifiers must be keyed)")
    if length <= 0:
        raise ValueError("length must be positive")
    key = str(seed).encode("utf-8")
    out = hmac.new(key, label.encode("utf-8"), hashlib.sha256).hexdigest()
    n = 1
    while len(out) < length:
        out += hmac.new(key, f"{label}\x00{n}".encode(), hashlib.sha256).hexdigest()
        n += 1
    return out[:length]


def boot_id(seed: str) -> str:
    """``/proc/sys/kernel/random/boot_id``: an RFC 4122 version-4 UUID keyed by the seed."""
    return str(UUID(hex=hmac_hex(seed, "boot_id", 32), version=4))


def docker_engine_id(seed: str) -> str:
    """Docker engine ``ID``: twelve colon-separated blocks of four uppercase hex digits."""
    h = hmac_hex(seed, "docker_engine_id", 48).upper()
    return ":".join(h[i : i + 4] for i in range(0, 48, 4))


def uptime_seconds(boot_offset: float, now: float | None = None, started: float | None = None) -> float:
    """Seconds since the emulated boot: ``boot_offset`` at process start, then monotonic.

    ``now`` and ``started`` are ``time.monotonic()`` readings (``started`` defaults to when
    this module was imported). The value only ever grows; it never wraps daily.
    """
    mono = time.monotonic() if now is None else float(now)
    ref = _MONO_START if started is None else float(started)
    return float(boot_offset) + max(0.0, mono - ref)


def effective_seed(profile: Mapping[str, Any]) -> str:
    """The HMAC key for a compiled profile; legacy seedless personas get a namespaced stand-in."""
    seed = str(profile.get("seed") or "")
    if seed:
        return seed
    host = (profile.get("identity") or {}).get("hostname") or profile.get("hostname") or "localhost"
    return f"legacy:{host}"


def build_facts(profile: Mapping[str, Any], host_keys: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Full ``facts.json`` for a compiled ``profile.json`` (secrets included; see :func:`role_view`)."""
    ident = profile.get("identity") or {}
    os_info = profile.get("os") or {}
    hw = profile.get("hardware") or {}
    gpu = hw.get("gpu") or {}
    cpu = hw.get("cpu") or {}
    services = profile.get("services") or {}
    ssh = services.get("ssh") or {}
    seed = effective_seed(profile)
    devices = list(gpu.get("devices") or []) if gpu.get("enabled") else []
    beacon_ports = [int(p) for p in services.get("beacon_ports") or []]
    return {
        "schema_version": FACTS_SCHEMA_VERSION,
        "seed": seed,
        "preset": str(profile.get("preset") or ""),
        "identity": {
            "hostname": str(ident.get("hostname") or ""),
            "domain": str(ident.get("domain") or ""),
            "fqdn": str(ident.get("fqdn") or ""),
            "admin_user": str(ident.get("admin_user") or ""),
            "internal_ip": str(ident.get("internal_ip") or ""),
            "machine_id": str(ident.get("machine_id") or ""),
            "timezone": str(ident.get("timezone") or ""),
        },
        "os": {
            "pretty_name": str(os_info.get("pretty_name") or ""),
            "kernel_version": str(os_info.get("kernel_version") or ""),
            "boot_offset": int(os_info.get("boot_offset") or 0),
        },
        "boot_id": boot_id(seed),
        "docker_engine_id": docker_engine_id(seed),
        "hardware": {
            "cpu_vcpus": int(cpu.get("total_vcpus") or 0),
            "ram_gb": int(hw.get("ram_gb") or 0),
            "gpu_count": len(devices),
            "gpu_model": str(gpu.get("model") or "") if devices else "",
            "gpu_uuids": [str(d.get("uuid") or "") for d in devices],
        },
        "ports": {
            "ssh": int(ssh.get("listen_port") or 0) if ssh.get("enabled", True) else 0,
            "beacon": beacon_ports,
        },
        "canaries": dict(profile.get("canaries") or {}),
        "ssh_host_keys": dict(host_keys or {}),
    }


def role_view(facts: Mapping[str, Any], role: str) -> dict[str, Any]:
    """The subset of ``facts`` the ``role`` (``ssh`` or ``beacon``) may see."""
    if role not in _ROLE_DROPS:
        raise ValueError(f"unknown facts role: {role!r}")
    view = {k: v for k, v in facts.items() if k not in _ROLE_DROPS[role]}
    view["role"] = role
    return view


def write_facts(runtime_dir: Path, facts: Mapping[str, Any]) -> dict[str, Path]:
    """Write ``facts.json`` plus the ``ssh/`` and ``beacon/`` role views; returns their paths."""
    runtime_dir = Path(runtime_dir)
    out = {"all": runtime_dir / FACTS_NAME}
    for role in _ROLE_DROPS:
        out[role] = runtime_dir / role / FACTS_NAME
    _write_json(out["all"], dict(facts))
    for role in _ROLE_DROPS:
        _write_json(out[role], role_view(facts, role))
    return out


def _write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


@dataclass(frozen=True)
class PersonaFacts:
    """Immutable, validated view of one deployment's identity facts."""

    seed: str
    hostname: str
    boot_offset: int
    boot_id: str
    docker_engine_id: str
    preset: str = ""
    domain: str = ""
    fqdn: str = ""
    admin_user: str = ""
    internal_ip: str = ""
    machine_id: str = ""
    timezone: str = ""
    os_pretty_name: str = ""
    kernel_version: str = ""
    cpu_vcpus: int = 0
    ram_gb: int = 0
    gpu_count: int = 0
    gpu_model: str = ""
    gpu_uuids: tuple[str, ...] = ()
    ssh_port: int = 0
    beacon_ports: tuple[int, ...] = ()
    role: str = ""
    canaries: Mapping[str, Any] = field(default_factory=dict, hash=False, compare=False)
    ssh_host_keys: Mapping[str, str] = field(default_factory=dict, hash=False, compare=False)

    def __post_init__(self) -> None:
        if not self.seed or not self.hostname:
            raise ValueError("facts need a seed and a hostname")
        if not _UUID4_RE.match(self.boot_id):
            raise ValueError(f"facts boot_id is not an RFC 4122 v4 UUID: {self.boot_id!r}")
        if not _ENGINE_ID_RE.match(self.docker_engine_id):
            raise ValueError(f"facts docker_engine_id is malformed: {self.docker_engine_id!r}")
        if self.boot_id != boot_id(self.seed) or self.docker_engine_id != docker_engine_id(self.seed):
            raise ValueError("facts identifiers were not derived from the facts seed")
        if self.gpu_count != len(self.gpu_uuids):
            raise ValueError("facts gpu_count does not match gpu_uuids")
        object.__setattr__(self, "canaries", MappingProxyType(dict(self.canaries)))
        object.__setattr__(self, "ssh_host_keys", MappingProxyType(dict(self.ssh_host_keys)))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PersonaFacts:
        """Build from a ``facts.json`` mapping (full or role view)."""
        try:
            version = int(data.get("schema_version") or 0)
            if version != FACTS_SCHEMA_VERSION:
                raise ValueError(f"unsupported facts schema_version {version}")
            ident = data["identity"]
            os_info = data["os"]
            hw = data["hardware"]
            ports = data.get("ports") or {}
            return cls(
                seed=str(data["seed"]),
                hostname=str(ident["hostname"]),
                boot_offset=int(os_info["boot_offset"]),
                boot_id=str(data["boot_id"]),
                docker_engine_id=str(data["docker_engine_id"]),
                preset=str(data.get("preset") or ""),
                domain=str(ident.get("domain") or ""),
                fqdn=str(ident.get("fqdn") or ""),
                admin_user=str(ident.get("admin_user") or ""),
                internal_ip=str(ident.get("internal_ip") or ""),
                machine_id=str(ident.get("machine_id") or ""),
                timezone=str(ident.get("timezone") or ""),
                os_pretty_name=str(os_info.get("pretty_name") or ""),
                kernel_version=str(os_info.get("kernel_version") or ""),
                cpu_vcpus=int(hw.get("cpu_vcpus") or 0),
                ram_gb=int(hw.get("ram_gb") or 0),
                gpu_count=int(hw.get("gpu_count") or 0),
                gpu_model=str(hw.get("gpu_model") or ""),
                gpu_uuids=tuple(str(u) for u in hw.get("gpu_uuids") or ()),
                ssh_port=int(ports.get("ssh") or 0),
                beacon_ports=tuple(int(p) for p in ports.get("beacon") or ()),
                role=str(data.get("role") or ""),
                canaries=dict(data.get("canaries") or {}),
                ssh_host_keys=dict(data.get("ssh_host_keys") or {}),
            )
        except (KeyError, TypeError, AttributeError) as exc:
            raise ValueError(f"malformed facts: {exc!r}") from exc

    @classmethod
    def from_profile(cls, profile: Mapping[str, Any]) -> PersonaFacts:
        """Derive facts straight from a compiled ``profile.json`` mapping."""
        return cls.from_dict(build_facts(profile))

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> PersonaFacts:
        """Load ``facts.json`` (or a ``profile.json``, from which facts are derived)."""
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError(f"cannot load facts from {path}: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError(f"facts file {path} is not a JSON object")
        if "boot_id" not in data and isinstance(data.get("identity"), dict):
            return cls.from_profile(data)
        return cls.from_dict(data)

    def uptime(self, now: float | None = None) -> float:
        """Current emulated uptime in seconds (monotonic, see :func:`uptime_seconds`)."""
        return uptime_seconds(self.boot_offset, now=now)
