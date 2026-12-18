"""Per-node persona settings loaded from Veneer profile.json or [honeypot] in cowrie.cfg.

When a Veneer runtime profile.json is configured (via VENEER_PROFILE env var or
[honeypot] veneer_profile in cowrie.cfg), all identity, OS, and hardware helpers
read from that single compiled source of truth. Otherwise, defaults fall back to
cowrie.cfg so existing tests remain unchanged.
"""

from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Any

from cowrie.core.config import CowrieConfig


@lru_cache(maxsize=4)
def _load_profile_file(path_str: str) -> dict[str, Any]:
    """Parse a compiled profile.json; raises when it is missing or unusable."""
    path = Path(path_str)
    if not path.is_file():
        raise FileNotFoundError(f"Veneer profile not found: {path_str}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise RuntimeError(f"Veneer profile is not readable JSON: {path_str}: {exc}") from exc
    if not isinstance(data, dict) or not data:
        raise RuntimeError(f"Veneer profile is not a non-empty JSON object: {path_str}")
    return data


def veneer_profile() -> dict[str, Any]:
    """Return the compiled Veneer profile.json dict, or {} if not configured.

    An explicit VENEER_PROFILE that cannot be loaded raises: silently serving
    the stock fallback persona would give every such sensor the same identity.
    """
    env_path = os.environ.get("VENEER_PROFILE")
    if env_path:
        return _load_profile_file(env_path)
    path_str = CowrieConfig.get("honeypot", "veneer_profile", fallback="")
    if not path_str:
        return {}
    try:
        return _load_profile_file(path_str)
    except (FileNotFoundError, RuntimeError):
        return {}


def node_hostname() -> str:
    prof = veneer_profile()
    if prof.get("identity", {}).get("hostname"):
        return str(prof["identity"]["hostname"])
    return CowrieConfig.get("honeypot", "hostname", fallback="dgx-h100-01")


def node_admin_user() -> str:
    prof = veneer_profile()
    if prof.get("identity", {}).get("admin_user"):
        return str(prof["identity"]["admin_user"])
    return CowrieConfig.get("honeypot", "node_admin_user", fallback="mladmin")


def node_subnet_prefix() -> str:
    """First two octets of the internal cluster subnet, e.g. '10.24'."""
    prof = veneer_profile()
    if prof.get("identity", {}).get("subnet_prefix"):
        return str(prof["identity"]["subnet_prefix"])
    return CowrieConfig.get("honeypot", "node_subnet_prefix", fallback="10.24")


def node_internal_ip() -> str:
    prof = veneer_profile()
    if prof.get("identity", {}).get("internal_ip"):
        return str(prof["identity"]["internal_ip"])
    return CowrieConfig.get(
        "honeypot",
        "node_internal_ip",
        fallback=f"{node_subnet_prefix()}.1.101",
    )


def node_bastion_ip() -> str:
    prof = veneer_profile()
    if prof.get("identity", {}).get("bastion_ip"):
        return str(prof["identity"]["bastion_ip"])
    return CowrieConfig.get(
        "honeypot",
        "node_bastion_ip",
        fallback=f"{node_subnet_prefix()}.0.50",
    )


def node_bastion_ip2() -> str:
    prof = veneer_profile()
    if prof.get("identity", {}).get("bastion_ip2"):
        return str(prof["identity"]["bastion_ip2"])
    return CowrieConfig.get(
        "honeypot",
        "node_bastion_ip2",
        fallback=f"{node_subnet_prefix()}.0.12",
    )


def node_vllm_container() -> str:
    prof = veneer_profile()
    if prof.get("services", {}).get("vllm", {}).get("container_name"):
        return str(prof["services"]["vllm"]["container_name"])
    return CowrieConfig.get(
        "honeypot",
        "node_vllm_container",
        fallback="vllm-llama31-70b",
    )


def node_beacon_ports() -> set[int]:
    prof = veneer_profile()
    if "services" in prof and "beacon_ports" in prof["services"]:
        return {int(p) for p in prof["services"]["beacon_ports"]}
    raw = CowrieConfig.get("honeypot", "node_beacon_ports", fallback="8000,2375,9400")
    ports = {int(x.strip()) for x in raw.split(",") if x.strip().isdigit()}
    return ports or {8000, 2375, 9400}


def node_gpu_enabled() -> bool:
    prof = veneer_profile()
    if "hardware" in prof and "gpu" in prof["hardware"]:
        return bool(prof["hardware"]["gpu"].get("enabled", False))
    return True


def node_gpu_devices() -> list[dict[str, Any]]:
    prof = veneer_profile()
    return list(prof.get("hardware", {}).get("gpu", {}).get("devices", []))


def node_gpu_driver() -> str:
    prof = veneer_profile()
    return str(prof.get("hardware", {}).get("gpu", {}).get("driver_version", "550.90.07"))


def node_gpu_cuda() -> str:
    prof = veneer_profile()
    return str(prof.get("hardware", {}).get("gpu", {}).get("cuda_version", "12.4"))


def node_ram_gb() -> int:
    prof = veneer_profile()
    return int(prof.get("hardware", {}).get("ram_gb", 2048))


def node_cpu_info() -> dict[str, Any]:
    prof = veneer_profile()
    return dict(prof.get("hardware", {}).get("cpu", {}))
