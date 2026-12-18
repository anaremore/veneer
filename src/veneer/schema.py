"""Declarative persona.yaml schema and validation for Veneer."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

_HOSTNAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_SUBNET_PREFIX_RE = re.compile(r"^(10\.\d{1,3}|172\.(1[6-9]|2\d|3[01])|192\.168)$")

SUPPORTED_OS_PROFILES = ("ubuntu-22.04", "ubuntu-24.04", "debian-12", "rocky-9")


@dataclass
class IdentitySpec:
    hostname: str = "auto"
    domain: str = "auto"
    admin_user: str = "auto"
    subnet_prefix: str = "auto"
    internal_ip: str = "auto"
    bastion_ip: str = "auto"
    bastion_ip2: str = "auto"
    timezone: str = "UTC"


@dataclass
class GpuSpec:
    enabled: bool = False
    model: str = "NVIDIA H100 80GB HBM3"
    short_name: str = "H100"
    count: int = 0
    memory_mib: int = 81920
    driver_version: str = "550.90.07"
    cuda_version: str = "12.4"
    tdp_watts: int = 700


@dataclass
class CpuSpec:
    model: str = "Intel(R) Xeon(R) Silver 4314 CPU @ 2.40GHz"
    vendor: str = "GenuineIntel"
    sockets: int = 1
    cores_per_socket: int = 16
    threads_per_core: int = 2
    mhz: float = 2400.0


@dataclass
class HardwareSpec:
    platform_name: str = "ProLiant DL380 Gen10"
    manufacturer: str = "HPE"
    ram_gb: int = 64
    disk_gb: int = 1000
    raid_tb: int = 0
    cpu: CpuSpec = field(default_factory=CpuSpec)
    gpu: GpuSpec = field(default_factory=GpuSpec)

    @property
    def total_vcpus(self) -> int:
        return self.cpu.sockets * self.cpu.cores_per_socket * self.cpu.threads_per_core


@dataclass
class SshServiceSpec:
    enabled: bool = True
    listen_port: int = 2222
    public_port: int = 22
    sftp_enabled: bool = True
    auth_mode: str = "random"  # "random" (reject first N) or "userdb"
    auth_min_failures: int = 2
    auth_max_failures: int = 4
    auth_cache_size: int = 20
    share_instance_scope: str = "subnet24"  # "subnet24" or "ip"
    download_limit_mb: int = 50


@dataclass
class BeaconEndpointSpec:
    enabled: bool = False
    port: int = 0


@dataclass
class VllmServiceSpec:
    enabled: bool = False
    port: int = 8000
    # "auto" -> seed-picked public HuggingFace model / path / container name.
    # secondary_model: "auto" -> none, "auto-internal" -> seed-derived finetune slug.
    container_name: str = "auto"
    primary_model: str = "auto"
    secondary_model: str = "auto"
    model_path: str = "auto"


@dataclass
class ServicesSpec:
    ssh: SshServiceSpec = field(default_factory=SshServiceSpec)
    vllm: VllmServiceSpec = field(default_factory=VllmServiceSpec)
    docker: BeaconEndpointSpec = field(default_factory=lambda: BeaconEndpointSpec(False, 2375))
    ray: BeaconEndpointSpec = field(default_factory=lambda: BeaconEndpointSpec(False, 8265))
    jupyter: BeaconEndpointSpec = field(default_factory=lambda: BeaconEndpointSpec(False, 8888))
    dcgm: BeaconEndpointSpec = field(default_factory=lambda: BeaconEndpointSpec(False, 9400))
    ollama: BeaconEndpointSpec = field(default_factory=lambda: BeaconEndpointSpec(False, 11434))
    mcp: BeaconEndpointSpec = field(default_factory=lambda: BeaconEndpointSpec(False, 8080))
    elf_emulation: bool = True

    def enabled_beacon_ports(self) -> list[int]:
        ports: list[int] = []
        for svc in (self.vllm, self.docker, self.ray, self.jupyter, self.dcgm, self.ollama, self.mcp):
            if svc.enabled and svc.port > 0:
                ports.append(svc.port)
        return sorted(ports)


@dataclass
class PersonaSpec:
    preset: str = "linux-server-cpu"
    seed: str = "auto"
    os_profile: str = "debian-12"
    identity: IdentitySpec = field(default_factory=IdentitySpec)
    hardware: HardwareSpec = field(default_factory=HardwareSpec)
    services: ServicesSpec = field(default_factory=ServicesSpec)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def validate(self) -> list[str]:
        """Validate schema and return non-fatal stealth warnings. Raises ValueError on errors."""
        warnings: list[str] = []

        if self.os_profile not in SUPPORTED_OS_PROFILES:
            raise ValueError(
                f"Unsupported os_profile {self.os_profile!r}; choose from {SUPPORTED_OS_PROFILES}"
            )

        if self.identity.hostname != "auto" and not _HOSTNAME_RE.match(self.identity.hostname):
            raise ValueError(f"Invalid hostname: {self.identity.hostname!r}")

        if self.identity.admin_user != "auto" and not _USERNAME_RE.match(self.identity.admin_user):
            raise ValueError(f"Invalid admin_user: {self.identity.admin_user!r}")

        if self.identity.subnet_prefix != "auto" and not _SUBNET_PREFIX_RE.match(
            self.identity.subnet_prefix
        ):
            raise ValueError(
                f"Invalid subnet_prefix {self.identity.subnet_prefix!r} (expected RFC1918 like '10.42' or '172.18')"
            )

        vllm = self.services.vllm
        if vllm.model_path != "auto" and not vllm.model_path.startswith("/"):
            raise ValueError(f"services.vllm.model_path must be absolute or 'auto': {vllm.model_path!r}")
        if vllm.container_name != "auto" and not re.match(r"^[A-Za-z0-9][\w.-]{0,127}$",
                                                           vllm.container_name):
            raise ValueError(f"Invalid services.vllm.container_name: {vllm.container_name!r}")

        if self.hardware.ram_gb < 1:
            raise ValueError("hardware.ram_gb must be >= 1")
        if self.hardware.total_vcpus < 1:
            raise ValueError("hardware.cpu must provide at least 1 vCPU")
        if self.hardware.gpu.enabled and self.hardware.gpu.count < 1:
            raise ValueError("hardware.gpu.count must be >= 1 when gpu.enabled is true")
        if not self.hardware.gpu.enabled and self.services.dcgm.enabled:
            raise ValueError("services.dcgm cannot be enabled on a non-GPU persona")
        if not self.hardware.gpu.enabled and self.services.vllm.enabled:
            warnings.append("services.vllm is enabled on a CPU-only persona (unusual in the wild).")

        # Check port collisions
        used_ports: dict[int, str] = {}
        if self.services.ssh.enabled:
            used_ports[self.services.ssh.listen_port] = "ssh"
        for name, svc in (
            ("vllm", self.services.vllm),
            ("docker", self.services.docker),
            ("ray", self.services.ray),
            ("jupyter", self.services.jupyter),
            ("dcgm", self.services.dcgm),
            ("ollama", self.services.ollama),
            ("mcp", self.services.mcp),
        ):
            if not svc.enabled:
                continue
            if not (1 <= svc.port <= 65535):
                raise ValueError(f"services.{name}.port out of range: {svc.port}")
            if svc.port in used_ports:
                raise ValueError(
                    f"Port collision on {svc.port}: {used_ports[svc.port]} and {name}"
                )
            used_ports[svc.port] = name

        beacon_count = len(self.services.enabled_beacon_ports())
        if beacon_count >= 5:
            warnings.append(
                f"{beacon_count} beacon ports enabled on one host; exposing 5+ AI/infra ports "
                "simultaneously is a strong honeypot tell on Shodan/Censys. Prefer 1-3 services."
            )

        if self.services.ssh.auth_min_failures < 1:
            warnings.append(
                "ssh.auth_min_failures < 1 accepts the first password attempt, which fails "
                "common botnet canary checks."
            )

        return warnings


def _merge_dataclass(cls: type[Any], data: dict[str, Any] | None) -> Any:
    if not data:
        return cls()
    kwargs: dict[str, Any] = {}
    for key, value in data.items():
        if key not in cls.__dataclass_fields__:
            raise ValueError(f"Unknown field {key!r} for {cls.__name__}")
        kwargs[key] = value
    return cls(**kwargs)


def load_persona(path: Path) -> PersonaSpec:
    """Load and validate a persona.yaml file."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Expected YAML mapping in {path}")

    hw_raw = dict(raw.get("hardware") or {})
    cpu = _merge_dataclass(CpuSpec, hw_raw.pop("cpu", None))
    gpu = _merge_dataclass(GpuSpec, hw_raw.pop("gpu", None))
    hardware = HardwareSpec(cpu=cpu, gpu=gpu, **hw_raw)

    svc_raw = dict(raw.get("services") or {})
    services = ServicesSpec(
        ssh=_merge_dataclass(SshServiceSpec, svc_raw.pop("ssh", None)),
        vllm=_merge_dataclass(VllmServiceSpec, svc_raw.pop("vllm", None)),
        docker=_merge_dataclass(BeaconEndpointSpec, svc_raw.pop("docker", None)),
        ray=_merge_dataclass(BeaconEndpointSpec, svc_raw.pop("ray", None)),
        jupyter=_merge_dataclass(BeaconEndpointSpec, svc_raw.pop("jupyter", None)),
        dcgm=_merge_dataclass(BeaconEndpointSpec, svc_raw.pop("dcgm", None)),
        ollama=_merge_dataclass(BeaconEndpointSpec, svc_raw.pop("ollama", None)),
        mcp=_merge_dataclass(BeaconEndpointSpec, svc_raw.pop("mcp", None)),
        elf_emulation=bool(svc_raw.pop("elf_emulation", True)),
    )
    if svc_raw:
        raise ValueError(f"Unknown services keys: {sorted(svc_raw)}")

    identity = _merge_dataclass(IdentitySpec, raw.get("identity"))

    spec = PersonaSpec(
        preset=str(raw.get("preset", "custom")),
        seed=str(raw.get("seed", "auto")),
        os_profile=str(raw.get("os_profile", "ubuntu-22.04")),
        identity=identity,
        hardware=hardware,
        services=services,
    )
    spec.validate()
    return spec


def save_persona(spec: PersonaSpec, path: Path) -> None:
    """Serialize PersonaSpec cleanly to YAML."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        yaml.safe_dump(spec.to_dict(), sort_keys=False, default_flow_style=False),
        encoding="utf-8",
    )
