"""Declarative persona.yaml schema and validation for Veneer."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, field, fields, is_dataclass
from pathlib import Path
from typing import Any

import yaml

# A pinned banner must be one the OS profile's own OpenSSH package could send:
# a jammy userland answering with a Debian build would contradict itself.
_SSH_BANNER_RE = {
    "ubuntu-22.04": re.compile(r"^SSH-2\.0-OpenSSH_8\.9p1 Ubuntu-3ubuntu0\.\d{1,3}$"),
    "ubuntu-24.04": re.compile(r"^SSH-2\.0-OpenSSH_9\.6p1 Ubuntu-3ubuntu13\.\d{1,3}$"),
    "debian-12": re.compile(r"^SSH-2\.0-OpenSSH_9\.2p1 Debian-2\+deb12u\d{1,3}$"),
    "rocky-9": re.compile(r"^SSH-2\.0-OpenSSH_8\.7$"),
}
_KERNEL_RE = {
    "ubuntu-22.04": re.compile(r"^\d+\.\d+\.0-\d{1,4}-generic$"),
    "ubuntu-24.04": re.compile(r"^\d+\.\d+\.0-\d{1,4}-generic$"),
    "debian-12": re.compile(r"^6\.1\.0-\d{1,4}-amd64$"),
    "rocky-9": re.compile(r"^5\.14\.0-[\d.]+\.el9_\d+\.x86_64$"),
}
_HOSTNAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_SUBNET_PREFIX_RE = re.compile(r"^(10\.(\d|[1-9]\d|1\d\d|2[0-4]\d|25[0-5])|172\.(1[6-9]|2\d|3[01])|192\.168)$")

_CUDA_VERSION_RE = re.compile(r"^\d+(\.\d+){0,3}$")
_CANARY_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
# identity.domain: lowercase multi-label DNS name (also lands in /etc/hosts and ssh.cfg).
_DOMAIN_RE = _CANARY_DOMAIN_RE
# Any C0 control character or DEL: these would let a value break out of an INI line
# in ssh.cfg (\r / \n) or truncate C strings (\0).
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
# Callback hosts prepend up to 19 chars ("artifacts-<8 hex>."); a DNS name is <= 253.
_CANARY_DOMAIN_MAX_LEN = 253 - len("artifacts-00000000.")

# One distinct PCI bus slot per GPU; no shipping server exposes more.
MAX_GPUS = 16

SUPPORTED_OS_PROFILES = ("ubuntu-22.04", "ubuntu-24.04", "debian-12", "rocky-9")


def normalize_seed(seed: Any) -> str:
    """Null and blank seeds mean "auto"; anything else is used verbatim as a string."""
    text = "" if seed is None else str(seed)
    return text if text.strip() else "auto"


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
    # "auto" draws a current OpenSSH build for the OS; the installer then pins the
    # drawn banner here, because a banner that changes between upgrades is a tell.
    ssh_banner: str = "auto"
    # Same for the kernel (uname -r): "auto" draws a current build, then pinned.
    kernel: str = "auto"
    canary_domain: str = ""
    identity: IdentitySpec = field(default_factory=IdentitySpec)
    hardware: HardwareSpec = field(default_factory=HardwareSpec)
    services: ServicesSpec = field(default_factory=ServicesSpec)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def validate(self) -> list[str]:
        """Validate schema and return non-fatal stealth warnings. Raises ValueError on errors."""
        warnings: list[str] = []
        _check_types(self)
        _check_control_chars(self)

        if self.os_profile not in SUPPORTED_OS_PROFILES:
            raise ValueError(
                f"Unsupported os_profile {self.os_profile!r}; choose from {SUPPORTED_OS_PROFILES}"
            )

        banner_re = _SSH_BANNER_RE.get(self.os_profile)
        if self.ssh_banner != "auto" and (banner_re is None or not banner_re.fullmatch(self.ssh_banner)):
            raise ValueError(f"ssh_banner {self.ssh_banner!r} is not an OpenSSH build {self.os_profile} ships")

        kernel_re = _KERNEL_RE.get(self.os_profile)
        if self.kernel != "auto" and (kernel_re is None or not kernel_re.fullmatch(self.kernel)):
            raise ValueError(f"kernel {self.kernel!r} is not a {self.os_profile} kernel release")

        if self.identity.hostname != "auto" and not _HOSTNAME_RE.fullmatch(self.identity.hostname):
            raise ValueError(f"Invalid hostname: {self.identity.hostname!r}")

        if self.identity.admin_user != "auto" and not _USERNAME_RE.fullmatch(self.identity.admin_user):
            raise ValueError(f"Invalid admin_user: {self.identity.admin_user!r}")

        if self.identity.subnet_prefix != "auto" and not _SUBNET_PREFIX_RE.fullmatch(
            self.identity.subnet_prefix
        ):
            raise ValueError(
                f"Invalid subnet_prefix {self.identity.subnet_prefix!r} (expected RFC1918 like '10.42' or '172.18')"
            )

        ident = self.identity
        if ident.domain != "auto" and (
            not _DOMAIN_RE.fullmatch(ident.domain)
            or ident.domain.rsplit(".", 1)[-1].isdigit()
            or len(ident.domain) > 253
        ):
            raise ValueError(
                f"Invalid identity.domain {ident.domain!r} (expected lowercase DNS name like 'corp.internal')"
            )
        for name in ("internal_ip", "bastion_ip", "bastion_ip2"):
            value = getattr(ident, name)
            if value == "auto":
                continue
            try:
                ipaddress.IPv4Address(value)
            except ValueError:
                raise ValueError(f"Invalid identity.{name} {value!r} (expected IPv4 address)") from None
        if ident.internal_ip != "auto" and ident.subnet_prefix != "auto" and not (
            ident.internal_ip.startswith(ident.subnet_prefix + ".")
        ):
            raise ValueError(
                f"identity.internal_ip {ident.internal_ip!r} is outside subnet_prefix {ident.subnet_prefix!r}"
            )
        _check_timezone(ident.timezone)

        cdom = self.canary_domain
        if cdom and (
            not _CANARY_DOMAIN_RE.fullmatch(cdom)
            or cdom.rsplit(".", 1)[-1].isdigit()  # an IPv4 address, not a DNS zone
            or len(cdom) > _CANARY_DOMAIN_MAX_LEN
        ):
            raise ValueError(
                f"Invalid canary_domain {self.canary_domain!r} "
                f"(expected bare lowercase DNS domain like 'canary.example.net', no scheme, path or IP, "
                f"at most {_CANARY_DOMAIN_MAX_LEN} chars)"
            )

        vllm = self.services.vllm
        if vllm.model_path != "auto" and not vllm.model_path.startswith("/"):
            raise ValueError(f"services.vllm.model_path must be absolute or 'auto': {vllm.model_path!r}")
        # These values become honeyfs path components.
        cuda = self.hardware.gpu.cuda_version
        for name, value in (("services.vllm.model_path", vllm.model_path),
                            ("services.vllm.secondary_model", vllm.secondary_model),
                            ("hardware.gpu.cuda_version", cuda)):
            if ".." in re.split(r"[/\\]", value) or "\0" in value:
                raise ValueError(f"{name} must not contain '..' path segments: {value!r}")
        if cuda and not _CUDA_VERSION_RE.fullmatch(cuda):
            raise ValueError(f"Invalid hardware.gpu.cuda_version {cuda!r} (expected e.g. '12.4')")
        if vllm.container_name != "auto" and not re.fullmatch(r"[A-Za-z0-9][\w.-]{0,127}",
                                                              vllm.container_name):
            raise ValueError(f"Invalid services.vllm.container_name: {vllm.container_name!r}")

        if self.hardware.ram_gb < 1:
            raise ValueError("hardware.ram_gb must be >= 1")
        if self.hardware.disk_gb < 1:
            raise ValueError("hardware.disk_gb must be >= 1")
        if self.hardware.raid_tb < 0:
            raise ValueError("hardware.raid_tb must be >= 0")
        if self.hardware.total_vcpus < 1:
            raise ValueError("hardware.cpu must provide at least 1 vCPU")
        if self.hardware.gpu.enabled and self.hardware.gpu.count < 1:
            raise ValueError("hardware.gpu.count must be >= 1 when gpu.enabled is true")
        if self.hardware.gpu.count > MAX_GPUS:
            raise ValueError(f"hardware.gpu.count must be <= {MAX_GPUS}")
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


_SCALAR_TYPES: dict[str, tuple[type, ...]] = {
    "str": (str,), "int": (int,), "float": (int, float), "bool": (bool,),
}


def _check_types(obj: Any, prefix: str = "") -> None:
    """Reject wrongly typed scalars (unquoted ``10.40`` is the float 10.4, not a subnet)."""
    for f in fields(obj):
        value, name = getattr(obj, f.name), f"{prefix}{f.name}"
        if is_dataclass(value):
            _check_types(value, f"{name}.")
            continue
        allowed = _SCALAR_TYPES.get(str(f.type))
        if allowed is None or name == "seed":  # any scalar seed is fine, see normalize_seed
            continue
        if not isinstance(value, allowed) or (isinstance(value, bool) and f.type != "bool"):
            hint = " (quote it in YAML)" if f.type == "str" else ""
            raise ValueError(f"{name} must be of type {f.type}{hint}, got {value!r}")


def _check_control_chars(obj: Any, prefix: str = "") -> None:
    """Reject control characters in every string field (blocks ssh.cfg INI injection)."""
    for f in fields(obj):
        value, name = getattr(obj, f.name), f"{prefix}{f.name}"
        if is_dataclass(value):
            _check_control_chars(value, f"{name}.")
        elif isinstance(value, str) and _CONTROL_CHARS_RE.search(value):
            raise ValueError(f"{name} must not contain control characters: {value!r}")


def _check_timezone(name: str) -> None:
    if name == "UTC":  # always valid, even without a tz database
        return
    if not name or name.startswith("/") or ".." in name.split("/"):
        raise ValueError(f"Invalid identity.timezone {name!r}")
    try:
        from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

        ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        raise ValueError(f"Invalid identity.timezone {name!r} (expected IANA name like 'Europe/Berlin')") from None


def _mapping(data: Any, name: str) -> dict[str, Any]:
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"{name} must be a mapping, got {data!r}")
    return dict(data)


def _merge_dataclass(cls: type[Any], data: Any) -> Any:
    kwargs = _mapping(data, cls.__name__)
    for key in kwargs:
        if key not in cls.__dataclass_fields__:
            raise ValueError(f"Unknown field {key!r} for {cls.__name__}")
    return cls(**kwargs)


def load_persona(path: Path) -> PersonaSpec:
    """Load and validate a persona.yaml file."""
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML in {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"Expected YAML mapping in {path}")
    unknown = sorted(str(k) for k in raw if k not in PersonaSpec.__dataclass_fields__)
    if unknown:
        raise ValueError(f"Unknown top-level keys in {path}: {unknown}")

    hw_raw = _mapping(raw.get("hardware"), "hardware")
    hw_raw["cpu"] = _merge_dataclass(CpuSpec, hw_raw.get("cpu"))
    hw_raw["gpu"] = _merge_dataclass(GpuSpec, hw_raw.get("gpu"))
    hardware = _merge_dataclass(HardwareSpec, hw_raw)

    svc_raw = _mapping(raw.get("services"), "services")
    services = ServicesSpec(
        ssh=_merge_dataclass(SshServiceSpec, svc_raw.pop("ssh", None)),
        vllm=_merge_dataclass(VllmServiceSpec, svc_raw.pop("vllm", None)),
        docker=_merge_dataclass(BeaconEndpointSpec, svc_raw.pop("docker", None)),
        ray=_merge_dataclass(BeaconEndpointSpec, svc_raw.pop("ray", None)),
        jupyter=_merge_dataclass(BeaconEndpointSpec, svc_raw.pop("jupyter", None)),
        dcgm=_merge_dataclass(BeaconEndpointSpec, svc_raw.pop("dcgm", None)),
        ollama=_merge_dataclass(BeaconEndpointSpec, svc_raw.pop("ollama", None)),
        mcp=_merge_dataclass(BeaconEndpointSpec, svc_raw.pop("mcp", None)),
        elf_emulation=svc_raw.pop("elf_emulation", True),
    )
    if svc_raw:
        raise ValueError(f"Unknown services keys: {sorted(map(str, svc_raw))}")

    identity = _merge_dataclass(IdentitySpec, raw.get("identity"))

    spec = PersonaSpec(
        preset=str(raw.get("preset", "custom")),
        seed=normalize_seed(raw.get("seed")),
        os_profile=str(raw.get("os_profile", "ubuntu-22.04")),
        ssh_banner=str(raw.get("ssh_banner", "auto")).strip(),
        kernel=str(raw.get("kernel", "auto")).strip(),
        canary_domain=str(raw.get("canary_domain") or "").strip().lower().rstrip("."),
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
