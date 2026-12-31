"""Persona/profile data: built-in profiles, hardware/serving views and deterministic identifiers."""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import posixpath
import re
import time
from pathlib import Path
from typing import Any
from uuid import UUID

from veneer.runtime import facts as _facts
from veneer.runtime.vfs_sqlite import SQLITE_NAME, SQLiteVFS

from . import state
from .limits import (
    _HW_DEFAULTS,
    _LISTENERS,
    _OLLAMA_FAMILIES,
    _OLLAMA_PARAMS,
    _SERVE_DEFAULTS,
    GPUS,
    PROFILES,
)


def _hw(key: str) -> Any:
    val = state._PROFILE.get(key)
    return _HW_DEFAULTS[key] if val is None else val


def _gpu_model() -> str:
    return str(_hw("gpu_model"))


def _gpu_short() -> str:
    return str(_hw("gpu_short"))


def _gpu_count() -> int:
    return len(_active_gpus())


def _gpu_mem() -> int:
    return int(_hw("gpu_mem_mib"))


def _gpu_tdp() -> int:
    return int(float(_hw("gpu_tdp")))


def _gpu_driver() -> str:
    return str(_hw("gpu_driver"))


def _gpu_cuda() -> str:
    return str(_hw("gpu_cuda"))


def _cpu_count() -> int:
    return int(_hw("cpu_count"))


def _ram_bytes() -> int:
    """MemTotal as the kernel reports it (a little under the installed size)."""
    return int(int(_hw("ram_gb")) * 1024**3 * 0.984375)


def _cluster_node_ips() -> list[str]:
    """This node's IP and its three siblings on the cluster subnet."""
    ip = str(state._PROFILE.get("internal_ip") or "")
    parts = ip.split(".")
    if len(parts) != 4 or not parts[3].isdigit():
        return [ip] if ip else []
    base, last = ".".join(parts[:3]), int(parts[3])
    return [f"{base}.{(last + i - 2) % 253 + 2}" if i else ip for i in range(4)]


def _busy_mem() -> int:
    """Framebuffer MiB in use on a GPU serving the model."""
    devices = state._PROFILE.get("gpu_devices")
    if devices is None:
        return 71420
    return max((int(d[5]) for d in devices), default=0)


def _seeded_hex(label: str) -> str:
    """64 hex digits unique to this deployment.

    src/cowrie/commands/docker.py derives its ids the same way, so the Docker
    API and `docker ps` over SSH report the same containers and images.
    """
    seed = state._PROFILE.get("seed") or f"legacy:{state._PROFILE['hostname']}"
    return hashlib.sha256(f"veneer:{seed}:{label}".encode()).hexdigest()


def _seeded_uuid(label: str) -> str:
    """A version-4-shaped UUID unique to this deployment."""
    return str(UUID(hex=_seeded_hex(label)[:32], version=4))


def _vllm_api_key(surface: str = "") -> str:
    """The vLLM key planted in leaked environments: the profile's canary when there is one."""
    canary = (state._PROFILE.get("canaries") or {}).get("vllm_api_key")
    if canary:
        return str(canary)
    node_tag = state._PROFILE["hostname"].replace("-", "")
    return f"sk-{_gpu_tag()}-{surface + '-' if surface else ''}{node_tag}-{_seeded_hex('canary:vllm')[:26]}"


def _gpu_tag() -> str:
    """Lowercase alphanumeric GPU short name ('h100', 'a100', 'rtx4090'); 'gpu' if none."""
    tag = "".join(c for c in _gpu_short().lower() if c.isalnum())
    return tag if tag and _gpu_count() else ("gpu" if _gpu_count() else "cpu")


def _cluster_name() -> str:
    """Slurm/telemetry cluster name for this persona (seed-varied; legacy keeps ai-h100-prod)."""
    tag = _gpu_tag()
    if not state._PROFILE.get("seed"):
        return f"ai-{tag}-prod"
    h = int(_seeded_hex("cluster:name")[:8], 16)
    prefixes = ("ai", "ml", "gpu", "train", "research", "infer")
    suffixes = ("prod", "prd", "main", "c1", "east", "01")
    return f"{prefixes[h % len(prefixes)]}-{tag}-{suffixes[(h >> 8) % len(suffixes)]}"


def _slurm_partition() -> str:
    return _gpu_tag() if _gpu_count() else "batch"


def _slurm_nodelist() -> str:
    """Slurm hostlist for this node's 4-node group, e.g. ``gpu-node-[05-08]``."""
    host = str(state._PROFILE["hostname"])
    m = re.match(r"^(.*?)(\d+)$", host)
    if not m:
        return host
    prefix, digits = m.group(1), m.group(2)
    width = len(digits)
    start = ((int(digits) - 1) // 4) * 4 + 1 if int(digits) > 0 else 0
    return f"{prefix}[{start:0{width}d}-{start + 3:0{width}d}]"


def _beacon_ts(label: str, min_days: float, max_days: float) -> float:
    """A stable, seed-derived moment ``min_days``..``max_days`` before beacon start."""
    span = max(int((max_days - min_days) * 86400), 1)
    offset = min_days * 86400 + int(_seeded_hex(f"ts:{label}")[:12], 16) % span
    return state._BEACON_START - offset


def _iso_z(ts: float, micros: bool = False) -> str:
    dt = datetime.datetime.fromtimestamp(ts, datetime.UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ" if micros else "%Y-%m-%dT%H:%M:%SZ")


def _ray_session_name() -> str:
    """Ray's session dir name: ``session_<start date_time>_<micros>_<head pid>``."""
    started = _beacon_ts("ray:session", 4, 26)
    dt = datetime.datetime.fromtimestamp(started, datetime.UTC)
    pid = 900 + int(_seeded_hex("ray:pid")[:6], 16) % 6000
    return f"session_{dt:%Y-%m-%d_%H-%M-%S}_{dt.microsecond:06d}_{pid}"


def _ray_commit() -> str:
    return _seeded_hex("ray:commit")[:40]


def _visible_devices() -> str:
    return ",".join(str(g[0]) for g in _active_gpus())


def _gpu_banner() -> str:
    """'8x H100' style summary used in dashboards; '' when there is no GPU."""
    n = _gpu_count()
    return f"{n}x {_gpu_short()}" if n else ""


def profile_from_veneer(vprof: dict[str, Any]) -> dict[str, Any]:
    """Build the beacon persona from a compiled Veneer profile.json."""
    ident = vprof.get("identity", {})
    services = vprof.get("services", {})
    vllm = services.get("vllm", {})
    hw = vprof.get("hardware", {})
    gpu = hw.get("gpu", {})
    cpu = hw.get("cpu", {})
    os_info = vprof.get("os", {})
    legacy = PROFILES["dgx-h100-01"]
    devices: list[tuple[int, str, str, int, float, int, int]] = []
    if gpu.get("enabled", True):
        devs = list(gpu.get("devices") or [])
        busy_n = max(1, len(devs) // 2)
        for pos, d in enumerate(devs):
            idx = int(d.get("index", pos))
            mem = int(d.get("memory_mib") or gpu.get("memory_mib") or 81920)
            tdp = float(d.get("tdp_watts") or 700)
            bus = str(d.get("pci_bus", "0000:1b:00.0"))
            pci = ("0000" + bus if bus.count(":") == 2 else "00000000:" + bus).upper()
            busy = idx < busy_n
            devices.append(
                (
                    idx,
                    str(d.get("uuid") or f"GPU-{idx:08x}-0000-4000-8000-000000000000"),
                    pci,
                    49 + idx % 4 if busy else 32 + idx % 3,
                    round(tdp * (0.45 if busy else 0.10), 1),
                    int(mem * 0.91) if busy else 4,
                    40 + idx % 5 if busy else 0,
                )
            )
    first = (gpu.get("devices") or [{}])[0] if devices else {}
    total_vcpus = cpu.get("total_vcpus") or (
        int(cpu.get("sockets", 1)) * int(cpu.get("cores_per_socket", 1)) * int(cpu.get("threads_per_core", 1))
    )
    return {
        "seed": str(vprof.get("seed") or ""),
        "canaries": dict(vprof.get("canaries") or {}),
        "services": {
            name: {"enabled": bool(svc.get("enabled", False)), "port": int(svc.get("port") or 0)}
            for name, svc in services.items()
            if name in _LISTENERS and isinstance(svc, dict)
        },
        "hostname": ident.get("hostname", legacy["hostname"]),
        "internal_ip": ident.get("internal_ip", legacy["internal_ip"]),
        "subnet_prefix": ident.get("subnet_prefix", legacy["subnet_prefix"]),
        "admin_user": ident.get("admin_user", legacy["admin_user"]),
        "vllm_container": vllm.get("container_name", legacy["vllm_container"]),
        "vllm_model_primary": vllm.get("primary_model", legacy["vllm_model_primary"]),
        "vllm_model_secondary": vllm.get("secondary_model", legacy["vllm_model_secondary"]),
        "vllm_model_path": vllm.get("model_path", legacy["vllm_model_path"]),
        "vllm_served_models": list(vllm.get("served_models") or []) or None,
        "vllm_port": int(vllm.get("port") or _SERVE_DEFAULTS["vllm_port"]),
        "vllm_tp": int(vllm.get("tensor_parallel_size") or _SERVE_DEFAULTS["vllm_tp"]),
        "vllm_max_model_len": int(vllm.get("max_model_len") or _SERVE_DEFAULTS["vllm_max_model_len"]),
        "vllm_gmu": float(vllm.get("gpu_memory_utilization") or _SERVE_DEFAULTS["vllm_gmu"]),
        "vllm_model_created": int(vllm.get("model_created") or 0),
        "ollama_models": list(
            (services.get("ollama") or {}).get("models") or _SERVE_DEFAULTS["ollama_models"]
        ),
        "uuid_salt": str(vprof.get("seed", "0"))[:2],
        "ports": tuple(services.get("beacon_ports", [])),
        "gpu_count": len(devices),
        "gpu_model": str(first.get("model") or gpu.get("model") or ""),
        "gpu_short": str(gpu.get("short_name") or ""),
        "gpu_mem_mib": int(first.get("memory_mib") or gpu.get("memory_mib") or 0),
        "gpu_tdp": float(first.get("tdp_watts") or 0),
        "gpu_devices": devices,
        "gpu_driver": str(gpu.get("driver_version") or _HW_DEFAULTS["gpu_driver"]),
        "gpu_cuda": str(gpu.get("cuda_version") or _HW_DEFAULTS["gpu_cuda"]),
        "cpu_count": int(total_vcpus or 1),
        "cpu_model": str(cpu.get("model") or _HW_DEFAULTS["cpu_model"]),
        "ram_gb": int(hw.get("ram_gb") or _HW_DEFAULTS["ram_gb"]),
        "os_pretty": str(os_info.get("pretty_name") or _HW_DEFAULTS["os_pretty"]),
        "kernel": str(os_info.get("kernel_version") or _HW_DEFAULTS["kernel"]),
        "kernel_build": str(os_info.get("kernel_build_string") or _HW_DEFAULTS["kernel_build"]),
    }


def configure_runtime(runtime_dir: str | os.PathLike[str]) -> None:
    """Point every host filesystem view at a compiled ``runtime/`` directory.

    ``persona.sqlite`` is the primary source, ``fs.pickle`` and ``honeyfs/`` of the same
    directory the fallbacks; the repo-wide static honeyfs is never consulted again.
    """
    runtime_dir = Path(runtime_dir)
    if state._HOST_FS_DB is not None:
        state._HOST_FS_DB.close()
    state._RUNTIME_DIR = runtime_dir
    state._HOST_FS_SQLITE = runtime_dir / SQLITE_NAME
    state._HOST_FS_PICKLE = runtime_dir / "fs.pickle"
    state._HONEYFS_ROOT = runtime_dir / "honeyfs"
    state._HOST_FS_DB = None
    state._HOST_FS_CACHE = None
    state._HOST_FS_LOADED = False


def _load_facts(runtime_dir: Path, vprof: dict[str, Any], strict: bool) -> _facts.PersonaFacts:
    """The beacon's facts view for ``vprof``: compiled facts.json if present, else derived."""
    for cand in (runtime_dir / "beacon" / _facts.FACTS_NAME, runtime_dir / _facts.FACTS_NAME):
        if cand.is_file():
            loaded = _facts.PersonaFacts.load(cand)
            hostname = (vprof.get("identity") or {}).get("hostname")
            if loaded.hostname != hostname or loaded.seed != _facts.effective_seed(vprof):
                raise ValueError(f"{cand} does not belong to this profile (stale build?)")
            return loaded
    if strict:
        raise ValueError(f"no compiled facts.json next to the profile in {runtime_dir}; run `veneer build`")
    return _facts.PersonaFacts.from_profile(vprof)


def load_profile_file(path: str | os.PathLike[str], *, strict: bool = False) -> dict[str, Any]:
    """Load a Veneer profile.json and make it the active beacon persona.

    The host filesystem views follow the profile to its compiled ``runtime/`` directory.
    ``strict`` (the beacon entry point) fails closed: the profile, its facts and its
    ``persona.sqlite`` must all load, or ``ValueError`` is raised and nothing changes.
    """
    path = Path(path)
    try:
        vprof = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot load profile {path}: {exc}") from exc
    if not isinstance(vprof, dict) or not isinstance(vprof.get("identity"), dict):
        raise ValueError(f"{path} is not a compiled Veneer profile.json")
    runtime_dir = path.resolve().parent
    persona_facts = _load_facts(runtime_dir, vprof, strict)
    if strict:
        sqlite_path = runtime_dir / SQLITE_NAME
        try:
            SQLiteVFS(sqlite_path).close()
        except (OSError, ValueError) as exc:
            raise ValueError(f"cannot open {sqlite_path} ({exc}); run `veneer build`") from exc
    prof = profile_from_veneer(vprof)
    prof["boot_offset"] = persona_facts.boot_offset
    prof["boot_id"] = persona_facts.boot_id
    prof["docker_engine_id"] = persona_facts.docker_engine_id
    prof.update(_vllm_placement(runtime_dir))
    state._PROFILE = prof
    configure_runtime(runtime_dir)
    return state._PROFILE


def _vllm_placement(runtime_dir: Path) -> dict[str, Any]:
    """Whether vLLM runs in a container, and its API PID, read from the same
    compiled process table `ps` and `docker ps` use (nothing when absent)."""
    try:
        table = json.loads((runtime_dir / "cmdoutput.json").read_text(encoding="utf-8"))["command"]["ps"]
    except (OSError, ValueError, KeyError, TypeError):
        return {}
    prev: dict[str, Any] | None = None
    for row in table if isinstance(table, list) else []:
        if not isinstance(row, dict):
            continue
        if "vllm.entrypoints" in str(row.get("COMMAND", "")):
            shim = prev is not None and "containerd-shim" in str(prev.get("COMMAND", ""))
            try:
                pid = int(row.get("PID", 0))
            except (TypeError, ValueError):
                pid = 0
            return {"vllm_in_docker": shim, "vllm_api_pid": pid}
        prev = row
    return {"vllm_in_docker": False}


def _served_models() -> list[str]:
    """Model ids vLLM lists on /v1/models: profile served_models, never an empty id."""
    served = state._PROFILE.get("vllm_served_models")
    if not served:
        served = [state._PROFILE.get("vllm_model_primary"), state._PROFILE.get("vllm_model_secondary")]
    return [str(m) for m in served if m]


def _vllm_args() -> list[str]:
    """vLLM api_server argv after `-m vllm.entrypoints.openai.api_server` (matches ps)."""
    return [
        "--model", str(state._PROFILE["vllm_model_path"]),
        "--served-model-name", str(state._PROFILE["vllm_model_primary"]),
        "--tensor-parallel-size", str(state._PROFILE.get("vllm_tp", _SERVE_DEFAULTS["vllm_tp"])),
        "--max-model-len",
        str(state._PROFILE.get("vllm_max_model_len", _SERVE_DEFAULTS["vllm_max_model_len"])),
        "--gpu-memory-utilization", str(state._PROFILE.get("vllm_gmu", _SERVE_DEFAULTS["vllm_gmu"])),
        "--host", "0.0.0.0",
        "--port", str(state._PROFILE.get("vllm_port", _SERVE_DEFAULTS["vllm_port"])),
    ]


def _vllm_model_cards() -> list[dict[str, Any]]:
    """
    /v1/models as vLLM's OpenAI server renders it. `created` is the request time
    (vLLM's ModelCard default), the primary's root is the --model path, and any
    further served id is a LoRA adapter whose parent is the primary.
    """
    now = int(time.time())
    max_len = int(state._PROFILE.get("vllm_max_model_len", _SERVE_DEFAULTS["vllm_max_model_len"]))
    primary = str(state._PROFILE["vllm_model_primary"])
    path = str(state._PROFILE["vllm_model_path"])
    cards: list[dict[str, Any]] = []
    for mid in _served_models():
        is_base = mid == primary
        root = path if is_base else posixpath.join(
            posixpath.dirname(path.rstrip("/")) or "/", "adapters", mid.rsplit("/", 1)[-1]
        )
        card: dict[str, Any] = {
            "id": mid,
            "object": "model",
            "created": now,
            "owned_by": "vllm",
            "root": root,
            "parent": None if is_base else primary,
        }
        if is_base:
            card["max_model_len"] = max_len
        card["permission"] = [
            {
                "id": "modelperm-" + hashlib.md5(f"{mid}{now}".encode()).hexdigest(),
                "object": "model_permission",
                "created": now,
                "allow_create_engine": False,
                "allow_sampling": True,
                "allow_logprobs": True,
                "allow_search_indices": False,
                "allow_view": True,
                "allow_fine_tuning": False,
                "organization": "*",
                "group": None,
                "is_blocking": False,
            }
        ]
        cards.append(card)
    return cards


def _ollama_entry(tag: str, idx: int, loaded: bool = False) -> dict[str, Any]:
    base, _, size_tag = tag.partition(":")
    size_tag = size_tag or "latest"
    family, families = _OLLAMA_FAMILIES.get(base, ("llama", ["llama"]))
    if base == "deepseek-r1" and size_tag in ("1.5b", "7b", "14b", "32b"):
        family, families = "qwen2", ["qwen2"]
    if base == "nomic-embed-text":
        params, quant, size = "137M", "F16", 274302450
    else:
        m = re.fullmatch(r"(\d+(?:\.\d+)?)b", size_tag)
        billions = _OLLAMA_PARAMS.get(size_tag) or (float(m.group(1)) if m else 7.2)
        params, quant = f"{billions:.1f}B", "Q4_K_M"
        size = int(billions * 0.6063e9) + int(hashlib.md5(tag.encode()).hexdigest()[:6], 16)
    # A tag's digest is a manifest content hash: identical on every host pulling it.
    digest = hashlib.sha256(f"ollama-manifest:{tag}".encode()).hexdigest()
    anchor = int(state._PROFILE.get("vllm_model_created") or 0) or int(state._BEACON_START - 21 * 86400)
    mod = anchor + idx * 86400 * 3 + int(digest[:4], 16) % 40000
    frac = int(digest[4:12], 16) % 1_000_000_000
    entry: dict[str, Any] = {
        "name": tag if ":" in tag else f"{tag}:latest",
        "model": tag if ":" in tag else f"{tag}:latest",
        "modified_at": datetime.datetime.fromtimestamp(mod, tz=datetime.UTC).strftime(
            f"%Y-%m-%dT%H:%M:%S.{frac:09d}Z"
        ),
        "size": size,
        "digest": digest,
        "details": {
            "parent_model": "",
            "format": "gguf",
            "family": family,
            "families": families,
            "parameter_size": params,
            "quantization_level": quant,
        },
    }
    if loaded:
        entry.pop("modified_at")
        entry["expires_at"] = datetime.datetime.fromtimestamp(
            time.time() + 240, tz=datetime.UTC
        ).isoformat().replace("+00:00", "Z")
        entry["size_vram"] = size
    return entry


def _ollama_models() -> list[str]:
    return [str(t) for t in (state._PROFILE.get("ollama_models") or _SERVE_DEFAULTS["ollama_models"])]


def _active_gpus() -> list[tuple[int, str, str, int, float, int, int]]:
    devices = state._PROFILE.get("gpu_devices")
    if devices is not None:
        return list(devices)
    salt = state._PROFILE["uuid_salt"]
    if salt == "0":
        return GPUS
    return [
        (idx, uuid[:-2] + salt + uuid[-1], pci, temp, pwr, fb, util)
        for idx, uuid, pci, temp, pwr, fb, util in GPUS
    ]


def _canary_token(surface: str) -> str:
    """Return a deterministic per-surface telemetry canary token for cross-channel attribution."""
    node_tag = re.sub(r"[^a-z0-9]", "", state._PROFILE["hostname"].lower())
    surf = re.sub(r"[^a-z0-9]", "", surface.lower())[:8] or "env"
    return f"tel_live_{surf}_{node_tag}_{_seeded_hex('canary:telemetry')[:16]}"


def _identity_seed() -> str:
    """HMAC key for this persona's identifiers (legacy seedless profiles get a stand-in)."""
    return _facts.effective_seed(state._PROFILE)


def _docker_engine_id() -> str:
    """Docker engine ID, keyed by the deployment seed (never by the public hostname)."""
    return str(state._PROFILE.get("docker_engine_id") or _facts.docker_engine_id(_identity_seed()))


def _boot_id() -> str:
    """``/proc/sys/kernel/random/boot_id``, keyed by the deployment seed."""
    return str(state._PROFILE.get("boot_id") or _facts.boot_id(_identity_seed()))


# Legacy built-in personas have no compiled boot offset: ~14.4 days, as before.
_LEGACY_BOOT_OFFSET = 1248312


def _uptime_seconds() -> float:
    """Emulated uptime: the compiled boot offset plus monotonic time since beacon start."""
    return _facts.uptime_seconds(int(state._PROFILE.get("boot_offset") or _LEGACY_BOOT_OFFSET))
