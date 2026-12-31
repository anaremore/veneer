"""Fake Docker image/container state: tar loading, built-ins and lookups."""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import json
import lzma
import re
import tarfile
from typing import Any, BinaryIO

from . import state
from .eventlog import _utc_now_iso
from .hostfs import _binds_to_mounts
from .limits import (
    _DOCKER_CONFIG_KEYS,
    _DOCKER_MAX_JSON_BYTES,
    _DOCKER_MAX_TAR_EXTENSION,
    _DOCKER_MAX_TAR_MEMBERS,
    _DOCKER_SHELLS,
    _DOCKER_SHORT_UTILITIES,
    _IMAGE_REF_RE,
    _TAR_EXTENSION_TYPES,
)
from .persona import _seeded_hex, _vllm_args


def _evict_oldest(store: dict[str, Any], cap: int) -> None:
    """Drop the oldest entries beyond ``cap`` (call with the store's lock held)."""
    while len(store) > cap:
        store.pop(next(iter(store)), None)


def _valid_image_ref(ref: str) -> bool:
    return _IMAGE_REF_RE.fullmatch(ref) is not None


def _remember_image_ref(ref: str) -> None:
    """Record a pulled/loaded image reference, bounded in count and length."""
    if not _valid_image_ref(ref):
        return
    with state._DOCKER_LOCK:
        if ref not in state._DOCKER_PULLED_IMAGES:
            for old in list(state._DOCKER_PULLED_IMAGES - state._BUILTIN_IMAGE_REFS):
                if len(state._DOCKER_PULLED_IMAGES) < state._DOCKER_MAX_PULLED:
                    break
                state._DOCKER_PULLED_IMAGES.discard(old)
        state._DOCKER_PULLED_IMAGES.add(ref)


def _str_slice(val: Any) -> list[str] | None:
    """Docker's strslice: null, a string (one argument) or a list of strings.

    Raises ValueError with the daemon's message for anything else.
    """
    if val is None:
        return None
    if isinstance(val, str):
        return [val]
    bad = val
    if isinstance(val, list):
        bad = next((x for x in val if not isinstance(x, str)), None)
        if bad is None:
            return [x for x in val if x is not None]
    kind = (
        "bool" if isinstance(bad, bool)
        else "number" if isinstance(bad, (int, float))
        else "array" if isinstance(bad, list)
        else "object"
    )
    raise ValueError(f"json: cannot unmarshal {kind} into Go value of type string")


def _norm_tar_path(name: str) -> str:
    return name.removeprefix("./").lstrip("/")


class _BoundedReader:
    """Read-only stream over an uploaded tarball yielding at most ``limit`` decompressed bytes."""

    def __init__(self, data: bytes | BinaryIO, limit: int) -> None:
        self._left = limit
        self._xz: lzma.LZMADecompressor | None = None
        if isinstance(data, bytes | bytearray | memoryview):
            self._src: Any = io.BytesIO(bytes(data))
            head = bytes(data[:6])
        else:  # a seekable binary file (a streamed capture): sniff the magic, then rewind
            self._src = data
            self._src.seek(0)
            head = self._src.read(6)
            self._src.seek(0)
        if head.startswith(b"\x1f\x8b"):
            self._src = gzip.GzipFile(fileobj=self._src)
        elif head.startswith(b"BZh"):
            self._src = bz2.BZ2File(self._src)
        elif head.startswith(b"\xfd7zXZ\x00"):
            # LZMAFile has no memory limit, and an .xz header may ask for a 4 GiB dictionary.
            self._xz = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=64 * 1024 * 1024)

    def _read_xz(self, dec: lzma.LZMADecompressor, n: int) -> bytes:
        while not dec.eof:
            chunk = self._src.read(65536) if dec.needs_input else b""
            if dec.needs_input and not chunk:
                break
            out = dec.decompress(chunk, max_length=n)
            if out:
                return out
        return b""

    def read(self, size: int = -1) -> bytes:
        n = min(size if size > 0 else 65536, 1024 * 1024)
        data = self._read_xz(self._xz, n) if self._xz is not None else self._src.read(n)
        self._left -= len(data)
        if self._left < 0:
            raise tarfile.ReadError("decompressed size limit exceeded")
        return data


class _BoundedTarInfo(tarfile.TarInfo):
    """TarInfo refusing extension headers (``L``/``K``/``x``/``g``), which tarfile buffers whole."""

    def _proc_member(self, tar: Any) -> tarfile.TarInfo:
        if self.size < 0:
            raise tarfile.ReadError("negative member size")
        if self.type in _TAR_EXTENSION_TYPES:
            used = getattr(tar, "_extension_bytes", 0) + self.size
            if self.size > _DOCKER_MAX_TAR_EXTENSION or used > 16 * _DOCKER_MAX_TAR_EXTENSION:
                raise tarfile.ReadError("oversized extension header")
            tar._extension_bytes = used
        return super()._proc_member(tar)  # type: ignore[misc]


def _str_list(val: Any) -> list[str] | None:
    """An image config's list field with junk entries dropped; None when it is not a list."""
    if isinstance(val, str):
        return [val]
    return [x for x in val if isinstance(x, str)] if isinstance(val, list) else None


def _parse_docker_load_tar(tar_bytes: bytes | BinaryIO) -> list[dict[str, Any]]:
    """Parse a docker-save tarball (bytes or a seekable file) without extracting or executing.

    One forward pass: layers are skipped, only small JSON members are kept in memory.
    """
    if isinstance(tar_bytes, bytes | bytearray | memoryview):
        if not tar_bytes:
            return []
    else:
        tar_bytes.seek(0, io.SEEK_END)
        if tar_bytes.tell() == 0:
            return []
    sizes: dict[str, int] = {}
    blobs: dict[str, bytes] = {}
    kept = 0
    try:
        stream: Any = _BoundedReader(tar_bytes, state._DOCKER_MAX_UNPACKED_BYTES)
        with tarfile.open(fileobj=stream, mode="r|", tarinfo=_BoundedTarInfo) as tf:
            for _ in range(_DOCKER_MAX_TAR_MEMBERS):
                member = tf.next()
                if member is None:
                    break
                tf.members = []  # tarfile would otherwise keep every attacker-sized header
                if not member.isfile():
                    continue
                name = _norm_tar_path(member.name)
                sizes[name] = member.size
                if not 0 < member.size <= _DOCKER_MAX_JSON_BYTES or kept > 16 * _DOCKER_MAX_JSON_BYTES:
                    continue
                fobj = tf.extractfile(member)
                data = fobj.read(_DOCKER_MAX_JSON_BYTES) if fobj is not None else b""
                if data.lstrip()[:1] in (b"{", b"["):
                    blobs[name] = data
                    kept += len(data)

        manifest = json.loads(blobs.get("manifest.json", b"[]").decode("utf-8", errors="replace"))
        if not isinstance(manifest, list):
            return []
        records: list[dict[str, Any]] = []
        for entry in manifest[:32]:
            if not isinstance(entry, dict):
                continue
            cfg_bytes = blobs.get(_norm_tar_path(str(entry.get("Config") or "")))
            if cfg_bytes is None:
                continue
            cfg_json = json.loads(cfg_bytes.decode("utf-8", errors="replace"))
            if not isinstance(cfg_json, dict):
                continue
            raw_tags = entry.get("RepoTags")
            repo_tags = (
                [t for t in raw_tags[:32] if isinstance(t, str) and _valid_image_ref(t)]
                if isinstance(raw_tags, list)
                else []
            )
            layers = entry.get("Layers") if isinstance(entry.get("Layers"), list) else []
            total_size = sum(sizes.get(_norm_tar_path(str(lp)), 0) for lp in layers[:512])
            inner_cfg = cfg_json.get("config") if isinstance(cfg_json.get("config"), dict) else {}
            cfg_out = {k: inner_cfg.get(k) for k in _DOCKER_CONFIG_KEYS}
            for key in ("Env", "Cmd", "Entrypoint"):
                cfg_out[key] = _str_list(cfg_out[key])
            rootfs = cfg_json.get("rootfs") if isinstance(cfg_json.get("rootfs"), dict) else {}
            diff_ids = rootfs.get("diff_ids") if isinstance(rootfs.get("diff_ids"), list) else []
            records.append(
                {
                    "Id": "sha256:" + hashlib.sha256(cfg_bytes).hexdigest(),
                    "RepoTags": repo_tags,
                    "RepoDigests": [],
                    "Created": str(cfg_json.get("created") or ""),
                    "Architecture": str(cfg_json.get("architecture") or "amd64"),
                    "Os": str(cfg_json.get("os") or "linux"),
                    "Size": total_size,
                    "Config": cfg_out,
                    "RootFS": {"Type": "layers", "Layers": list(diff_ids)},
                }
            )
        return records
    except Exception:  # noqa: BLE001 - hostile tarball: any parse failure means "no usable image"
        return []


def _normalize_image_ref(ref: str) -> str:
    if not ref or ref.startswith("sha256:"):
        return ref
    if ":" not in ref.rsplit("/", 1)[-1]:
        return f"{ref}:latest"
    return ref


def _builtin_images() -> list[dict[str, Any]]:
    return [
        {
            "Id": f"sha256:{_seeded_hex('image:vllm')}",
            "RepoTags": ["nvcr.io/nvidia/vllm:24.09-py3"],
            "RepoDigests": [],
            "Created": "2024-09-28T11:20:00Z",
            "Architecture": "amd64",
            "Os": "linux",
            "Size": 18421094400,
            "Config": {
                "Env": [
                    "PATH=/usr/local/nvidia/bin:/usr/local/cuda/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                    "CUDA_VERSION=12.6.1",
                ],
                "Cmd": ["python3", "-m", "vllm.entrypoints.openai.api_server"],
                "Entrypoint": None,
                "WorkingDir": "/workspace",
                "User": "",
                "Labels": None,
                "ExposedPorts": {"8000/tcp": {}},
                "Volumes": None,
            },
            "RootFS": {
                "Type": "layers",
                "Layers": [f"sha256:{_seeded_hex('layer:vllm')}"],
            },
        },
        {
            "Id": f"sha256:{_seeded_hex('image:dcgm')}",
            "RepoTags": ["nvcr.io/nvidia/k8s/dcgm-exporter:3.3.8"],
            "RepoDigests": [],
            "Created": "2024-08-15T06:45:00Z",
            "Architecture": "amd64",
            "Os": "linux",
            "Size": 1248912000,
            "Config": {
                "Env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],
                "Cmd": ["/usr/local/dcgm/dcgm-exporter"],
                "Entrypoint": None,
                "WorkingDir": "/",
                "User": "",
                "Labels": None,
                "ExposedPorts": {"9400/tcp": {}},
                "Volumes": None,
            },
            "RootFS": {
                "Type": "layers",
                "Layers": [f"sha256:{_seeded_hex('layer:dcgm')}"],
            },
        },
    ]


def _pulled_image_record(tag: str) -> dict[str, Any]:
    digest = hashlib.sha256(f"{state._PROFILE['hostname']}:{tag}".encode()).hexdigest()
    return {
        "Id": f"sha256:{digest}",
        "RepoTags": [tag],
        "RepoDigests": [],
        "Created": "2025-01-10T00:00:00Z",
        "Architecture": "amd64",
        "Os": "linux",
        "Size": 7812096,
        "Config": {
            "Env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"],
            "Cmd": ["/bin/sh"],
            "Entrypoint": None,
            "WorkingDir": "",
            "User": "",
            "Labels": None,
            "ExposedPorts": None,
            "Volumes": None,
        },
        "RootFS": {"Type": "layers", "Layers": [f"sha256:{digest}"]},
    }


def _all_docker_images() -> list[dict[str, Any]]:
    imgs = _builtin_images()
    covered_tags: set[str] = set()
    covered_ids: set[str] = set()
    for img in imgs:
        covered_ids.add(img["Id"].lower())
        covered_tags.update(img.get("RepoTags") or [])
    with state._DOCKER_LOCK:
        loaded = list(state._DOCKER_IMAGES.values())
        pulled = sorted(state._DOCKER_PULLED_IMAGES)
    for img in loaded:
        imgs.append(img)
        covered_ids.add(img["Id"].lower())
        covered_tags.update(img.get("RepoTags") or [])
    for tag in pulled:
        if tag in covered_tags or tag.lower() in covered_ids:
            continue
        if tag.startswith("sha256:") or re.fullmatch(r"[0-9a-f]{12}", tag):
            continue
        imgs.append(_pulled_image_record(tag))
    return imgs


def _resolve_image(ref: str) -> dict[str, Any] | None:
    if not ref:
        return None
    images = _all_docker_images()
    # 1. Exact tag, with implicit :latest when ref has no tag
    candidates = [ref]
    norm = _normalize_image_ref(ref)
    if norm != ref:
        candidates.append(norm)
    for cand in candidates:
        for img in images:
            if cand in (img.get("RepoTags") or []):
                return img
    # 2. sha256:<full id> or bare full 64-hex id
    hex_ref = ref[7:] if ref.startswith("sha256:") else ref
    hex_low = hex_ref.lower()
    if re.fullmatch(r"[0-9a-f]{64}", hex_low):
        full_id = f"sha256:{hex_low}"
        for img in images:
            if img.get("Id", "").lower() == full_id:
                return img
        return None
    # 3. Unique hex id prefix
    if re.fullmatch(r"[0-9a-f]+", hex_low):
        prefix = f"sha256:{hex_low}"
        matches = [img for img in images if img.get("Id", "").lower().startswith(prefix)]
        if len(matches) == 1:
            return matches[0]
    return None


def _builtin_containers() -> list[dict[str, Any]]:
    builtins = _all_builtin_containers()
    if state._PROFILE.get("vllm_in_docker") is False:
        # vLLM runs on the host in this persona's process table: no container.
        builtins = [b for b in builtins if b["Id"] != _seeded_hex("container:vllm")]
    return builtins


def _all_builtin_containers() -> list[dict[str, Any]]:
    return [
        {
            "Id": _seeded_hex("container:vllm"),
            "Name": f"/{state._PROFILE['vllm_container']}",
            "Created": _utc_now_iso(state._VLLM_STARTED - 41),
            "State": {"Status": "running", "Running": True, "Pid": int(state._PROFILE.get("vllm_api_pid") or 4182), "StartedAt": _utc_now_iso(state._VLLM_STARTED)},
            "Image": f"sha256:{_seeded_hex('image:vllm')}",
            "Config": {
                "Image": "nvcr.io/nvidia/vllm:24.09-py3",
                "Env": [
                    "CUDA_VISIBLE_DEVICES="
                    + ",".join(str(i) for i in range(int(state._PROFILE.get("vllm_tp", 4)))),
                    "HF_HOME=/raid/cache/huggingface",
                    f"VLLM_PORT={state._PROFILE.get('vllm_port', 8000)}",
                ],
                "Cmd": [
                    "python3",
                    "-m",
                    "vllm.entrypoints.openai.api_server",
                    *_vllm_args(),
                ],
            },
            "HostConfig": {
                "Runtime": "nvidia",
                "Binds": ["/raid/models:/raid/models:ro"],
                "Privileged": False,
                "PidMode": "",
                "NetworkMode": "bridge",
                "CgroupnsMode": "private",
            },
            "Mounts": _binds_to_mounts(["/raid/models:/raid/models:ro"]),
            "_builtin": True,
            "_started_ts": state._VLLM_STARTED,
            "_created_ts": state._VLLM_STARTED - 41,
        },
        {
            "Id": _seeded_hex("container:dcgm"),
            "Name": "/dcgm-exporter",
            "Created": _utc_now_iso(state._DCGM_STARTED - 6),
            "State": {"Status": "running", "Running": True, "Pid": 2891, "StartedAt": _utc_now_iso(state._DCGM_STARTED)},
            "Image": f"sha256:{_seeded_hex('image:dcgm')}",
            "Config": {
                "Image": "nvcr.io/nvidia/k8s/dcgm-exporter:3.3.8",
                "Cmd": ["/usr/local/dcgm/dcgm-exporter"],
            },
            "HostConfig": {
                "Runtime": "nvidia",
                "Binds": [],
                "Privileged": False,
                "PidMode": "",
                "NetworkMode": "bridge",
                "CgroupnsMode": "private",
            },
            "Mounts": [],
            "_builtin": True,
            "_started_ts": state._DCGM_STARTED,
            "_created_ts": state._DCGM_STARTED - 6,
        },
    ]


def _resolve_container(ref: str) -> tuple[str | None, dict[str, Any] | None, bool]:
    """Resolve container ref by full id, name (with or without '/'), or unique id prefix.

    Returns ``(container_id, record, is_builtin)`` or ``(None, None, False)``.
    """
    if not ref:
        return None, None, False
    clean = ref.lstrip("/")
    if not clean:
        return None, None, False
    all_recs: list[tuple[str, dict[str, Any], bool]] = [
        (b["Id"], b, True) for b in _builtin_containers()
    ]
    with state._DOCKER_LOCK:
        all_recs.extend((cid, rec, False) for cid, rec in state._DOCKER_CONTAINERS.items())
    # 1. Full ID match
    for cid, rec, is_bi in all_recs:
        if cid == clean:
            return cid, rec, is_bi
    # 2. Exact name match (with or without leading /)
    for cid, rec, is_bi in all_recs:
        if str(rec.get("Name", "")).lstrip("/") == clean:
            return cid, rec, is_bi
    # 3. Unique hex ID prefix match
    low = clean.lower()
    if re.fullmatch(r"[0-9a-f]+", low):
        matches = [(cid, rec, is_bi) for cid, rec, is_bi in all_recs if cid.lower().startswith(low)]
        if len(matches) == 1:
            return matches[0]
    return None, None, False


def _merge_env(base_env: list[str] | None, extra_env: list[str] | None) -> list[str]:
    merged: list[str] = []
    idx_by_key: dict[str, int] = {}
    for item in list(base_env or []) + list(extra_env or []):
        s = str(item)
        key = s.split("=", 1)[0]
        if key in idx_by_key:
            merged[idx_by_key[key]] = s
        else:
            idx_by_key[key] = len(merged)
            merged.append(s)
    return merged


def _is_short_lived_cmd(cmd: Any, entrypoint: Any = None) -> bool:
    parts: list[str] = []
    if isinstance(entrypoint, list):
        parts.extend(str(x) for x in entrypoint)
    elif isinstance(entrypoint, str) and entrypoint:
        parts.append(entrypoint)
    if isinstance(cmd, list):
        parts.extend(str(x) for x in cmd)
    elif isinstance(cmd, str) and cmd:
        parts.append(cmd)
    if not parts:
        return False
    cmd_txt = " ".join(parts).lower()
    if any(k in cmd_txt for k in ("sleep", "tail", "vllm", "dcgm", "infinity")):
        return False
    exe = parts[0].rsplit("/", 1)[-1].lower()
    if exe in _DOCKER_SHELLS and "-c" in parts[1:]:
        return True
    if exe == "busybox" and len(parts) >= 3 and parts[1].lower() in _DOCKER_SHELLS and "-c" in parts[2:]:
        return True
    return exe in _DOCKER_SHORT_UTILITIES


def _human_duration(seconds: float) -> str:
    """docker/go-units HumanDuration, as used in `docker ps` Status."""
    sec = int(seconds)
    if sec < 1:
        return "Less than a second"
    if sec == 1:
        return "1 second"
    if sec < 60:
        return f"{sec} seconds"
    mins = sec // 60
    if mins == 1:
        return "About a minute"
    if mins < 60:
        return f"{mins} minutes"
    hrs = int(seconds / 3600 + 0.5)
    if hrs == 1:
        return "About an hour"
    if hrs < 48:
        return f"{hrs} hours"
    if hrs < 24 * 7 * 2:
        return f"{hrs // 24} days"
    if hrs < 24 * 30 * 2:
        return f"{hrs // 24 // 7} weeks"
    if hrs < 24 * 365 * 2:
        return f"{hrs // 24 // 30} months"
    return f"{int(seconds / 3600) // 24 // 365} years"
