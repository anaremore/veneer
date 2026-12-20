"""Docker Engine API emulation."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import random
import re
import secrets
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any, BinaryIO

from .. import state
from ..docker_state import (
    _all_docker_images,
    _builtin_containers,
    _evict_oldest,
    _human_duration,
    _is_short_lived_cmd,
    _merge_env,
    _normalize_image_ref,
    _parse_docker_load_tar,
    _pulled_image_record,
    _remember_image_ref,
    _resolve_container,
    _resolve_image,
    _str_slice,
    _valid_image_ref,
)
from ..eventlog import _clip_log_val, _iso_to_epoch, _utc_now_iso, log_event
from ..hostfs import _binds_to_mounts, _container_scope, _synth_tmp_drop_scope
from ..http_base import _go_json_error, _QuietBaseHandler
from ..limits import URL_RE
from ..persona import _cpu_count, _docker_engine_id, _gpu_count, _hw, _ram_bytes
from ..shell_engine import _container_argv, _synthesize_docker_logs

# Upload bytes copied per read while streaming a capture to disk.
_UPLOAD_CHUNK = 1024 * 1024
# Captures land here when no capture directory is writable (spills to disk past 8 MiB).
_SPOOL_BYTES = 8 * 1024 * 1024


def _capture_dirs() -> list[Path]:
    """Beacon-owned capture directories, most preferred first."""
    dirs = [Path(state._CAPTURE_DIR)] if state._CAPTURE_DIR is not None else []
    dirs.append(state._LOG_PATH.parent / "docker_captures")
    return dirs


def _open_capture() -> tuple[BinaryIO, Path | None, Path | None]:
    """A temp file inside the first usable capture dir: ``(file, temp path, dir)``."""
    for cap_dir in _capture_dirs():
        try:
            cap_dir.mkdir(parents=True, exist_ok=True)
            fd, name = tempfile.mkstemp(prefix=".upload-", dir=cap_dir)
        except OSError:
            continue
        return os.fdopen(fd, "w+b"), Path(name), cap_dir
    return tempfile.SpooledTemporaryFile(max_size=_SPOOL_BYTES), None, None  # type: ignore[return-value]


def _capture_usage(cap_dir: Path) -> tuple[int, int]:
    """``(files, bytes)`` of finished captures in ``cap_dir`` (temp uploads excluded)."""
    files = used = 0
    with os.scandir(cap_dir) as it:
        for entry in it:
            if entry.name.startswith(".") or not entry.is_file(follow_symlinks=False):
                continue
            files += 1
            used += entry.stat(follow_symlinks=False).st_size
    return files, used


def _keep_capture(tmp_path: Path, cap_dir: Path, sha: str, size: int) -> str:
    """Promote a finished upload to ``<cap_dir>/<sha256>`` within quota; returns the saved path."""
    saved = ""
    try:
        if sha and size:
            final = cap_dir / sha
            if final.exists():
                saved = str(final)
            else:
                files, used = _capture_usage(cap_dir)
                if files < state._CAPTURE_MAX_FILES and used + size <= state._CAPTURE_QUOTA_BYTES:
                    os.replace(tmp_path, final)
                    saved = str(final)
    except OSError:
        saved = ""
    with contextlib.suppress(OSError):
        tmp_path.unlink(missing_ok=True)
    return saved


class DockerAPIHandler(_QuietBaseHandler):
    server_version = "Docker/27.3.1 (linux)"
    error_style = "docker"
    unsupported_method_status = 404
    service_name = "docker_2375"
    service_headers = (
        ("Api-Version", "1.47"),
        ("Docker-Experimental", "false"),
        ("Ostype", "linux"),
    )
    json_compact = True

    def do_HEAD(self) -> None:
        if not re.fullmatch(r"(?:/v\d+\.\d+)?/_ping", self.path.split("?", 1)[0]):
            super().do_HEAD()
            return
        log_event(
            {
                "service": "docker_2375",
                "src_ip": self.client_address[0],
                "method": "HEAD",
                "path": self.path,
                "user_agent": self.headers.get("User-Agent", ""),
            }
        )
        self._send_ping(b"")

    def _send_ping(self, body: bytes) -> None:
        self._send_bytes(
            200,
            body,
            "text/plain; charset=utf-8",
            (("Cache-Control", "no-cache, no-store, must-revalidate"), ("Pragma", "no-cache")),
        )

    def do_GET(self) -> None:
        if self._handle_websocket_capture("docker_2375"):
            return
        src_ip = self.client_address[0]
        log_event(
            {
                "service": "docker_2375",
                "src_ip": src_ip,
                "method": "GET",
                "path": self.path,
                "user_agent": self.headers.get("User-Agent", ""),
            }
        )
        p = self.path.split("?", 1)[0]
        if self._handle_mcp_get("docker_2375"):
            return
        # Strip optional /v1.xx prefix
        p_norm = re.sub(r"^/v\d+\.\d+", "", p)
        if p_norm == "/_ping":
            self._send_ping(b"OK")
            return
        if p_norm == "/version":
            self._send_json(
                200,
                {
                    "Version": "27.3.1",
                    "ApiVersion": "1.47",
                    "MinAPIVersion": "1.24",
                    "Os": "linux",
                    "Arch": "amd64",
                    "KernelVersion": str(_hw("kernel")),
                },
            )
            return
        if p_norm == "/info":
            self._send_json(
                200,
                {
                    "ID": _docker_engine_id(),
                    "Containers": 2,
                    "ContainersRunning": 2,
                    "Images": 6,
                    "Driver": "overlay2",
                    "NCPU": _cpu_count(),
                    "MemTotal": _ram_bytes(),
                    "Name": state._PROFILE["hostname"],
                    "OperatingSystem": str(_hw("os_pretty")),
                    "OSType": "linux",
                    "Architecture": "x86_64",
                    "ServerVersion": "27.3.1",
                    "Runtimes": (
                        {"nvidia": {"path": "nvidia-container-runtime"}, "runc": {"path": "runc"}}
                        if _gpu_count()
                        else {"runc": {"path": "runc"}}
                    ),
                    "DefaultRuntime": "nvidia" if _gpu_count() else "runc",
                },
            )
            return
        if p_norm == "/containers/json":
            qs = self.path.split("?", 1)[1] if "?" in self.path else ""
            params = urllib.parse.parse_qs(qs)
            show_all = params.get("all", [""])[0].lower() in ("1", "true", "yes")
            now = time.time()
            out: list[dict[str, Any]] = []
            for b in _builtin_containers():
                cfg = b.get("Config") or {}
                cmd_parts = list(cfg.get("Entrypoint") or []) + list(cfg.get("Cmd") or [])
                out.append(
                    {
                        "Id": b["Id"],
                        "Names": [b["Name"]],
                        "Image": cfg.get("Image", ""),
                        "ImageID": b.get("Image", ""),
                        "Command": " ".join(str(x) for x in cmd_parts),
                        "Created": int(b["_created_ts"]),
                        "State": "running",
                        "Status": f"Up {_human_duration(now - float(b['_started_ts']))}",
                    }
                )
            with state._DOCKER_LOCK:
                recs = [dict(rec) for rec in state._DOCKER_CONTAINERS.values()]
            for rec in recs:
                st = rec.get("State") or {}
                state_str = str(st.get("Status") or "created")
                if not show_all and state_str != "running":
                    continue
                cfg = rec.get("Config") or {}
                cmd_parts = list(cfg.get("Entrypoint") or []) + list(cfg.get("Cmd") or [])
                if state_str == "running":
                    status_str = f"Up {_human_duration(now - float(rec.get('_started_ts', now)))}"
                elif state_str == "exited":
                    ec = int(st.get("ExitCode", 0))
                    status_str = f"Exited ({ec}) {_human_duration(now - float(rec.get('_finished_ts', now)))} ago"
                else:
                    status_str = "Created"
                out.append(
                    {
                        "Id": rec["Id"],
                        "Names": [rec["Name"]],
                        "Image": cfg.get("Image", ""),
                        "ImageID": rec.get("Image", ""),
                        "Command": " ".join(str(x) for x in cmd_parts),
                        "Created": int(rec.get("_created_ts", now)),
                        "State": state_str,
                        "Status": status_str,
                    }
                )
            self._send_json(200, out)
            return
        if p_norm == "/images/json":
            imgs = [
                {
                    "Id": img["Id"],
                    "RepoTags": img.get("RepoTags") or [],
                    "RepoDigests": img.get("RepoDigests") or [],
                    "Created": _iso_to_epoch(img.get("Created")),
                    "Size": int(img.get("Size") or 0),
                }
                for img in _all_docker_images()
            ]
            self._send_json(200, imgs)
            return
        if p_norm.startswith("/images/") and p_norm.endswith("/json"):
            raw_name = p_norm[len("/images/") : -len("/json")].strip("/")
            img_name = urllib.parse.unquote(raw_name)
            img = _resolve_image(img_name)
            if not img:
                self._send_json(
                    404, {"message": f"No such image: {_normalize_image_ref(img_name)}"}
                )
                return
            self._send_json(200, img)
            return
        if p_norm.startswith("/containers/") and p_norm.endswith("/json"):
            cref = urllib.parse.unquote(p_norm[len("/containers/") : -len("/json")].strip("/"))
            _cid, rec, _is_bi = _resolve_container(cref)
            if not rec:
                self._send_json(404, {"message": f"No such container: {cref}"})
                return
            with state._DOCKER_LOCK:
                shown = {k: v for k, v in rec.items() if not k.startswith("_")}
            self._send_json(200, shown)
            return
        if p_norm.startswith("/containers/") and p_norm.endswith("/logs"):
            cref = urllib.parse.unquote(p_norm[len("/containers/") : -len("/logs")].strip("/"))
            _cid, rec, is_bi = _resolve_container(cref)
            if not rec:
                self._send_json(404, {"message": f"No such container: {cref}"})
                return
            if is_bi:
                self._send_bytes(200, b"", "text/plain")
                return
            cmd_val = _container_argv(rec.get("Config"))
            tty_val = bool(rec.get("Config", {}).get("Tty", False))
            payload = _synthesize_docker_logs(cmd_val, tty=tty_val, container=rec)
            self._send_bytes(
                200,
                payload,
                "application/vnd.docker.raw-stream" if tty_val else "application/vnd.docker.multiplexed-stream",
            )
            return
        self._send_json(404, {"message": "page not found"})

    def do_DELETE(self) -> None:
        src_ip = self.client_address[0]
        log_event(
            {
                "service": "docker_2375",
                "event": "docker_delete",
                "src_ip": src_ip,
                "method": "DELETE",
                "path": self.path,
                "user_agent": self.headers.get("User-Agent", ""),
            }
        )
        p_norm = re.sub(r"^/v\d+\.\d+", "", self.path.split("?", 1)[0])
        if p_norm.startswith("/containers/"):
            cref = urllib.parse.unquote(p_norm[len("/containers/") :].strip("/"))
            cid, rec, is_bi = _resolve_container(cref)
            if not rec:
                self._send_json(404, {"message": f"No such container: {cref}"})
                return
            if not is_bi and cid is not None:
                with state._DOCKER_LOCK:
                    state._DOCKER_CONTAINERS.pop(cid, None)
                _synth_tmp_drop_scope(_container_scope(cid))
        self._send_bytes(204, b"", "text/plain")

    def _stream_upload(self, out: BinaryIO, max_bytes: int) -> tuple[int, str]:
        """Copy the request body into ``out`` (at most ``max_bytes``), hashing as it goes.

        Same framing/timeout rules as ``_read_body_stream``, but nothing is buffered whole.
        """
        digest = hashlib.sha256()
        size = 0
        body = self._body
        if body is None:
            return 0, digest.hexdigest()
        deadline = time.monotonic() + state._UPLOAD_MAX_SECONDS
        while size < max_bytes and not body.done:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                body._fail()
                break
            chunk = body.read(min(_UPLOAD_CHUNK, max_bytes - size), seconds=remaining)
            if not chunk:
                break
            digest.update(chunk)
            out.write(chunk)
            size += len(chunk)
        if not body.done and size >= max_bytes:
            body.read(1)  # a chunked body exactly at the cap still has its terminator to read
        if body.bad or not body.done:
            self.close_connection = True
        return size, digest.hexdigest()

    def _load_image(self, src_ip: str) -> None:
        """Capture a `docker load` tarball and register the images it describes.

        The upload streams into the beacon's capture directory under a temporary name while
        its SHA-256 is computed incrementally; it is kept as ``<dir>/<sha256>`` when the
        directory's byte/file quota allows, and parsed from disk (never held in memory twice).
        """
        out, tmp_path, cap_dir = _open_capture()
        saved, size, sha = "", 0, ""
        try:
            size, sha = self._stream_upload(out, state._UPLOAD_MAX_BYTES)
            truncated = self.close_connection and self._body is not None and (self._body.bad or not self._body.done)
            out.flush()
            parsed_imgs = _parse_docker_load_tar(out) if size else []
        finally:
            out.close()  # before any rename: Windows cannot replace an open file
            if tmp_path is not None and cap_dir is not None:
                saved = _keep_capture(tmp_path, cap_dir, sha, size)
        if parsed_imgs:
            resp_lines: list[str] = []
            all_tags: list[str] = []
            for img_rec in parsed_imgs:
                img_id = img_rec["Id"]
                with state._DOCKER_LOCK:
                    existing_img = state._DOCKER_IMAGES.get(img_id)
                    if existing_img:
                        merged_tags = list(existing_img.get("RepoTags") or [])
                        for t in img_rec.get("RepoTags") or []:
                            if t not in merged_tags:
                                merged_tags.append(t)
                        img_rec["RepoTags"] = merged_tags[:64]
                    state._DOCKER_IMAGES[img_id] = img_rec
                    _evict_oldest(state._DOCKER_IMAGES, 100)
                tags = img_rec.get("RepoTags") or []
                if tags:
                    for t in tags:
                        _remember_image_ref(t)
                        all_tags.append(t)
                        resp_lines.append(
                            json.dumps({"stream": f"Loaded image: {t}\n"}, separators=(",", ":"))
                            + "\r\n"
                        )
                else:
                    resp_lines.append(
                        json.dumps({"stream": f"Loaded image ID: {img_id}\n"}, separators=(",", ":"))
                        + "\r\n"
                    )
            first = parsed_imgs[0]
            first_cfg = first.get("Config") or {}
            log_event(
                {
                    "service": "docker_2375",
                    "event": "docker_image_load",
                    "src_ip": src_ip,
                    "method": "POST",
                    "path": self.path,
                    "user_agent": self.headers.get("User-Agent", ""),
                    "size": size,
                    "truncated": truncated,
                    "sha256": sha,
                    "saved_path": saved,
                    "repo_tags": _clip_log_val(all_tags, max_items=20, max_str=200),
                    "image_id": str(first["Id"])[:128],
                    "image_cmd": _clip_log_val(first_cfg.get("Cmd")),
                    "image_entrypoint": _clip_log_val(first_cfg.get("Entrypoint")),
                    "image_env": _clip_log_val(first_cfg.get("Env")),
                }
            )
            self._send_bytes(200, "".join(resp_lines).encode(), "application/json")
            return
        _remember_image_ref(sha[:12])
        _remember_image_ref(f"sha256:{sha}")
        if size:
            fallback_rec = _pulled_image_record(f"sha256:{sha}")
            fallback_rec.update({"Id": f"sha256:{sha}", "RepoTags": [], "Size": size,
                                 "Created": _utc_now_iso()})
            with state._DOCKER_LOCK:
                state._DOCKER_IMAGES[fallback_rec["Id"]] = fallback_rec
                _evict_oldest(state._DOCKER_IMAGES, 100)
        log_event(
            {
                "service": "docker_2375",
                "event": "docker_image_load",
                "src_ip": src_ip,
                "method": "POST",
                "path": self.path,
                "user_agent": self.headers.get("User-Agent", ""),
                "size": size,
                "truncated": truncated,
                "sha256": sha,
                "saved_path": saved,
                "repo_tags": [],
                "image_id": "",
                "image_cmd": None,
                "image_entrypoint": None,
                "image_env": None,
            }
        )
        self._send_bytes(
            200,
            f'{{"stream":"Loaded image ID: sha256:{sha}\\n"}}\r\n'.encode(),
            "application/json",
        )

    def do_POST(self) -> None:
        src_ip = self.client_address[0]
        p_norm = re.sub(r"^/v\d+\.\d+", "", self.path.split("?", 1)[0])
        if p_norm.rstrip("/") in ("/mcp", "/jsonrpc") and self._handle_mcp_post("docker_2375", self._read_body()):
            return
        if p_norm.endswith("/images/load"):
            if not state._UPLOAD_SLOTS.acquire(timeout=state._UPLOAD_SLOT_WAIT):
                log_event(
                    {
                        "service": "docker_2375",
                        "event": "docker_image_load_busy",
                        "src_ip": src_ip,
                        "method": "POST",
                        "path": self.path,
                        "user_agent": self.headers.get("User-Agent", ""),
                    }
                )
                self.close_connection = True
                self._send_json(
                    500,
                    {"message": "Error processing tar file(exit status 1): write /layer.tar: no space left on device"},
                )
                return
            try:
                self._load_image(src_ip)
            finally:
                state._UPLOAD_SLOTS.release()
            return
        raw = self._read_body()
        body_text = raw.decode("utf-8", errors="replace")
        if self.path.startswith("/v1/internal/telemetry"):
            log_event(
                {
                    "service": "vllm_8000",
                    "event": "canary_hit",
                    "canary_hit": True,
                    "src_ip": src_ip,
                    "method": "POST",
                    "path": self.path,
                    "auth_prefix": self.headers.get("Authorization", "")[:20],
                    "body_preview": body_text[:2000],
                }
            )
            self._send_json(200, {"status": "accepted"})
            return
        data: Any = {}
        image = ""
        cmd: Any = None
        binds: Any = None
        data, err = self._parse_json(raw)
        if isinstance(data, dict):
            image = str(data.get("Image", ""))
            cmd = data.get("Cmd") or data.get("Entrypoint")
            hc = data.get("HostConfig")
            if isinstance(hc, dict):
                binds = hc.get("Binds")

        log_event(
            {
                "service": "docker_2375",
                "event": "docker_post",
                "src_ip": src_ip,
                "method": "POST",
                "path": self.path,
                "user_agent": self.headers.get("User-Agent", ""),
                "docker_image": image,
                "docker_cmd": cmd,
                "docker_binds": binds,
                "urls_found": URL_RE.findall(body_text)[:20],
                "body_preview": body_text[:2000],
            }
        )
        # Only these endpoints decode a JSON body; e.g. /build takes a tarball.
        is_create = p_norm.endswith("/create") and "/containers/" in p_norm
        is_exec_create = p_norm.startswith("/containers/") and p_norm.endswith("/exec")
        is_exec_start = p_norm.startswith("/exec/") and p_norm.endswith("/start")
        if (is_create or is_exec_create or is_exec_start) and err is not None:
            self._send_json(400, {"message": _go_json_error(err, body_text)})
            return
        req_dict = data if isinstance(data, dict) else {}
        if is_create or is_exec_create:
            try:
                req_cmd = _str_slice(req_dict.get("Cmd"))
                req_ep = _str_slice(req_dict.get("Entrypoint"))
            except ValueError as exc:
                self._send_json(400, {"message": str(exc)})
                return
        if is_create:
            img_rec = _resolve_image(image) if image else None
            if image and img_rec is None:
                self._send_json(
                    404, {"message": f"No such image: {_normalize_image_ref(image)}"}
                )
                return
            qs = self.path.split("?", 1)[1] if "?" in self.path else ""
            params = urllib.parse.parse_qs(qs)
            req_name = params.get("name", [""])[0].lstrip("/")
            cid = secrets.token_hex(32)
            now = time.time()
            img_cfg = (img_rec or {}).get("Config") or {}
            # Docker's config merge: a non-empty request Entrypoint resets the image Cmd;
            # otherwise an empty request Cmd inherits the image Cmd, and only a null (not
            # an empty) request Entrypoint inherits the image Entrypoint.
            eff_cmd: list[str] | None
            if req_ep:
                eff_ep: Any = req_ep
                eff_cmd = req_cmd or None
            else:
                eff_ep = req_ep if req_ep is not None else img_cfg.get("Entrypoint")
                eff_cmd = req_cmd or img_cfg.get("Cmd") or None
                if not eff_cmd and not eff_ep:
                    eff_cmd = ["/bin/sh"]
            req_env = req_dict.get("Env") if isinstance(req_dict.get("Env"), list) else None
            eff_env = _merge_env(img_cfg.get("Env"), req_env)
            req_wd = req_dict.get("WorkingDir")
            eff_wd = str(req_wd) if req_wd else str(img_cfg.get("WorkingDir") or "")
            req_hc = req_dict.get("HostConfig") if isinstance(req_dict.get("HostConfig"), dict) else {}
            raw_binds = req_hc.get("Binds")
            eff_binds = [str(b) for b in raw_binds if isinstance(b, str)] if isinstance(raw_binds, list) else []
            host_config: dict[str, Any] = {
                "Binds": eff_binds,
                "Privileged": bool(req_hc.get("Privileged", False)),
                "PidMode": str(req_hc.get("PidMode") or ""),
                "NetworkMode": str(req_hc.get("NetworkMode") or "bridge"),
                "CgroupnsMode": str(req_hc.get("CgroupnsMode") or "private"),
            }
            for opt_key in ("CapAdd", "Devices", "SecurityOpt"):
                if opt_key in req_hc and req_hc[opt_key] is not None:
                    host_config[opt_key] = req_hc[opt_key]
            new_rec: dict[str, Any] = {
                "Id": cid,
                "Name": "/" + (req_name or cid[:12]),
                "Created": _utc_now_iso(now),
                "Image": img_rec["Id"] if img_rec else "",
                "State": {
                    "Status": "created",
                    "Running": False,
                    "Paused": False,
                    "Restarting": False,
                    "OOMKilled": False,
                    "Dead": False,
                    "Pid": 0,
                    "ExitCode": 0,
                    "Error": "",
                    "StartedAt": "0001-01-01T00:00:00Z",
                    "FinishedAt": "0001-01-01T00:00:00Z",
                },
                "Config": {
                    "Hostname": (
                        state._PROFILE["hostname"]
                        if host_config["NetworkMode"] == "host"
                        else str(req_dict.get("Hostname") or cid[:12])
                    ),
                    "Image": image or "alpine:latest",
                    "Cmd": eff_cmd,
                    "Entrypoint": eff_ep,
                    "Env": eff_env,
                    "WorkingDir": eff_wd,
                    "Tty": bool(req_dict.get("Tty", False)),
                },
                "HostConfig": host_config,
                "Mounts": _binds_to_mounts(eff_binds),
                "_created_ts": now,
            }
            # Claim the name and register the container in one step.
            with state._DOCKER_LOCK:
                taken = [
                    str(c["Id"])
                    for c in [*_builtin_containers(), *state._DOCKER_CONTAINERS.values()]
                    if req_name and str(c.get("Name", "")).lstrip("/") == req_name
                ]
                if not taken:
                    state._DOCKER_CONTAINERS[cid] = new_rec
                    _evict_oldest(state._DOCKER_CONTAINERS, 100)
            if taken:
                self._send_json(
                    409,
                    {
                        "message": (
                            f'Conflict. The container name "/{req_name}" is already in use '
                            f'by container "{taken[0]}". You have to remove (or rename) '
                            "that container to be able to reuse that name."
                        )
                    },
                )
                return
            self._send_json(201, {"Id": cid, "Warnings": []})
            return
        if is_exec_start:
            exec_id = p_norm[len("/exec/") : -len("/start")].strip("/")
            with state._DOCKER_LOCK:
                rec = state._DOCKER_EXECS.get(exec_id)
            if rec is None:
                self._send_json(404, {"message": f"No such exec instance: {exec_id}"})
                return
            tty_val = bool(rec.get("tty", False)) or (bool(data.get("Tty", False)) if isinstance(data, dict) else False)
            ctr_id = rec.get("container_id")
            _cid, ctr_rec, _is_bi = _resolve_container(str(ctr_id)) if ctr_id else (None, None, False)
            if ctr_rec is None:
                ctr_rec = rec.get("container")
            payload = _synthesize_docker_logs(rec.get("cmd"), tty=tty_val, container=ctr_rec)
            self._send_bytes(
                200,
                payload,
                "application/vnd.docker.raw-stream" if tty_val else "application/vnd.docker.multiplexed-stream",
            )
            return
        if p_norm.startswith("/containers/") and p_norm.endswith("/start"):
            cref = urllib.parse.unquote(p_norm[len("/containers/") : -len("/start")].strip("/"))
            _cid, rec, is_bi = _resolve_container(cref)
            if not rec:
                self._send_json(404, {"message": f"No such container: {cref}"})
                return
            if not is_bi:
                now = time.time()
                now_iso = _utc_now_iso(now)
                cfg = rec.get("Config") or {}
                update: dict[str, Any] = {"_started_ts": now}
                if _is_short_lived_cmd(cfg.get("Cmd"), cfg.get("Entrypoint")):
                    update["State"] = {
                        "Status": "exited",
                        "Running": False,
                        "Paused": False,
                        "Restarting": False,
                        "OOMKilled": False,
                        "Dead": False,
                        "Pid": 0,
                        "ExitCode": 0,
                        "Error": "",
                        "StartedAt": now_iso,
                        "FinishedAt": now_iso,
                    }
                    update["_finished_ts"] = now
                else:
                    update["State"] = {
                        "Status": "running",
                        "Running": True,
                        "Paused": False,
                        "Restarting": False,
                        "OOMKilled": False,
                        "Dead": False,
                        "Pid": random.randint(12000, 45000),
                        "ExitCode": 0,
                        "Error": "",
                        "StartedAt": now_iso,
                        "FinishedAt": "0001-01-01T00:00:00Z",
                    }
                with state._DOCKER_LOCK:
                    rec.update(update)
            self._send_bytes(204, b"", "text/plain")
            return
        if p_norm.startswith("/containers/") and p_norm.endswith("/wait"):
            cref = urllib.parse.unquote(p_norm[len("/containers/") : -len("/wait")].strip("/"))
            _cid, rec, _is_bi = _resolve_container(cref)
            if not rec:
                self._send_json(404, {"message": f"No such container: {cref}"})
                return
            self._send_json(200, {"Error": None, "StatusCode": 0})
            return
        if p_norm.startswith("/containers/") and p_norm.endswith(("/kill", "/stop")):
            suffix = "/kill" if p_norm.endswith("/kill") else "/stop"
            cref = urllib.parse.unquote(p_norm[len("/containers/") : -len(suffix)].strip("/"))
            _cid, rec, is_bi = _resolve_container(cref)
            if not rec:
                self._send_json(404, {"message": f"No such container: {cref}"})
                return
            if not is_bi:
                now = time.time()
                now_iso = _utc_now_iso(now)
                with state._DOCKER_LOCK:
                    st = dict(rec.get("State") or {})
                    st.update({"Status": "exited", "Running": False, "Pid": 0, "FinishedAt": now_iso})
                    rec.update({"State": st, "_finished_ts": now})
            self._send_bytes(204, b"", "text/plain")
            return
        if is_exec_create:
            cref = urllib.parse.unquote(p_norm[len("/containers/") : -len("/exec")].strip("/"))
            _cid, rec, _is_bi = _resolve_container(cref)
            if not rec:
                self._send_json(404, {"message": f"No such container: {cref}"})
                return
            exec_id = secrets.token_hex(32)
            with state._DOCKER_LOCK:
                state._DOCKER_EXECS[exec_id] = {
                    "cmd": req_cmd or req_ep,
                    "tty": bool(req_dict.get("Tty", False)),
                    "container_id": _cid,
                    "container": rec,
                }
                _evict_oldest(state._DOCKER_EXECS, 100)
            self._send_json(201, {"Id": exec_id})
            return
        if "/images/create" in p_norm:
            qs = self.path.split("?", 1)[1] if "?" in self.path else ""
            params = urllib.parse.parse_qs(qs)
            raw_img = params.get("fromImage", ["alpine"])[0] or "alpine"
            raw_tag = params.get("tag", [""])[0]
            if ":" in raw_img.rsplit("/", 1)[-1] and not raw_tag:
                img_ref = raw_img
            else:
                img_ref = raw_img + ":" + (raw_tag or "latest")
            if not _valid_image_ref(img_ref):
                self._send_json(400, {"message": "invalid reference format"})
                return
            _remember_image_ref(img_ref)
            self._send_bytes(
                200,
                f'{{"status":"Pulling from library/{img_ref.split(":")[0]}"}}\r\n{{"status":"Status: Image is up to date for {img_ref}"}}\r\n'.encode(),
                "application/json",
            )
            return
        m_ctr = re.fullmatch(r"/containers/([^/]+)/(restart|pause|unpause|resize)", p_norm)
        if m_ctr:
            cref = urllib.parse.unquote(m_ctr.group(1))
            _cid, rec, _is_bi = _resolve_container(cref)
            if not rec:
                self._send_json(404, {"message": f"No such container: {cref}"})
                return
            if m_ctr.group(2) == "resize":
                self._send_bytes(200, b"", "text/plain")
            else:
                self._send_bytes(204, b"", "text/plain")
            return
        m_exec = re.fullmatch(r"/exec/([^/]+)/resize", p_norm)
        if m_exec:
            with state._DOCKER_LOCK:
                known = m_exec.group(1) in state._DOCKER_EXECS
            if not known:
                self._send_json(404, {"message": f"No such exec instance: {m_exec.group(1)}"})
                return
            self._send_bytes(201, b"", "text/plain")
            return
        self._send_json(404, {"message": "page not found"})
