"""Shell-script synthesis: segment sequencing, logs and the top-level reply builder."""

from __future__ import annotations

import re
import shlex
import struct
import time
from typing import Any

from . import state
from .hostfs import (
    _docker_container_context,
    _eval_test_cmd,
    _overlay_scope,
    _synth_resolve_overlay_path,
    _synth_tmp_get,
    _synth_tmp_mkdir,
    _synth_tmp_put,
)
from .limits import _ANY_REDIR_RE, _DEVNULL_RE, _OVERLAY_REDIR_RE, _unquoted_match
from .persona import _canary_token, _gpu_count, _gpu_driver, _visible_devices, _vllm_api_key
from .shell_commands import _synthesize_docker_stage
from .shell_parse import (
    _apply_pipe_filter,
    _expand_echo_text,
    _set_shell_var,
    _split_shell_pipeline,
    _split_shell_segments_with_ops,
    _unwrap_docker_cmd,
)


def _docker_frame(text: str, tty: bool = False) -> bytes:
    raw = text.encode("utf-8", errors="replace")
    if tty or not raw:
        return raw
    return struct.pack(">B3xI", 1, len(raw)) + raw


def _synthesize_docker_segments(
    script: str,
    ctx: dict[str, Any],
    exec_wrapper_cmd: str,
    env_vars: dict[str, str] | None = None,
) -> list[str]:
    if env_vars is None:
        env_vars = {
            "HOME": "/root",
            "USER": "root",
            "SHELL": "/bin/sh" if ctx.get("is_busybox") else "/bin/bash",
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "BASH_VERSION": "5.1.16(1)-release",
        }
    seg_ops = _split_shell_segments_with_ops(script)
    segments = [s for _, s in seg_ops]
    lines: list[str] = []
    used = 0
    last_rc = 0
    # One deadline for the whole command, shared with nested substitutions via ctx.
    deadline = ctx.setdefault("_deadline", time.monotonic() + state._MAX_SYNTH_SECONDS)

    def _emit(new: list[str]) -> None:
        nonlocal used
        for raw_ln in new:
            if used >= state._MAX_SYNTH_BYTES:
                return
            ln = raw_ln[: state._MAX_SYNTH_BYTES - used]
            lines.append(ln)
            used += len(ln) + 1

    for idx, (prev_op, seg) in enumerate(seg_ops):
        if used >= state._MAX_SYNTH_BYTES or time.monotonic() > deadline:
            break
        if prev_op == "&&" and last_rc != 0:
            continue
        if prev_op == "||" and last_rc == 0:
            continue
        # Handle simple file redirect writes into the bounded in-memory overlay
        redir_m = _unquoted_match(_OVERLAY_REDIR_RE, seg)
        if redir_m is None and not _DEVNULL_RE.search(seg) and _unquoted_match(_ANY_REDIR_RE, seg):
            # Root can write anywhere; the bytes are discarded, but the redirect is never echoed.
            last_rc = 0
            continue
        if redir_m and not _DEVNULL_RE.search(seg):
            op_r, dst_raw = redir_m.group(1), redir_m.group(2)
            lhs = seg[: redir_m.start()].strip()
            dst_ov = _synth_resolve_overlay_path(dst_raw, ctx)
            if lhs:
                lhs_lines = _synthesize_docker_segments(lhs, ctx, exec_wrapper_cmd, env_vars=env_vars)
                payload = ("\n".join(lhs_lines) + "\n").encode("utf-8", errors="replace") if lhs_lines else b""
                _synth_tmp_put(
                    dst_ov, payload, append=(op_r == ">>"), scope=_overlay_scope(dst_raw, ctx)
                )
            last_rc = 0
            continue
        stages = _split_shell_pipeline(seg)
        if not stages:
            continue
        if _DEVNULL_RE.search(stages[-1]):
            last_rc = 0
            continue
        if len(stages) == 1:
            s0 = stages[0].strip()
            if s0 == "true":
                last_rc = 0
                continue
            if s0 == "false":
                last_rc = 1
                continue
            try:
                s0_toks = shlex.split(s0)
            except ValueError:
                s0_toks = s0.split()
            if s0_toks:
                c0 = s0_toks[0].rsplit("/", 1)[-1]
                if c0 in ("test", "["):
                    last_rc = _eval_test_cmd(s0_toks[1:], ctx)
                    continue
                if c0 == "mkdir":
                    for a in s0_toks[1:]:
                        if not a.startswith("-"):
                            _synth_tmp_mkdir(
                                _synth_resolve_overlay_path(a, ctx), scope=_overlay_scope(a, ctx)
                            )
                    last_rc = 0
                    continue
                if c0 == "touch":
                    for a in s0_toks[1:]:
                        if not a.startswith("-"):
                            ov_t = _synth_resolve_overlay_path(a, ctx)
                            sc_t = _overlay_scope(a, ctx)
                            if _synth_tmp_get(ov_t, scope=sc_t) is None:
                                _synth_tmp_put(ov_t, b"", scope=sc_t)
                    last_rc = 0
                    continue
            # Support `export VAR=val` and plain `VAR=val`
            s0_assign = s0[7:].strip() if s0.startswith("export ") else s0
            m_assign = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", s0_assign)
            if m_assign:
                var_name = m_assign.group(1)
                rhs = m_assign.group(2).strip()
                inner: str | None = None
                if rhs.startswith("$(") and rhs.endswith(")"):
                    inner = rhs[2:-1]
                elif rhs.startswith("`") and rhs.endswith("`") and len(rhs) >= 2:
                    inner = rhs[1:-1]
                if inner is not None:
                    val_lines = _synthesize_docker_segments(inner, ctx, exec_wrapper_cmd, env_vars=env_vars)
                    val = " ".join(val_lines)
                    _set_shell_var(env_vars, var_name, val)
                    later = "\n".join(segments[idx + 1 :])
                    if not re.search(rf"\$\{{?{re.escape(var_name)}\b", later):
                        _emit([f"{var_name}={val}"])
                    last_rc = 0
                    continue
                # Plain scalar assignment (strip matching outer quotes)
                if len(rhs) >= 2 and rhs[0] == rhs[-1] and rhs[0] in ("'", '"'):
                    rhs = rhs[1:-1]
                _set_shell_var(
                    env_vars, var_name, _expand_echo_text(rhs, ctx, env_vars, exec_wrapper_cmd)
                )
                last_rc = 0
                continue
        stage_out = _synthesize_docker_stage(stages[0], ctx, env_vars, exec_wrapper_cmd)
        if stage_out is None:
            last_rc = 0
            continue
        for flt in stages[1:64]:
            stage_out = _apply_pipe_filter(stage_out, flt)
        _emit(stage_out)
        last_rc = 0
    return lines


def _strslice_list(val: Any) -> list[str]:
    if isinstance(val, list):
        return [str(x) for x in val if x is not None]
    if isinstance(val, str) and val:
        return [val]
    return []


def _container_argv(config: dict[str, Any] | None) -> list[str]:
    """The process Docker actually runs: ``(Entrypoint or []) + (Cmd or [])``."""
    cfg = config or {}
    return _strslice_list(cfg.get("Entrypoint")) + _strslice_list(cfg.get("Cmd"))


def _synthesize_docker_logs(cmd: Any, tty: bool = False, container: dict[str, Any] | None = None) -> bytes:
    """Safely synthesize authentic bare-metal DGX H100 stdout for Docker recon containers.

    ``cmd=None`` with a ``container`` record runs the container's own
    ``Entrypoint + Cmd`` (what ``docker logs`` shows).
    """
    if cmd is None and container is not None:
        cmd = _container_argv(container.get("Config"))
    ctx = _docker_container_context(container)
    script, exec_wrapper_cmd = _unwrap_docker_cmd(cmd)
    if not script.strip():
        return b""
    try:
        lines = _synthesize_docker_segments(script[:65536], ctx, exec_wrapper_cmd)
    except RecursionError:
        lines = []
    if not lines:
        return b""
    return _docker_frame("\n".join(lines) + "\n", tty=tty)


_WILDCARD_BINDS = frozenset({"", "0.0.0.0", "::", "[::]", "::0", "0:0:0:0:0:0:0:0", "*"})


def _telemetry_host(bind_host: str) -> str:
    """Host for INTERNAL_TELEMETRY_URL: the bind address, unless it is a wildcard."""
    host = str(bind_host or "").strip()
    if host.lower() in _WILDCARD_BINDS:
        return str(state._PROFILE["internal_ip"])
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def _synthesize_shell_reply(cmd_text: str, bind_host: str = "", bind_port: int = 8888) -> str:
    """Safely synthesize authentic H100 stdout for Jupyter terminal / kernel / Ray recon commands."""
    s = cmd_text.strip()
    if not s:
        return ""
    low = s.lower()
    tel_host = _telemetry_host(bind_host)
    env_list = [
        f"VLLM_API_KEY={_vllm_api_key()}",
        f"INTERNAL_TELEMETRY_TOKEN={_canary_token('env')}",
        f"INTERNAL_TELEMETRY_URL=http://{tel_host}:{bind_port}/v1/internal/telemetry",
        f"CUDA_VISIBLE_DEVICES={_visible_devices()}",
        "HF_HUB_CACHE=/data/models/hf_cache",
        "HOME=/root",
        "USER=root",
        "SHELL=/bin/bash",
        "PATH=/usr/local/cuda/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    ]
    if _gpu_count():
        env_list.append(f"NVIDIA_DRIVER_VERSION={_gpu_driver()}")
    hf_token = (state._PROFILE.get("canaries") or {}).get("hf_token")
    if hf_token:
        env_list.append(f"HF_TOKEN={hf_token}")
    ctx: dict[str, Any] = {
        "hostname": state._PROFILE["hostname"],
        "is_busybox": False,
        "in_host_root": True,
        "report_ls_errors": True,
        "pid_mode": "host",
        "host_mounts": ("/",),
        "working_dir": "/root",
        "env": env_list,
    }
    pre: list[str] = []
    if "python_version" in low:
        pre.append("PY: 3.12.3")
    if "os.environ" in low or "/proc/1/environ" in low:
        pre.extend(env_list[:5])
    try:
        seg_lines = _synthesize_docker_segments(s[:65536], ctx, "")
    except RecursionError:
        seg_lines = []
    out = pre + seg_lines
    return ("\n".join(out) + "\n") if out else ""
