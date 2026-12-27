"""Ray job output synthesis and rendering."""

from __future__ import annotations

import hashlib
import shlex
import time
from typing import Any

from . import state
from .hostfs import _eval_test_cmd, _synth_tmp_get, _synth_tmp_mkdir, _synth_tmp_put
from .limits import _ANY_REDIR_RE, _DEVNULL_RE, _OVERLAY_REDIR_RE, _STDERR_REDIR_RE, _unquoted_match
from .pysandbox import _extract_python_print_output
from .shell_engine import _synthesize_shell_reply
from .shell_parse import _parse_sleep_duration, _split_shell_segments_with_ops


def _ray_job_eval(entrypoint: str) -> tuple[str, int, float]:
    """Synthesize stdout, exit code, and effective sleep duration for a Ray job (zero execution)."""
    out_parts: list[str] = []
    last_rc = 0
    sleep_secs = 0.0
    # Unwrap simple top-level `bash -c '...'` / `sh -c '...'` so && / || / false short-circuit accurately
    stripped = entrypoint.strip()
    try:
        top_toks = shlex.split(stripped)
    except ValueError:
        top_toks = []
    if len(top_toks) == 3 and top_toks[0].rsplit("/", 1)[-1] in ("bash", "sh") and top_toks[1] == "-c":
        stripped = top_toks[2]

    deadline = time.monotonic() + 2 * state._MAX_SYNTH_SECONDS
    counted = size = 0
    for prev_op, seg in _split_shell_segments_with_ops(stripped):
        size += sum(map(len, out_parts[counted:]))
        counted = len(out_parts)
        if size > state._MAX_SYNTH_BYTES or time.monotonic() > deadline:
            break
        if prev_op == "&&" and last_rc != 0:
            continue
        if prev_op == "||" and last_rc == 0:
            continue

        # Stdout redirects: writes under the overlay prefixes are kept (TTL-capped); any other
        # absolute target is accepted and discarded. Either way the redirect is never echoed.
        redir_m = _unquoted_match(_OVERLAY_REDIR_RE, seg) or _unquoted_match(_ANY_REDIR_RE, seg)
        if redir_m and not _DEVNULL_RE.search(seg):
            op_r, dst_path = redir_m.group(1), redir_m.group(2)
            lhs = (seg[: redir_m.start()] + " " + seg[redir_m.end() :]).strip()
            lhs = _STDERR_REDIR_RE.sub("", lhs).strip()
            try:
                lhs_toks = shlex.split(lhs)
            except ValueError:
                lhs_toks = lhs.split()
            if lhs_toks and lhs_toks[0] in ("echo", "printf"):
                payload_txt = " ".join(lhs_toks[1:])
                if lhs_toks[0] == "printf":
                    payload_txt = payload_txt.replace("\\n", "\n")
                else:
                    payload_txt += "\n"
            elif lhs_toks:
                payload_txt = _synthesize_shell_reply(lhs) or ""
                if payload_txt and not payload_txt.endswith("\n"):
                    payload_txt += "\n"
            else:
                payload_txt = ""
            _synth_tmp_put(dst_path, payload_txt.encode("utf-8"), append=(op_r == ">>"))
            last_rc = 0
            continue

        if _DEVNULL_RE.search(seg):
            last_rc = 0
            continue
        try:
            tokens = shlex.split(seg)
        except ValueError:
            tokens = seg.split()
        if not tokens:
            continue
        cmd0 = tokens[0].rsplit("/", 1)[-1].lower()
        if cmd0 == "false":
            last_rc = 1
            continue
        if cmd0 == "true":
            last_rc = 0
            continue
        if cmd0 == "exit":
            try:
                last_rc = int(tokens[1]) if len(tokens) > 1 else 0
            except ValueError:
                last_rc = 2
            return "".join(out_parts), last_rc, sleep_secs
        if cmd0 == "sleep":
            sleep_secs += _parse_sleep_duration(seg)
            last_rc = 0
            continue
        if cmd0 in ("python", "python3") and "-c" in tokens:
            c_idx = tokens.index("-c")
            if c_idx + 1 < len(tokens):
                py_out, rc = _extract_python_print_output(tokens[c_idx + 1])
                out_parts.append(py_out)
                last_rc = rc
                if rc != 0:
                    continue
            continue
        if cmd0 in ("test", "["):
            last_rc = _eval_test_cmd(tokens[1:], None)
            continue
        if cmd0 == "mkdir":
            for a in tokens[1:]:
                if not a.startswith("-"):
                    _synth_tmp_mkdir(a)
            last_rc = 0
            continue
        if cmd0 == "touch":
            for a in tokens[1:]:
                if not a.startswith("-") and _synth_tmp_get(a) is None:
                    _synth_tmp_put(a, b"")
            last_rc = 0
            continue
        if cmd0 == "cat" and len(tokens) >= 2:
            stored = _synth_tmp_get(tokens[1])
            if stored is not None:
                out_parts.append(stored.decode("utf-8", errors="replace"))
                last_rc = 0
                continue
        if cmd0 == "sha256sum" and len(tokens) >= 2:
            stored = _synth_tmp_get(tokens[1])
            if stored is not None:
                out_parts.append(f"{hashlib.sha256(stored).hexdigest()}  {tokens[1]}\n")
                last_rc = 0
                continue
        if cmd0 == "curl" and any(
            t in ("-o", "-O", "-s", "-S", "--silent", "--output")
            or (t.startswith("-") and not t.startswith("--") and any(c in t[1:] for c in ("o", "O", "s")))
            for t in tokens[1:]
        ):
            last_rc = 0
            continue
        if cmd0 == "wget" and any(
            t in ("-q", "-O", "--quiet", "--output-document")
            or t.startswith("-O")
            or (t.startswith("-") and not t.startswith("--") and any(c in t[1:] for c in ("q", "O")))
            for t in tokens[1:]
        ):
            last_rc = 0
            continue
        if cmd0 in ("chmod", "setsid", "nohup"):
            last_rc = 0
            continue
        # stderr-only redirects don't change stdout; drop them so echo doesn't print them
        shell_out = _synthesize_shell_reply(_STDERR_REDIR_RE.sub("", seg))
        if shell_out:
            out_parts.append(shell_out)
        last_rc = 0
    return "".join(out_parts), last_rc, sleep_secs


def _synthesize_ray_job_output(entrypoint: str) -> tuple[str, int]:
    """Synthesize realistic stdout and exit code for a Ray job entrypoint (zero execution)."""
    logs, rc, _ = _ray_job_eval(entrypoint)
    return logs, rc


def _ray_job_state(job: dict[str, Any]) -> tuple[str, str]:
    """Return ``(status, logs)`` for a Ray job at current ``time.time()``."""
    now = time.time()
    created = float(job.get("_created", 0.0))
    duration = float(job.get("_duration", 1.5))
    age = now - created
    if age < 0.5:
        return "PENDING", ""
    with state._RAY_JOB_LOCK:
        if job.get("_driver_job_id") is None:
            state._RAY_JOB_COUNTER += 1
            job["_driver_job_id"] = f"{0x02000000 + state._RAY_JOB_COUNTER - 1:08x}"
    logs = str(job.get("_logs", ""))
    if age < duration:
        return "RUNNING", logs
    exit_code = int(job.get("_exit_code", 0))
    return ("SUCCEEDED" if exit_code == 0 else "FAILED"), logs


def _render_ray_job(job: dict[str, Any]) -> dict[str, Any]:
    status, logs = _ray_job_state(job)
    created = float(job.get("_created", 0.0))
    duration = float(job.get("_duration", 1.5))
    driver_job_id = job.get("_driver_job_id")
    exit_code = int(job.get("_exit_code", 0))
    if status == "PENDING":
        message = (
            "Job has not started yet. It may be waiting for resources "
            "(CPUs, GPUs, memory, custom resources) to become available."
        )
        driver_info = None
        end_time = None
        error_type = None
        driver_exit_code = None
    elif status == "RUNNING":
        message = "Job is currently running."
        driver_info = {
            "id": driver_job_id,
            "node_ip_address": state._PROFILE["internal_ip"],
            "pid": str(job.get("_driver_pid", 24102)),
        }
        end_time = None
        error_type = None
        driver_exit_code = None
    elif status == "SUCCEEDED":
        message = "Job finished successfully."
        driver_info = {
            "id": driver_job_id,
            "node_ip_address": state._PROFILE["internal_ip"],
            "pid": str(job.get("_driver_pid", 24102)),
        }
        end_time = int((created + duration) * 1000)
        error_type = None
        driver_exit_code = 0
    else:
        message = (
            f"Job entrypoint command failed with exit code {exit_code}, "
            f"last available logs (truncated to 20,000 chars):\n{logs[-20000:]}"
        )
        driver_info = {
            "id": driver_job_id,
            "node_ip_address": state._PROFILE["internal_ip"],
            "pid": str(job.get("_driver_pid", 24102)),
        }
        end_time = int((created + duration) * 1000)
        error_type = "JOB_ENTRYPOINT_COMMAND_ERROR"
        driver_exit_code = exit_code

    return {
        "type": "SUBMISSION",
        "job_id": driver_job_id if status != "PENDING" else None,
        "submission_id": job["submission_id"],
        "driver_info": driver_info,
        "status": status,
        "entrypoint": job["entrypoint"],
        "message": message,
        "error_type": error_type,
        "start_time": int(created * 1000),
        "end_time": end_time,
        "metadata": {},
        "runtime_env": {},
        "driver_agent_http_address": f"http://{state._PROFILE['internal_ip']}:52365",
        "driver_node_id": state._RAY_NODE_ID,
        "driver_exit_code": driver_exit_code,
        "entrypoint_num_cpus": 0,
        "entrypoint_num_gpus": 0,
        "entrypoint_memory": 0,
        "entrypoint_resources": None,
    }
