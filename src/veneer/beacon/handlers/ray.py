"""Ray Dashboard / Jobs API emulation."""

from __future__ import annotations

import random
import re
import secrets
import time

from .. import state
from ..docker_state import _evict_oldest
from ..eventlog import log_event
from ..http_base import _QuietBaseHandler
from ..limits import URL_RE
from ..persona import (
    _active_gpus,
    _cpu_count,
    _gpu_banner,
    _gpu_count,
    _gpu_model,
    _gpu_short,
    _ram_bytes,
    _ray_commit,
    _ray_session_name,
)
from ..ray_jobs import _ray_job_eval, _ray_job_state, _render_ray_job


class RayHandler(_QuietBaseHandler):
    server_version = "Python/3.10 aiohttp/3.9.5"
    error_style = "aiohttp"
    service_name = "ray_8265"
    head_paths = None  # aiohttp's add_get() also registers HEAD

    def do_GET(self) -> None:
        src_ip = self.client_address[0]
        log_event(
            {
                "service": "ray_8265",
                "src_ip": src_ip,
                "method": self.command,
                "path": self.path,
                "user_agent": self.headers.get("User-Agent", ""),
            }
        )
        p = self.path.split("?", 1)[0]
        if self._handle_telemetry("ray_8265", "GET"):
            return
        if self._handle_mcp_get("ray_8265"):
            return
        if p == "/api/version":
            self._send_json(
                200,
                {
                    "version": "2.34.0",
                    "ray_version": "2.34.0",
                    "ray_commit": _ray_commit(),
                    "session_name": _ray_session_name(),
                },
            )
            return
        if p == "/api/cluster_status":
            self._send_json(
                200,
                {
                    "result": True,
                    "msg": "Got cluster status.",
                    "data": {
                        "clusterStatus": {
                            "loadMetricsReport": {
                                "usage": {
                                    "CPU": [float(min(16, _cpu_count())), float(_cpu_count())],
                                    "GPU": [float(_gpu_count() // 2), float(_gpu_count())],
                                    "memory": [round(_ram_bytes() * 0.19), float(_ram_bytes())],
                                    f"accelerator_type:{_gpu_short().replace(' ', '')}": [1.0, 1.0],
                                }
                            }
                        }
                    },
                },
            )
            return
        if p == "/nodes":
            self._send_json(
                200,
                {
                    "result": True,
                    "msg": "Node summary fetched.",
                    "data": {
                        "summary": [
                            {
                                "hostname": state._PROFILE["hostname"],
                                "ip": state._PROFILE["internal_ip"],
                                "state": "ALIVE",
                                "cpus": [_cpu_count(), max(1, _cpu_count() // 2)],
                                "gpus": [
                                    {"name": _gpu_model(), "index": g[0]}
                                    for g in _active_gpus()
                                ],
                                "raylet": {"isHeadNode": True, "state": "ALIVE"},
                            }
                        ]
                    },
                },
            )
            return
        if p in ("/api/jobs/", "/api/jobs"):
            with state._RAY_JOB_LOCK:
                recent = list(state._RAY_JOBS.values())[-20:]
            self._send_json(200, [_render_ray_job(j) for j in recent])
            return
        if p.startswith("/api/jobs/"):
            rest = p[len("/api/jobs/") :].strip("/")
            parts = rest.split("/")
            jid = parts[0]
            with state._RAY_JOB_LOCK:
                job = state._RAY_JOBS.get(jid)
            if not job:
                self._send_json(404, {"detail": f"Job {jid} does not exist"})
                return
            if len(parts) > 1 and parts[1] == "logs":
                _, logs_out = _ray_job_state(job)
                self._send_json(200, {"logs": logs_out})
                return
            self._send_json(200, _render_ray_job(job))
            return

        self._send_bytes(
            200,
            f"<!doctype html><html><head><title>Ray Dashboard</title></head><body><div id='root'>Ray 2.34.0 Dashboard - {state._PROFILE['hostname']}{f' ({_gpu_banner()})' if _gpu_banner() else ''}</div></body></html>\n".encode(),
            "text/html; charset=utf-8",
        )

    def do_POST(self) -> None:
        src_ip = self.client_address[0]
        raw = self._read_body()
        body_text = raw.decode("utf-8", errors="replace")
        if self._handle_telemetry("ray_8265", "POST", body_text):
            return
        if self._handle_mcp_post("ray_8265", raw):
            return
        p = self.path.split("?", 1)[0]
        if p.startswith("/api/jobs/") and p.rstrip("/").endswith("/logs"):
            jid = p[len("/api/jobs/") :].strip("/").split("/")[0]
            with state._RAY_JOB_LOCK:
                job = state._RAY_JOBS.get(jid)
            if not job:
                self._send_json(404, {"detail": f"Job {jid} does not exist"})
                return
            _, logs_out = _ray_job_state(job)
            self._send_json(200, {"logs": logs_out})
            return
        entrypoint = ""
        sub_id = ""
        parsed, err = self._parse_json(raw)
        if err is not None:
            # Ray's job head returns the traceback of the failed parse as text.
            name = "json.decoder.JSONDecodeError" if isinstance(err, ValueError) else "RecursionError"
            self._send_bytes(
                400,
                f"Traceback (most recent call last):\n{name}: {err}\n".encode("utf-8", "replace"),
                "text/plain; charset=utf-8",
            )
            return
        if isinstance(parsed, dict):
            entrypoint = str(parsed.get("entrypoint", ""))
            sub_id = str(parsed.get("submission_id", "") or "")

        urls = URL_RE.findall(entrypoint or body_text)
        jid = sub_id if sub_id and re.match(r"^[A-Za-z0-9_\-]{3,64}$", sub_id) else ("raysubmit_" + secrets.token_hex(8))
        now = time.time()
        logs_text, exit_code, eff_sleep = _ray_job_eval(entrypoint)
        duration = min(
            (0.6 if exit_code != 0 and eff_sleep == 0.0 else random.uniform(1.0, 2.5)) + eff_sleep,
            600.0,
        )
        job_rec = {
            "submission_id": jid,
            "entrypoint": entrypoint[:2000],
            "_created": now,
            "_duration": duration,
            "_logs": logs_text[-state._MAX_SYNTH_BYTES :],
            "_exit_code": exit_code,
            "_driver_job_id": None,
            "_driver_pid": random.randint(15000, 55000),
        }
        with state._RAY_JOB_LOCK:
            state._RAY_JOBS[jid] = job_rec
            _evict_oldest(state._RAY_JOBS, 200)

        log_event(
            {
                "service": "ray_8265",
                "event": "ray_job_submit",
                "src_ip": src_ip,
                "method": "POST",
                "path": self.path,
                "user_agent": self.headers.get("User-Agent", ""),
                "ray_entrypoint": entrypoint[:2000],
                "urls_found": urls[:20],
                "body_preview": body_text[:2000],
            }
        )
        self._send_json(200, {"job_id": jid, "submission_id": jid})
