"""NVIDIA DCGM Exporter emulation."""

from __future__ import annotations

import random

from .. import state
from ..eventlog import log_event
from ..http_base import _QuietBaseHandler
from ..persona import _active_gpus, _gpu_model


class DCGMHandler(_QuietBaseHandler):
    # dcgm-exporter is a Go net/http server: no Server header.
    server_version = ""
    error_style = "go"
    service_name = "dcgm_9400"
    json_compact = True
    head_paths = None  # net/http handlers answer HEAD like GET

    def do_GET(self) -> None:
        src_ip = self.client_address[0]
        log_event(
            {
                "service": "dcgm_9400",
                "src_ip": src_ip,
                "method": self.command,
                "path": self.path,
                "user_agent": self.headers.get("User-Agent", ""),
            }
        )
        if self.path.startswith("/health"):
            self._send_bytes(200, b"OK\n", "text/plain; charset=utf-8")
            return
        if not self.path.startswith("/metrics"):
            self._send_bytes(
                200,
                b"<html><head><title>GPU Exporter</title></head><body><h1>GPU Exporter</h1><p><a href='/metrics'>Metrics</a></p></body></html>\n",
                "text/html; charset=utf-8",
            )
            return

        lines = [
            "# HELP DCGM_FI_DEV_GPU_TEMP GPU temperature (in C).",
            "# TYPE DCGM_FI_DEV_GPU_TEMP gauge",
            "# HELP DCGM_FI_DEV_POWER_USAGE Power draw (in W).",
            "# TYPE DCGM_FI_DEV_POWER_USAGE gauge",
            "# HELP DCGM_FI_DEV_FB_USED Framebuffer memory used (in MiB).",
            "# TYPE DCGM_FI_DEV_FB_USED gauge",
            "# HELP DCGM_FI_DEV_GPU_UTIL GPU utilization (in %).",
            "# TYPE DCGM_FI_DEV_GPU_UTIL gauge",
        ]
        for idx, uuid, pci, temp, pwr, mem, util in _active_gpus():
            t_j = temp + random.randint(-1, 1)
            p_j = round(pwr + random.uniform(-3.0, 3.0), 2)
            u_j = max(0, min(100, util + (random.randint(-2, 2) if util else 0)))
            lbl = (
                f'gpu="{idx}",UUID="{uuid}",pci_bus_id="{pci}",'
                f'device="nvidia{idx}",modelName="{_gpu_model()}",'
                f'Hostname="{state._PROFILE["hostname"]}"'
            )
            lines.append(f"DCGM_FI_DEV_GPU_TEMP{{{lbl}}} {t_j}")
            lines.append(f"DCGM_FI_DEV_POWER_USAGE{{{lbl}}} {p_j}")
            lines.append(f"DCGM_FI_DEV_FB_USED{{{lbl}}} {mem}")
            lines.append(f"DCGM_FI_DEV_GPU_UTIL{{{lbl}}} {u_j}")
        self._send_bytes(
            200, ("\n".join(lines) + "\n").encode("utf-8"), "text/plain; version=0.0.4"
        )
