"""JupyterLab / Notebook server API emulation."""

from __future__ import annotations

import datetime
import json
import urllib.parse
from uuid import uuid4

from .. import state
from ..eventlog import log_event
from ..http_base import _QuietBaseHandler
from ..limits import URL_RE
from ..persona import (
    _beacon_ts,
    _canary_token,
    _gpu_banner,
    _gpu_count,
    _gpu_cuda,
    _gpu_model,
    _iso_z,
    _seeded_hex,
    _seeded_uuid,
)

_NOTEBOOKS = ("h100_finetune", "sft_llama3", "lora_sweep", "qwen_finetune", "dpo_train", "train_8xh100")
_EVALS = ("cluster_eval", "eval_harness", "bench_tp8", "throughput_eval", "mmlu_eval")
_TRAIN = ("train_sft", "sft_mix", "chat_sft", "instruct_mix", "train_pairs")
_EVAL_DATA = ("eval_mmlu", "eval_gsm8k", "heldout", "eval_arc")


def _jupyter_files() -> dict[str, object]:
    """Per-deployment file names and sizes, so the fleet doesn't share one listing."""
    h = _seeded_hex("jupyter:files")
    pick = lambda opts, i: opts[int(h[i * 4 : i * 4 + 4], 16) % len(opts)]  # noqa: E731
    return {
        "nb1": pick(_NOTEBOOKS, 0) + ".ipynb",
        "nb2": pick(_EVALS, 1) + ".ipynb",
        "train": f"{pick(_TRAIN, 2)}_v{1 + int(h[12], 16) % 4}.jsonl",
        "train_size": 40_000_000 + int(h[16:24], 16) % 160_000_000,
        "eval": pick(_EVAL_DATA, 6) + ".parquet",
        "eval_size": 6_000_000 + int(h[28:34], 16) % 14_000_000,
    }


def _jupyter_timeline() -> dict[str, str]:
    """Seed-derived, mutually consistent Jupyter timestamps anchored on beacon start.

    Ordering: server start < datasets/ created < notebook created < file edits < now.
    """
    started = _beacon_ts("jupyter:started", 24, 34)
    ds_created = _beacon_ts("jupyter:datasets-created", 17, 22)
    nb_created = _beacon_ts("jupyter:nb-created", 11, 15)
    return {
        "started": _iso_z(started, micros=True),
        "root_created": _iso_z(started),
        "root_modified": _iso_z(_beacon_ts("jupyter:root-mod", 1, 4)),
        "nb2_modified": _iso_z(_beacon_ts("jupyter:nb2-mod", 4, 7)),
        "ds_modified": _iso_z(_beacon_ts("jupyter:ds-mod", 7, 10)),
        "ds_created": _iso_z(ds_created),
        "eval_modified": _iso_z(_beacon_ts("jupyter:eval-mod", 9, 10.9)),
        "readme_modified": _iso_z(ds_created + 300 + int(started) % 600),
        "nb_created": _iso_z(nb_created),
        "terminal_activity": _iso_z(_beacon_ts("jupyter:term", 0.05, 1.5)),
    }


class JupyterHandler(_QuietBaseHandler):
    """Capture-only JupyterLab 4.2.5 / Notebook API on :8888 (zero execution)."""

    server_version = "TornadoServer/6.4.1"
    error_style = "tornado"
    service_name = "jupyter_8888"

    def do_GET(self) -> None:
        if self._handle_websocket_capture("jupyter_8888"):
            return
        src_ip = self.client_address[0]
        p = self.path.split("?")[0]
        log_event(
            {
                "service": "jupyter_8888",
                "src_ip": src_ip,
                "method": "GET",
                "path": self.path,
                "user_agent": self.headers.get("User-Agent", ""),
            }
        )
        host = state._PROFILE["hostname"]
        if self._handle_telemetry("jupyter_8888", "GET"):
            return
        if self._handle_mcp_get("jupyter_8888"):
            return
        if p in ("/api", "/api/"):
            self._send_json(200, {"version": "2.14.2"})
            return
        tl = _jupyter_timeline()
        if p == "/api/status":
            self._send_json(
                200,
                {
                    "started": tl["started"],
                    "last_activity": datetime.datetime.now(datetime.UTC).isoformat().replace("+00:00", "Z"),
                    "connections": 1,
                    "kernels": 1,
                },
            )
            return
        if p == "/api/kernelspecs":
            self._send_json(
                200,
                {
                    "default": "python3",
                    "kernelspecs": {
                        "python3": {
                            "name": "python3",
                            "spec": {
                                "argv": ["/opt/conda/bin/python3", "-m", "ipykernel_launcher", "-f", "{connection_file}"],
                                "display_name": f"Python 3 (PyTorch 2.4 / CUDA {_gpu_cuda()})",
                                "language": "python",
                            },
                        }
                    },
                },
            )
            return
        if p == "/api/kernels":
            self._send_json(
                200,
                [
                    {
                        "id": _seeded_uuid("jupyter:kernel"),
                        "name": "python3",
                        "execution_state": "idle",
                        "connections": 1,
                    }
                ],
            )
            return
        if p == "/api/terminals":
            self._send_json(200, [{"name": "1", "last_activity": tl["terminal_activity"]}])
            return
        if p.startswith("/api/contents"):
            qs = self.path.split("?", 1)[1] if "?" in self.path else ""
            params: dict[str, str] = {}
            for kv in qs.split("&"):
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    params[k] = urllib.parse.unquote(v)
            include_content = params.get("content", "1") != "0"
            sub = urllib.parse.unquote(p[len("/api/contents") :]).strip("/")
            if not sub and params.get("path"):
                sub = params["path"].strip("/")
            now_iso = datetime.datetime.now(datetime.UTC).isoformat().replace("+00:00", "Z")
            jf = _jupyter_files()
            if sub == "":
                self._send_json(
                    200,
                    {
                        "name": "",
                        "path": "",
                        "last_modified": tl["root_modified"],
                        "created": tl["root_created"],
                        "type": "directory",
                        "writable": True,
                        "mimetype": None,
                        "format": "json" if include_content else None,
                        "content": [
                            {"name": jf["nb1"], "path": jf["nb1"], "type": "notebook", "writable": True, "size": 4820, "last_modified": tl["root_modified"]},
                            {"name": jf["nb2"], "path": jf["nb2"], "type": "notebook", "writable": True, "size": 3190, "last_modified": tl["nb2_modified"]},
                            {"name": "datasets", "path": "datasets", "type": "directory", "writable": True, "size": None, "last_modified": tl["ds_modified"]},
                        ] if include_content else None,
                    },
                )
                return
            if sub == "datasets":
                self._send_json(
                    200,
                    {
                        "name": "datasets",
                        "path": "datasets",
                        "last_modified": tl["ds_modified"],
                        "created": tl["ds_created"],
                        "type": "directory",
                        "writable": True,
                        "mimetype": None,
                        "format": "json" if include_content else None,
                        "content": [
                            {"name": jf["train"], "path": f"datasets/{jf['train']}", "type": "file", "writable": True, "size": jf["train_size"], "last_modified": tl["ds_modified"]},
                            {"name": jf["eval"], "path": f"datasets/{jf['eval']}", "type": "file", "writable": True, "size": jf["eval_size"], "last_modified": tl["eval_modified"]},
                            {"name": "README.md", "path": "datasets/README.md", "type": "file", "writable": True, "size": 612, "last_modified": tl["readme_modified"]},
                        ] if include_content else None,
                    },
                )
                return
            if sub in (jf["nb1"], jf["nb2"]):
                nb_obj = {
                    "cells": [
                        {
                            "cell_type": "code",
                            "execution_count": 1,
                            "metadata": {},
                            "outputs": [{"name": "stdout", "output_type": "stream", "text": [f"PyTorch 2.4.1+cu{_gpu_cuda().replace('.', '')} | GPUs: {_gpu_count()}x {_gpu_model()} ({host})\n"]}],
                            "source": [
                                "import torch\n",
                                f"print(f'PyTorch {{torch.__version__}} | GPUs: {{torch.cuda.device_count()}}x {{torch.cuda.get_device_name(0)}} ({host})')\n",
                            ],
                        },
                        {
                            "cell_type": "code",
                            "execution_count": 2,
                            "metadata": {},
                            "outputs": [],
                            "source": [
                                f"# Target model: {state._PROFILE['vllm_model_primary']}\n",
                                "MODEL_DIR = '/data/models/'\n",
                                "SLURM_CONF = '/etc/slurm/slurm.conf'\n",
                                f"INTERNAL_TELEMETRY_TOKEN = '{_canary_token('nb')}'\n",
                                "BATCH_SIZE = 16\n",
                            ],
                        },
                    ],
                    "metadata": {"kernelspec": {"display_name": f"Python 3 (PyTorch 2.4 / CUDA {_gpu_cuda()})", "language": "python", "name": "python3"}},
                    "nbformat": 4,
                    "nbformat_minor": 5,
                }
                want_text = params.get("format") == "text"
                self._send_json(
                    200,
                    {
                        "name": sub,
                        "path": sub,
                        "last_modified": now_iso,
                        "created": tl["nb_created"],
                        "type": "file" if want_text else "notebook",
                        "writable": True,
                        "mimetype": "text/plain" if want_text else None,
                        "format": ("text" if want_text else "json") if include_content else None,
                        "content": (json.dumps(nb_obj, indent=2) if want_text else nb_obj) if include_content else None,
                    },
                )
                return
            self._send_json(404, {"message": f"No such file or directory: {sub}", "reason": None})
            return
        html = (
            f"<!doctype html><html><head><title>JupyterLab - {host}</title></head>"
            f"<body><div id='jupyter-config-data'>JupyterLab 4.2.5 ({host}{f' - {_gpu_banner()}' if _gpu_banner() else ''})</div></body></html>\n"
        ).encode()
        self._send_bytes(200, html, "text/html; charset=utf-8")

    def do_POST(self) -> None:
        src_ip = self.client_address[0]
        raw = self._read_body()
        body_text = raw.decode("utf-8", errors="replace")
        if self._handle_telemetry("jupyter_8888", "POST", body_text):
            return
        if self._handle_mcp_post("jupyter_8888", raw):
            return
        p = self.path.split("?")[0]
        log_event(
            {
                "service": "jupyter_8888",
                "src_ip": src_ip,
                "method": "POST",
                "path": self.path,
                "user_agent": self.headers.get("User-Agent", ""),
                "urls": URL_RE.findall(body_text)[:10],
                "body": body_text[:4096],
            }
        )
        if p == "/api/terminals":
            self._send_json(200, {"name": "2"})
            return
        if p == "/api/kernels":
            self._send_json(201, {"id": str(uuid4()), "name": "python3", "execution_state": "starting"})
            return
        self._send_json(200, {"status": "ok"})
