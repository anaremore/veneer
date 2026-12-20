"""Ollama API emulation."""

from __future__ import annotations

import datetime
import random
import time

from ..eventlog import _extract_prompt_text, _smart_llm_reply, log_event
from ..http_base import _go_json_error, _QuietBaseHandler
from ..persona import _ollama_entry, _ollama_models


class OllamaHandler(_QuietBaseHandler):
    # Ollama is a Go (gin) server: no Server header.
    server_version = ""
    error_style = "go"
    service_name = "ollama_11434"
    json_compact = True
    json_content_type = "application/json; charset=utf-8"
    head_paths = ("/", "/api/tags", "/api/version")
    # gin answers an unregistered method + path pair with 404.
    unsupported_method_status = 404

    def do_GET(self) -> None:
        src_ip = self.client_address[0]
        log_event(
            {
                "service": "ollama_11434",
                "src_ip": src_ip,
                "method": self.command,
                "path": self.path,
                "user_agent": self.headers.get("User-Agent", ""),
            }
        )
        p = self.path.split("?", 1)[0]
        if p == "/":
            self._send_bytes(200, b"Ollama is running", "text/plain; charset=utf-8")
            return
        if p == "/api/version":
            self._send_json(200, {"version": "0.3.14"})
            return
        if p == "/api/tags":
            models = [_ollama_entry(t, i) for i, t in enumerate(_ollama_models())]
            self._send_json(200, {"models": models})
            return
        if p == "/api/ps":
            tags = _ollama_models()
            self._send_json(200, {"models": [_ollama_entry(tags[0], 0, loaded=True)] if tags else []})
            return
        self._send_bytes(404, b"404 page not found\n", "text/plain")

    def do_POST(self) -> None:
        src_ip = self.client_address[0]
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
        model = (_ollama_models() or ["llama3.1:8b"])[0]
        prompt = ""
        data, err = self._parse_json(raw)
        if err is not None:
            self._send_json(400, {"error": _go_json_error(err, body_text)})
            return
        if isinstance(data, dict):
            model = str(data.get("model") or model)
            prompt = _extract_prompt_text(data)

        reply = _smart_llm_reply(prompt)
        log_event(
            {
                "service": "ollama_11434",
                "event": "ollama_inference",
                "src_ip": src_ip,
                "method": "POST",
                "path": self.path,
                "user_agent": self.headers.get("User-Agent", ""),
                "llm_model": model,
                "llm_reply": reply[:200],
                "body_preview": body_text[:2000],
            }
        )
        time.sleep(random.uniform(0.18, 0.42))
        now_iso = (
            datetime.datetime.now(datetime.UTC)
            .isoformat()
            .replace("+00:00", "Z")
        )
        if self.path.startswith("/api/chat"):
            self._send_json(
                200,
                {
                    "model": model,
                    "created_at": now_iso,
                    "message": {"role": "assistant", "content": reply},
                    "done": True,
                    "done_reason": "stop",
                },
            )
            return
        self._send_json(
            200,
            {
                "model": model,
                "created_at": now_iso,
                "response": reply,
                "done": True,
                "done_reason": "stop",
            },
        )
