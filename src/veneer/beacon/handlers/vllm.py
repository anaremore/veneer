"""vLLM OpenAI-compatible API emulation."""

from __future__ import annotations

import json
import random
import secrets
import time
from typing import Any

from .. import state
from ..eventlog import _extract_prompt_text, _smart_llm_reply, log_event
from ..http_base import _QuietBaseHandler
from ..persona import _vllm_model_cards


class VLLMHandler(_QuietBaseHandler):
    server_version = "uvicorn"
    error_style = "fastapi"
    service_name = "vllm_8000"
    json_compact = True

    def _auth_token(self) -> str:
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return ""

    def do_GET(self) -> None:
        src_ip = self.client_address[0]
        tok = self._auth_token()
        log_event(
            {
                "service": "vllm_8000",
                "src_ip": src_ip,
                "method": "GET",
                "path": self.path,
                "user_agent": self.headers.get("User-Agent", ""),
                "auth_present": bool(tok),
                "auth_prefix": tok[:16] if tok else "",
            }
        )
        if self._handle_telemetry("vllm_8000", "GET"):
            return
        if self._handle_mcp_get("vllm_8000"):
            return
        if self.path == "/health":
            self._send_bytes(200, b"", "text/plain")
            return
        if self.path == "/version":
            self._send_json(200, {"version": "0.6.2"})
            return
        if self.path.startswith("/v1/models"):
            self._send_json(200, {"object": "list", "data": _vllm_model_cards()})
            return
        self._send_json(404, {"detail": "Not Found"})

    def do_POST(self) -> None:
        src_ip = self.client_address[0]
        tok = self._auth_token()
        raw = self._read_body()
        body_text = raw.decode("utf-8", errors="replace")
        if self._handle_telemetry("vllm_8000", "POST", body_text):
            return
        if self._handle_mcp_post("vllm_8000", raw):
            return
        model = ""
        prompt = ""
        stream = False
        data, err = self._parse_json(raw)
        if err is not None:
            detail = err.msg if isinstance(err, json.JSONDecodeError) else "recursion limit exceeded"
            pos = err.pos if isinstance(err, json.JSONDecodeError) else 0
            problem = {
                "type": "json_invalid",
                "loc": ("body", pos),
                "msg": "JSON decode error",
                "input": {},
                "ctx": {"error": detail},
            }
            self._send_json(
                400,
                {
                    "object": "error",
                    "message": str([problem]),
                    "type": "BadRequestError",
                    "param": None,
                    "code": 400,
                },
            )
            return
        if isinstance(data, dict):
            model = str(data.get("model", ""))
            prompt = _extract_prompt_text(data)
            stream = bool(data.get("stream", False))

        reply = _smart_llm_reply(prompt)
        log_event(
            {
                "service": "vllm_8000",
                "event": "vllm_inference_attempt",
                "src_ip": src_ip,
                "method": "POST",
                "path": self.path,
                "user_agent": self.headers.get("User-Agent", ""),
                "auth_prefix": tok[:20] if tok else "",
                "llm_model": model,
                "llm_stream": stream,
                "llm_reply": reply[:200],
                "body_preview": body_text[:2000],
            }
        )
        time.sleep(random.uniform(0.18, 0.42))

        resolved_model = model or state._PROFILE["vllm_model_primary"]
        if stream:
            is_cmpl = self.path.startswith("/v1/completions")
            cid = ("cmpl-" if is_cmpl else "chatcmpl-") + secrets.token_hex(12)
            created = int(time.time())
            words = reply.split(" ")
            frames: list[str] = []
            for idx, w in enumerate(words):
                piece = w if idx == 0 else " " + w
                if is_cmpl:
                    chunk = {
                        "id": cid,
                        "object": "text_completion",
                        "created": created,
                        "model": resolved_model,
                        "choices": [{"index": 0, "text": piece, "finish_reason": None}],
                    }
                else:
                    delta: dict[str, Any] = {"content": piece}
                    if idx == 0:
                        delta["role"] = "assistant"
                    chunk = {
                        "id": cid,
                        "object": "chat.completion.chunk",
                        "created": created,
                        "model": resolved_model,
                        "choices": [{"index": 0, "delta": delta, "finish_reason": None}],
                    }
                frames.append(f"data: {self._json_bytes(chunk).decode()}\n\n")
            final_chunk = {
                "id": cid,
                "object": "text_completion" if is_cmpl else "chat.completion.chunk",
                "created": created,
                "model": resolved_model,
                "choices": [{"index": 0, ("text" if is_cmpl else "delta"): ("" if is_cmpl else {}), "finish_reason": "stop"}],
            }
            frames.append(f"data: {self._json_bytes(final_chunk).decode()}\n\n")
            frames.append("data: [DONE]\n\n")
            self._send_sse("".join(frames).encode("utf-8"))
            return

        if self.path.startswith("/v1/completions"):
            self._send_json(
                200,
                {
                    "id": "cmpl-" + secrets.token_hex(12),
                    "object": "text_completion",
                    "created": int(time.time()),
                    "model": model or state._PROFILE["vllm_model_primary"],
                    "choices": [
                        {"index": 0, "text": reply, "finish_reason": "stop"}
                    ],
                    "usage": {
                        "prompt_tokens": max(4, len(prompt.split())),
                        "completion_tokens": max(1, len(reply.split())),
                        "total_tokens": max(5, len(prompt.split()) + len(reply.split())),
                    },
                },
            )
            return

        self._send_json(
            200,
            {
                "id": "chatcmpl-" + secrets.token_hex(12),
                "object": "chat.completion",
                "created": int(time.time()),
                "model": model or state._PROFILE["vllm_model_primary"],
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": reply},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": max(4, len(prompt.split())),
                    "completion_tokens": max(1, len(reply.split())),
                    "total_tokens": max(5, len(prompt.split()) + len(reply.split())),
                },
            },
        )
