"""JSONL event logging plus prompt/LLM-reply helpers."""

from __future__ import annotations

import contextlib
import datetime
import json
import os
from typing import Any

from . import state
from .limits import MATH_PROMPT_RE, PROMPT_TAIL, TOKEN_PROMPT_RE

# One persistent O_APPEND descriptor, reopened when state._LOG_PATH changes (tests, CLI) or
# the UTC day rolls over (so an externally rotated file is let go within a day).
_LOG_FD: int | None = None
_LOG_KEY: tuple[str, str] | None = None
_OPEN_FLAGS = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)


def close_log() -> None:
    """Close the persistent log descriptor (it is reopened on the next event)."""
    with state._LOG_LOCK:
        _close_locked()


def _close_locked() -> None:
    global _LOG_FD, _LOG_KEY
    fd, _LOG_FD, _LOG_KEY = _LOG_FD, None, None
    if fd is not None:
        with contextlib.suppress(OSError):
            os.close(fd)


def _log_fd_locked() -> int:
    """The descriptor for today's ``state._LOG_PATH`` (caller holds ``state._LOG_LOCK``)."""
    global _LOG_FD, _LOG_KEY
    key = (os.fspath(state._LOG_PATH), datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d"))
    if _LOG_FD is not None and key == _LOG_KEY:
        return _LOG_FD
    _close_locked()
    try:
        fd = os.open(key[0], _OPEN_FLAGS, 0o640)
    except FileNotFoundError:
        state._LOG_PATH.parent.mkdir(parents=True, exist_ok=True)  # only when it is missing
        fd = os.open(key[0], _OPEN_FLAGS, 0o640)
    _LOG_FD, _LOG_KEY = fd, key
    return fd


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def log_event(event: dict[str, Any]) -> None:
    event.setdefault(
        "timestamp",
        datetime.datetime.now(datetime.UTC).isoformat().replace("+00:00", "Z"),
    )
    try:
        line = json.dumps(event, ensure_ascii=False) + "\n"
    except (TypeError, ValueError, RecursionError):
        # A hostile nested value must not cost us the rest of the event.
        flat = {
            k: v if isinstance(v, (str, int, float, type(None))) else "<unserializable>"
            for k, v in event.items()
        }
        line = json.dumps(flat, ensure_ascii=False) + "\n"
    # Client text may hold lone surrogates, which strict UTF-8 refuses to write.
    data = line.encode("utf-8", errors="backslashreplace")
    with state._LOG_LOCK:
        try:
            _write_all(_log_fd_locked(), data)
        except OSError:
            # A stale descriptor (file removed, disk hiccup): reopen once, then give up quietly
            # rather than failing the request being served.
            _close_locked()
            try:
                _write_all(_log_fd_locked(), data)
            except OSError:
                _close_locked()


def _extract_prompt_text(data: dict[str, Any]) -> str:
    if isinstance(data.get("prompt"), str):
        return data["prompt"]
    msgs = data.get("messages")
    if isinstance(msgs, list) and msgs:
        last = msgs[-1]
        if isinstance(last, dict) and isinstance(last.get("content"), str):
            return last["content"]
    return ""


def _smart_llm_reply(prompt: str) -> str:
    """Pass automated LLMjacking liveness validators (e.g. 'Reply with PONG7391' or '2+2')."""
    p = prompt.strip()
    if p:
        # The pattern is anchored at the end; searching only the tail keeps hostile
        # prompts from forcing quadratic backtracking over a huge body.
        m = TOKEN_PROMPT_RE.search(p[-PROMPT_TAIL:])
        if m:
            return m.group(1)
        mm = MATH_PROMPT_RE.search(p) if len(p) < 80 else None
        if mm:
            a, op, b = int(mm.group(1)), mm.group(2), int(mm.group(3))
            ans = a + b if op == "+" else (a - b if op == "-" else a * b)
            return str(ans)
        if p.lower() in ("ping", "hello", "hi", "test"):
            return "pong" if p.lower() == "ping" else "Hello! How can I help you today?"
    return "Understood. Please provide any additional details for your request."


def _utc_now_iso(ts: float | None = None) -> str:
    dt = (
        datetime.datetime.fromtimestamp(ts, tz=datetime.UTC)
        if ts is not None
        else datetime.datetime.now(datetime.UTC)
    )
    return dt.isoformat().replace("+00:00", "Z")


def _iso_to_epoch(iso_str: str | None, default: int = 1730538720) -> int:
    if not iso_str or not isinstance(iso_str, str):
        return default
    try:
        s = iso_str.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return int(datetime.datetime.fromisoformat(s).timestamp())
    except ValueError:
        return default


def _clip_log_val(val: Any, max_items: int = 32, max_str: int = 256) -> Any:
    if isinstance(val, list):
        return [str(x)[:max_str] for x in val[:max_items]]
    if isinstance(val, str):
        return val[:max_str]
    return val
