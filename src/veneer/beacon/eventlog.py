"""JSONL event logging plus prompt/LLM-reply helpers."""

from __future__ import annotations

import datetime
import json
from typing import Any

from . import state
from .limits import MATH_PROMPT_RE, PROMPT_TAIL, TOKEN_PROMPT_RE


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
    with state._LOG_LOCK:
        state._LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        # Client text may hold lone surrogates, which strict UTF-8 refuses to write.
        with state._LOG_PATH.open("a", encoding="utf-8", errors="backslashreplace") as f:
            f.write(line)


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
