"""Shared HTTP request/response plumbing for every emulated service."""

from __future__ import annotations

import json
import re
import time
from http.server import BaseHTTPRequestHandler
from typing import Any

from . import state
from .eventlog import log_event
from .limits import MAX_BODY
from .surfaces import _SurfacesMixin


class _RequestBody:
    """Incremental reader for one request's body (Content-Length or chunked).

    Tracks whether the whole body was consumed, so the handler can tell when a
    keep-alive connection is still in sync. Never reads more than asked for; a
    client that stalls or disconnects yields the bytes received so far.
    """

    def __init__(self, rfile: Any, headers: Any) -> None:
        self._rfile = rfile
        self.left = 0  # bytes left in the body, or in the current chunk
        self.done = False
        self.bad = False  # framing is lost: the connection cannot be reused
        te = headers.get("Transfer-Encoding", "").strip().lower()
        lengths = {v.strip() for v in headers.get_all("Content-Length") or []}
        self.chunked = te == "chunked"
        if te and not self.chunked:
            self._fail()
        elif self.chunked:
            self.bad = bool(lengths)  # both framings: read it once, never reuse the connection
        elif not lengths:
            self.done = True
        else:
            value = lengths.pop()
            if lengths or not re.fullmatch(r"[0-9]{1,18}", value):
                self._fail()
            else:
                self.left = int(value)
                self.done = self.left == 0

    def _fail(self) -> None:
        self.bad = self.done = True

    def _next_chunk(self) -> None:
        size = self._rfile.readline(1024).split(b";", 1)[0].strip()
        if not re.fullmatch(rb"[0-9A-Fa-f]{1,15}", size):
            self._fail()
            return
        self.left = int(size, 16)
        if self.left == 0:
            for _ in range(64):  # trailer fields, up to the blank line
                if self._rfile.readline(1024) in (b"\r\n", b"\n", b""):
                    self.done = True
                    return
            self._fail()

    def read(self, limit: int, seconds: float | None = None) -> bytes:
        """Return up to ``limit`` more bytes, fewer only when the body ends or fails."""
        deadline = None if seconds is None else time.monotonic() + seconds
        out = bytearray()
        try:
            while not self.done and len(out) < limit:
                if deadline is not None and time.monotonic() > deadline:
                    self._fail()
                    break
                if self.left == 0:
                    self._next_chunk()
                    continue
                data = self._rfile.read1(min(self.left, limit - len(out), 65536))
                if not data:
                    self._fail()
                    break
                out += data
                self.left -= len(data)
                if self.left == 0:
                    if not self.chunked:
                        self.done = True
                    elif self._rfile.readline(2) not in (b"\r\n", b"\n"):
                        self._fail()
        except OSError:
            self._fail()
        return bytes(out)


def _go_json_error(exc: Exception, text: str) -> str:
    """encoding/json's wording for a parse failure."""
    if not isinstance(exc, json.JSONDecodeError):
        return "exceeded max depth"
    if exc.pos >= len(text.rstrip()) or exc.msg.startswith("Unterminated"):
        return "unexpected EOF"
    where = {
        "Expecting property name enclosed in double quotes": "looking for beginning of object key string",
        "Expecting ',' delimiter": "after object key:value pair",
        "Expecting ':' delimiter": "after object key",
        "Extra data": "after top-level value",
    }.get(exc.msg, "looking for beginning of value")
    return f"invalid character '{text[exc.pos]}' {where}"


class _QuietBaseHandler(_SurfacesMixin, BaseHTTPRequestHandler):
    server_version = ""
    sys_version = ""
    # Every emulated framework speaks HTTP/1.1 (http.server defaults to 1.0,
    # which no Go/uvicorn/aiohttp/Tornado service answers with). Every
    # response carries Content-Length, so keep-alive is safe; idle
    # connections are dropped after `timeout` seconds.
    protocol_version = "HTTP/1.1"
    timeout = 30
    # How the emulated framework renders its own errors: "go" (net/http),
    # "aiohttp", "fastapi" (uvicorn/Starlette), "docker", "tornado" (Jupyter).
    error_style = "go"
    # Status bare http.server would answer 501 with, per framework.
    unsupported_method_status = 405
    # Name this listener logs under.
    service_name = ""
    # Extra headers the emulated daemon puts on every response.
    service_headers: tuple[tuple[str, str], ...] = ()
    # Go and Starlette serialize JSON without spaces and as raw UTF-8; aiohttp
    # and Tornado use json.dumps defaults.
    json_compact = False
    json_content_type = "application/json"
    # Paths answering HEAD like GET; None means every GET path does.
    head_paths: tuple[str, ...] | None = ()
    _body: _RequestBody | None = None

    _header_token: int | None = None

    def _disarm_header_deadline(self) -> bool:
        """Stop the head deadline; ``False`` if it already fired (socket was shut down)."""
        token, self._header_token = self._header_token, None
        ctx = getattr(self.server, "context", None)
        if token is None or ctx is None:
            return True
        return bool(ctx.disarm(token))

    def parse_request(self) -> bool:
        try:
            parsed = super().parse_request()
        finally:
            in_time = self._disarm_header_deadline()
        if not in_time:
            self.close_connection = True
            return False
        if not parsed:
            return False
        self._body = _RequestBody(self.rfile, self.headers)
        # A body GET/HEAD/DELETE handlers never read is skipped afterwards if
        # small; say up front that the connection closes when it is not.
        if self._body.bad or (
            self.command in ("GET", "HEAD", "DELETE") and self._body.left > state._DRAIN_CAP
        ):
            self.close_connection = True
        return True

    def handle_one_request(self) -> None:
        self._body = None
        ctx = getattr(self.server, "context", None)
        if ctx is not None and getattr(ctx, "header_timeout", 0) > 0:
            # Idle keep-alive waits are bounded by `timeout`; once the first byte of a request
            # arrives, the whole head must follow within the context's header deadline.
            try:
                if not self.rfile.peek(1):
                    self.close_connection = True
                    return
            except (TimeoutError, OSError):
                self.close_connection = True
                return
            self._header_token = ctx.arm_header_deadline(self.connection)
        try:
            super().handle_one_request()
        finally:
            self._disarm_header_deadline()
        body = self._body
        if body is None or (body.done and not body.bad):
            return
        # Left-over body bytes must never be parsed as the next request.
        try:
            self.connection.settimeout(0.5)
            body.read(state._DRAIN_CAP, seconds=1.0)
            self.connection.settimeout(self.timeout)
        except OSError:
            self.close_connection = True
        if body.bad or not body.done:
            self.close_connection = True

    def log_message(self, format: str, *args: Any) -> None:
        return

    def version_string(self) -> str:
        return self.server_version

    def send_response(self, code: int, message: str | None = None) -> None:
        """Like BaseHTTPRequestHandler.send_response, but no Server header at
        all when the emulated framework sends none (Go services)."""
        self.log_request(code)
        self.send_response_only(code, message)
        if self.server_version:
            self.send_header("Server", self.server_version)
        self.send_header("Date", self.date_time_string())
        for key, value in self.service_headers:
            self.send_header(key, value)

    def _error_payload(self, code: int, reason: str) -> tuple[bytes, str]:
        style = self.error_style
        if style == "fastapi":
            if code == 400:
                return b"Invalid HTTP request received.", "text/plain; charset=utf-8"
            return self._json_bytes({"detail": reason}), "application/json"
        if style == "docker":
            msg = "page not found" if code == 404 else reason.lower()
            return self._json_bytes({"message": msg}), "application/json"
        if style == "tornado":
            return json.dumps({"message": reason, "reason": None}).encode("utf-8"), "application/json"
        if style == "aiohttp":
            return f"{code}: {reason}".encode(), "text/plain; charset=utf-8"
        # Go net/http
        if code == 404:
            return b"404 page not found\n", "text/plain; charset=utf-8"
        return f"{code} {reason}".encode() if code == 400 else f"{reason}\n".encode(), "text/plain; charset=utf-8"

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Never emit http.server's HTML error page: answer the way the
        emulated framework does (plain text or JSON)."""
        if code == 501:
            code = self.unsupported_method_status
        try:
            reason = self.responses[code][0]
        except KeyError:
            reason = "Error"
        if getattr(self, "request_version", "HTTP/0.9") in ("HTTP/0.9", "", None):
            # Real servers answer garbage with a full HTTP/1.1 status line.
            self.request_version = "HTTP/1.1"
        body, ctype = self._error_payload(code, reason)
        self.close_connection = True
        try:
            self.send_response(code, reason)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if getattr(self, "command", None) != "HEAD" and code >= 200 and code not in (204, 304):
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def _read_body(self) -> bytes:
        """Read a request body (Content-Length or chunked), keeping at most MAX_BODY bytes."""
        if self._body is None:
            return b""
        data = self._body.read(MAX_BODY)
        if self._body.bad or self._body.left > state._DRAIN_CAP:
            self.close_connection = True
        return data

    def _read_body_stream(self, max_bytes: int = state._UPLOAD_MAX_BYTES) -> bytes:
        """Read an upload up to ``max_bytes``; a longer one ends the connection (never executed)."""
        if self._body is None:
            return b""
        data = self._body.read(max_bytes, seconds=state._UPLOAD_MAX_SECONDS)
        if not self._body.done and len(data) >= max_bytes:
            self._body.read(1)  # a chunked body exactly at the cap still has its terminator to read
        if self._body.bad or not self._body.done:
            self.close_connection = True
        return data

    def _parse_json(self, raw: bytes) -> tuple[Any, Exception | None]:
        """Log the request as received, then parse its body as JSON.

        Logging first means a body that breaks the parser is still captured.
        Returns ``(data, None)`` or ``({}, error)``; an empty body is ``{}``.
        """
        text = raw.decode("utf-8", errors="replace")
        log_event(
            {
                "service": self.service_name,
                "event": "http_raw_request",
                "src_ip": self.client_address[0],
                # Not "method": fleet_digest counts every Ray event with method POST as a job.
                "http_method": self.command,
                "path": self.path,
                "user_agent": self.headers.get("User-Agent", ""),
                "body_size": len(raw),
                "body_preview": text[:2000],
            }
        )
        if not text.strip():
            return {}, None
        try:
            return json.loads(text), None
        except (ValueError, RecursionError) as exc:
            return {}, exc

    def do_HEAD(self) -> None:
        if self.head_paths is None or self.path.split("?", 1)[0] in self.head_paths:
            self.do_GET()  # type: ignore[attr-defined]  # the senders omit the body
            return
        log_event(
            {
                "service": self.service_name,
                "src_ip": self.client_address[0],
                "method": "HEAD",
                "path": self.path,
                "user_agent": self.headers.get("User-Agent", ""),
            }
        )
        self.send_error(self.unsupported_method_status)

    def _send_bytes(
        self,
        code: int,
        body: bytes,
        content_type: str = "application/json",
        headers: tuple[tuple[str, str], ...] = (),
    ) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json_bytes(self, obj: Any) -> bytes:
        if not self.json_compact:
            return json.dumps(obj).encode("utf-8")
        text = json.dumps(obj, separators=(",", ":"), ensure_ascii=False)
        if self.error_style in ("go", "docker"):  # encoding/json escapes HTML characters
            for ch in "<>&":
                text = text.replace(ch, f"\\u{ord(ch):04x}")
        if self.error_style == "docker":  # json.Encoder ends every value with a newline
            text += "\n"
        return text.encode("utf-8", errors="replace")

    def _send_json(self, code: int, obj: Any) -> None:
        self._send_bytes(code, self._json_bytes(obj), self.json_content_type)

    def _send_sse(self, events_bytes: bytes, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(events_bytes)))
        self.end_headers()
        self.close_connection = True
        if self.command != "HEAD":
            self.wfile.write(events_bytes)
