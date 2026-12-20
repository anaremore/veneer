"""Model Context Protocol server emulation."""

from __future__ import annotations

from ..eventlog import log_event
from ..http_base import _QuietBaseHandler


class MCPHandler(_QuietBaseHandler):
    """Capture-only Model Context Protocol server (Python SDK on uvicorn; zero execution)."""

    server_version = "uvicorn"
    error_style = "fastapi"
    service_name = "mcp_8080"
    json_compact = True

    def do_GET(self) -> None:
        if self._handle_telemetry(self.service_name, "GET") or self._handle_mcp_get(self.service_name):
            return
        log_event(
            {
                "service": self.service_name,
                "src_ip": self.client_address[0],
                "method": "GET",
                "path": self.path,
                "user_agent": self.headers.get("User-Agent", ""),
            }
        )
        self._send_bytes(404, b"Not Found", "text/plain; charset=utf-8")

    def do_POST(self) -> None:
        raw = self._read_body()
        body_text = raw.decode("utf-8", errors="replace")
        if self._handle_telemetry(self.service_name, "POST", body_text):
            return
        if self._handle_mcp_post(self.service_name, raw):
            return
        self._parse_json(raw)  # logs the request
        self._send_bytes(404, b"Not Found", "text/plain; charset=utf-8")
