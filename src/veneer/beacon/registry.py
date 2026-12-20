"""Static, declarative registry of every service the beacon can emulate.

Adding a service means adding one entry here, in code review; nothing is ever discovered by
scanning a directory or importing modules by name at runtime.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType

from .handlers.dcgm import DCGMHandler
from .handlers.docker import DockerAPIHandler
from .handlers.jupyter import JupyterHandler
from .handlers.mcp import MCPHandler
from .handlers.ollama import OllamaHandler
from .handlers.ray import RayHandler
from .handlers.vllm import VLLMHandler
from .http_base import _QuietBaseHandler


@dataclass(frozen=True)
class ServicePlugin:
    """One emulated service: its handler, default port and the wire behaviour it imitates."""

    name: str
    handler: type[_QuietBaseHandler]
    default_port: int
    label: str
    # The framework whose HTTP quirks (errors, Server header, JSON style) the handler mimics.
    wire_profile: str
    # Attack surfaces the service exposes (used for reporting and parity checks).
    surfaces: tuple[str, ...]


REGISTRY: MappingProxyType[str, ServicePlugin] = MappingProxyType(
    {
        "dcgm": ServicePlugin(
            "dcgm", DCGMHandler, 9400, "DCGM Exporter", "go-net/http", ("metrics", "telemetry"),
        ),
        "ray": ServicePlugin(
            "ray", RayHandler, 8265, "Ray Dashboard/Jobs", "aiohttp",
            ("dashboard", "jobs-api", "shell", "telemetry", "mcp"),
        ),
        "vllm": ServicePlugin(
            "vllm", VLLMHandler, 8000, "vLLM OpenAI API", "uvicorn-fastapi",
            ("openai-api", "sse", "telemetry", "mcp"),
        ),
        "ollama": ServicePlugin(
            "ollama", OllamaHandler, 11434, "Ollama API", "go-net/http",
            ("ollama-api", "telemetry"),
        ),
        "docker": ServicePlugin(
            "docker", DockerAPIHandler, 2375, "Docker Engine API", "docker-engine",
            ("engine-api", "image-load", "exec", "shell", "telemetry", "mcp"),
        ),
        "jupyter": ServicePlugin(
            "jupyter", JupyterHandler, 8888, "JupyterLab API", "tornado",
            ("lab-ui", "kernels", "terminals", "contents", "telemetry"),
        ),
        "mcp": ServicePlugin(
            "mcp", MCPHandler, 8080, "MCP Server", "uvicorn-fastapi", ("mcp", "telemetry"),
        ),
    }
)


def plugin(name: str) -> ServicePlugin:
    """The registered plugin called ``name`` (``KeyError`` if there is none)."""
    return REGISTRY[name]


def handlers() -> dict[str, type[_QuietBaseHandler]]:
    """``{service name: handler class}`` for every registered service."""
    return {name: p.handler for name, p in REGISTRY.items()}
