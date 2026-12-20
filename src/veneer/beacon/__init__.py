"""Multi-protocol NVIDIA DGX H100 GPU/AI honeypot beacon & capture service.

Exposes realistic capture-only AI infrastructure endpoints on the
configured honeypot IP (zero outbound traffic, zero command/container execution):
  - :9400  NVIDIA DCGM Exporter (/metrics)  -> Shodan/FOFA H100 GPU beacon
  - :8265  Anyscale Ray Dashboard & Jobs API -> ShadowRay / PyLoose RCE capture
  - :8000  vLLM OpenAI-compatible API       -> LLMjacking prompt & liveness capture
  - :11434 Ollama API                       -> Ollama LLMjacking capture
  - :2375  Docker Engine API (nvidia rt)    -> TeamTNT / GPU container payload capture
  - :8888  JupyterLab / Notebook Server API -> Human GPU hunter / notebook RCE capture
  - :8080  Model Context Protocol server     -> MCP scanner / tool-call capture

All requests, Ray job entrypoints, Docker container images/commands, and
LLMjacking prompts are logged as JSON lines to ``--log``.

Layout: ``state`` holds every mutable global (always accessed as ``state.NAME``),
``limits`` the static caps/regexes, ``persona`` the profile views, and the remaining
modules the synthesizers, HTTP plumbing, per-service ``handlers`` and ``server``.
The legacy ``scripts/gpu_ai_beacon.py`` is a thin CLI/compat shim over this package.
"""

from __future__ import annotations

from . import state
from .eventlog import log_event
from .handlers import (
    DCGMHandler,
    DockerAPIHandler,
    JupyterHandler,
    MCPHandler,
    OllamaHandler,
    RayHandler,
    VLLMHandler,
)
from .persona import PROFILES, load_profile_file, profile_from_veneer
from .server import main

__all__ = [
    "PROFILES",
    "DCGMHandler",
    "DockerAPIHandler",
    "JupyterHandler",
    "MCPHandler",
    "OllamaHandler",
    "RayHandler",
    "VLLMHandler",
    "load_profile_file",
    "log_event",
    "main",
    "profile_from_veneer",
    "state",
]
