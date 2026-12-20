"""Single source of truth shared by every Veneer surface (SSH shell, Beacon, verifier).

``facts`` derives keyed, per-deployment identifiers and loads the compiled ``facts.json``;
``vfs_sqlite`` stores the compiled virtual filesystem as a read-only SQLite database that
any surface can query lazily, without unpickling anything.
"""

from __future__ import annotations

from .facts import (
    PersonaFacts,
    boot_id,
    build_facts,
    docker_engine_id,
    hmac_hex,
    role_view,
    uptime_seconds,
)
from .vfs_sqlite import SQLiteVFS, VFSNode, write_vfs_sqlite

__all__ = [
    "PersonaFacts",
    "SQLiteVFS",
    "VFSNode",
    "boot_id",
    "build_facts",
    "docker_engine_id",
    "hmac_hex",
    "role_view",
    "uptime_seconds",
    "write_vfs_sqlite",
]
