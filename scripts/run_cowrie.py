# SPDX-License-Identifier: BSD-3-Clause
"""Cross-platform foreground launcher for the Veneer SSH honeypot (Cowrie core).

Configuration is driven entirely by environment variables so the same script
works under Docker, systemd, and a local dev checkout:

  VENEER_SSH_CFG      Path to the compiled ``runtime/ssh.cfg``
                      (default: ``<repo>/runtime/ssh.cfg`` if present; legacy
                      ``COWRIE_CFG`` is also supported as a fallback).
  VENEER_PROFILE      Path to the compiled ``runtime/profile.json``
                      (default: ``profile.json`` next to ``VENEER_SSH_CFG``).
  VENEER_RUNTIME_DIR  Optional. Re-root all runtime paths in ssh.cfg here
                      (used in containers, where host paths baked in by
                      ``veneer build`` do not exist).
  VENEER_DATA_DIR     Optional. Re-root all log/download/tty/state paths here.
  VENEER_SSH_KEY_DIR  Optional. Load SSH host keys (same file names) from here.

Any ``COWRIE_<SECTION>_<OPTION>`` variable still overrides individual keys.

Usage:
  python scripts/run_cowrie.py               # foreground, logs to stdout
  python scripts/run_cowrie.py -n cowrie     # explicit twistd arguments
"""

from __future__ import annotations

import os
import pathlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))


def _env_path(name: str) -> Path | None:
    value = os.environ.get(name, "").strip()
    return Path(value).expanduser() if value else None


def _resolve_cfg() -> Path | None:
    for var in ("VENEER_SSH_CFG", "COWRIE_CFG"):
        cfg = _env_path(var)
        if cfg is not None:
            if not cfg.is_file():
                sys.exit(f"[veneer] {var} points to a missing file: {cfg}")
            return cfg
    for name in ("ssh.cfg", "cowrie.cfg"):
        default = ROOT / "runtime" / name
        if default.is_file():
            return default
    return None


def _apply_config(cfg_path: Path | None) -> list[Path]:
    """Overlay the compiled ssh.cfg onto the shared CowrieConfig object.

    Cowrie modules import ``CowrieConfig`` by reference, so mutating it here,
    before twistd loads the plugin, is sufficient. Returns data dirs to create.
    """
    from cowrie.core.config import CowrieConfig

    if cfg_path is not None:
        read = CowrieConfig.read(str(cfg_path), encoding="utf-8")
        if not read:
            sys.exit(f"[veneer] Unable to read {cfg_path}")

    for section in ("honeypot", "shell", "output_jsonlog"):
        if not CowrieConfig.has_section(section):
            CowrieConfig.add_section(section)

    runtime_dir = _env_path("VENEER_RUNTIME_DIR")
    data_dir = _env_path("VENEER_DATA_DIR")
    key_dir = _env_path("VENEER_SSH_KEY_DIR")
    profile = _env_path("VENEER_PROFILE")
    if profile is None:
        base = runtime_dir or (cfg_path.parent if cfg_path is not None else None)
        if base is not None and (base / "profile.json").is_file():
            profile = base / "profile.json"

    # Re-root every path the compiler baked in (host paths from `veneer build`).
    remaps: list[tuple[str, str]] = []
    old_rt = CowrieConfig.get("honeypot", "etc_path", raw=True, fallback="").rstrip("/")
    old_dd = CowrieConfig.get("honeypot", "state_path", raw=True, fallback="").rstrip("/")
    if runtime_dir is not None and old_rt:
        remaps.append((old_rt, runtime_dir.as_posix().rstrip("/")))
    if data_dir is not None and old_dd:
        remaps.append((old_dd, data_dir.as_posix().rstrip("/")))
    # Longest prefix first so nested layouts (data inside runtime parent) map correctly.
    remaps.sort(key=lambda r: len(r[0]), reverse=True)
    for section in CowrieConfig.sections():
        for option in CowrieConfig.options(section):
            value = CowrieConfig.get(section, option, raw=True, fallback="")
            for old, new in remaps:
                if value == old or value.startswith(old + "/"):
                    CowrieConfig.set(section, option, new + value[len(old):])
                    break

    # Host keys copied to a container-readable dir (see docker-compose data-init).
    if key_dir is not None and CowrieConfig.has_section("ssh"):
        for option in CowrieConfig.options("ssh"):
            if option.endswith(("_private_key", "_public_key")):
                value = CowrieConfig.get("ssh", option, raw=True, fallback="")
                if value and (key_dir / Path(value).name).is_file():
                    CowrieConfig.set("ssh", option, (key_dir / Path(value).name).as_posix())

    if profile is not None:
        CowrieConfig.set("honeypot", "veneer_profile", profile.as_posix())

    dirs: list[Path] = []
    for section, option in (
        ("honeypot", "log_path"),
        ("honeypot", "download_path"),
        ("honeypot", "ttylog_path"),
    ):
        value = CowrieConfig.get(section, option, fallback="")
        if value:
            dirs.append(Path(value))
    return dirs


def main() -> None:
    os.chdir(ROOT)

    # Work around Twisted Windows bug where PureWindowsPath is unimported in filepath.py
    import twisted.python.filepath as _tfp

    if not hasattr(_tfp, "PureWindowsPath"):
        _tfp.PureWindowsPath = pathlib.PureWindowsPath  # type: ignore[attr-defined]

    for d in _apply_config(_resolve_cfg()):
        try:
            d.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            print(f"[veneer] WARNING: cannot create {d}: {exc}", file=sys.stderr)

    from twisted.scripts.twistd import run

    if len(sys.argv) == 1:
        sys.argv = (
            [sys.argv[0], "-n", "cowrie"]
            if os.name == "nt"
            else [sys.argv[0], "-n", "--pidfile=", "cowrie"]
        )
    run()


if __name__ == "__main__":
    main()
