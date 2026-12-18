#!/usr/bin/env python3
# ABOUTME: Renames honeyfs's admin account (mladmin) to this node's persona admin
# ABOUTME: ([honeypot] node_admin_user) in place, before build_h100_fs.py runs.
"""Give honeyfs this node's admin account.

honeyfs is written for the default persona, whose admin is ``mladmin``. A
node whose persona names another admin (``[honeypot] node_admin_user`` in
etc/cowrie.cfg) would otherwise show that admin in ``last`` and the auth log
but not in /etc/passwd or /home. With ``contents_path = honeyfs`` cowrie
serves those files from honeyfs itself, so the rename is made there:

- honeyfs/home/mladmin is renamed to honeyfs/home/<admin>;
- every whole-word ``mladmin`` in honeyfs's text files becomes ``<admin>``.

Run it from the cowrie directory, on the node's own copy of honeyfs (the
deploy does this in its staging copy), then rebuild etc/fs.pickle. Running
it again, or for the default persona, changes nothing.

Usage:
    python scripts/apply_persona.py [honeyfs_dir]
"""

from __future__ import annotations

import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
from cowrie.core.node_profile import node_admin_user  # noqa: E402

DEFAULT_ADMIN = "mladmin"
_NAME = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


def apply(honeyfs: Path, admin: str) -> tuple[int, bool]:
    """Rename the default admin to ``admin`` in ``honeyfs``. Returns the
    number of files rewritten and whether the home directory was moved."""
    if admin == DEFAULT_ADMIN:
        return 0, False
    if not _NAME.match(admin):
        raise SystemExit(f"apply_persona: {admin!r} is not a valid user name")
    moved = False
    old_home, new_home = honeyfs / "home" / DEFAULT_ADMIN, honeyfs / "home" / admin
    if old_home.is_dir():
        if new_home.is_dir():
            # An earlier run renamed it and a fresh honeyfs/home/mladmin has
            # since been unpacked over the tree: the fresh copy wins.
            shutil.rmtree(new_home)
        old_home.rename(new_home)
        moved = True
    pattern = re.compile(rb"\b" + DEFAULT_ADMIN.encode() + rb"\b")
    rewritten = 0
    for path in sorted(honeyfs.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        raw = path.read_bytes()
        if b"\x00" in raw or not pattern.search(raw):
            continue
        path.write_bytes(pattern.sub(admin.encode(), raw))
        rewritten += 1
    return rewritten, moved


def main() -> None:
    honeyfs = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "honeyfs"
    if not honeyfs.is_dir():
        raise SystemExit(f"apply_persona: no honeyfs at {honeyfs}")
    admin = node_admin_user()
    rewritten, moved = apply(honeyfs, admin)
    print(f"persona admin {admin}: {rewritten} files rewritten, home {'moved' if moved else 'unchanged'}")


if __name__ == "__main__":
    main()
