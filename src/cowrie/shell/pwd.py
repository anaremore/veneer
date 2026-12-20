# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause


from __future__ import annotations

import hashlib
import sys
import time
from binascii import crc32
from collections import OrderedDict
from typing import TYPE_CHECKING, Any

from twisted.logger import Logger

from cowrie.core.honeyfs import read_honeyfs_bytes

if TYPE_CHECKING:
    from cowrie.shell.fs import HoneyPotFilesystem

# Accounts created for logins whose name is not in <honeyfs>/etc/passwd (see
# Passwd.setpwentry), by name. Every Passwd() and Group() of this process
# includes them, so a session's files resolve to its user's name in ls, id
# and the rest, as they would for an account useradd had created. Bounded:
# past MAX_SESSION_USERS names the least recently used account is forgotten.
_session_users: OrderedDict[str, dict[str, Any]] = OrderedDict()
_session_groups: OrderedDict[str, dict[str, Any]] = OrderedDict()
MAX_SESSION_USERS = 4096

# useradd's UID_MIN and UID_MAX from a stock /etc/login.defs.
_UID_MIN = 1000
_UID_MAX = 60000


class Passwd:
    """
    This class contains code to handle the users and their properties in
    /etc/passwd. Note that contrary to the name, it does not handle any
    passwords.
    """

    _log = Logger()

    passwd: list[dict[str, Any]]

    def __init__(self) -> None:
        self.passwd = []
        self.load()

    def load(self) -> None:
        """
        Load /etc/passwd
        """
        try:
            raw = read_honeyfs_bytes("etc/passwd").decode("ascii")
        except Exception:
            self._log.failure("ERROR: Failed to load /etc/passwd")
            sys.exit(2)

        for rawline in raw.splitlines():
            line = rawline.strip()
            if not line:
                continue

            if line.startswith("#"):
                continue

            if len(line.split(":")) != 7:
                self._log.info(
                    "Error parsing line `{line}` in <honeyfs>/etc/passwd", line=line
                )
                continue

            (
                pw_name,
                pw_passwd,
                pw_uid,
                pw_gid,
                pw_gecos,
                pw_dir,
                pw_shell,
            ) = line.split(":")

            e: dict[str, str | int] = {}
            e["pw_name"] = pw_name
            e["pw_passwd"] = pw_passwd
            e["pw_gecos"] = pw_gecos
            e["pw_dir"] = pw_dir
            e["pw_shell"] = pw_shell
            try:
                e["pw_uid"] = int(pw_uid)
            except ValueError:
                e["pw_uid"] = 1001
            try:
                e["pw_gid"] = int(pw_gid)
            except ValueError:
                e["pw_gid"] = 1001

            self.passwd.append(e)

        names = {e["pw_name"] for e in self.passwd}
        for e in _session_users.values():
            if e["pw_name"] not in names:
                self.passwd.append(e)

    def save(self):
        """
        Save the user db
        Note: this is subject to races between cowrie instances, but hey ...
        """
        #        with open(self.passwd_file, 'w') as f:
        #            for (login, uid, passwd) in self.userdb:
        #                f.write('%s:%d:%s\n' % (login, uid, passwd))
        raise NotImplementedError

    def getpwnam(self, name: str) -> dict[str, Any]:
        """
        Get passwd entry for username
        """
        for e in self.passwd:
            if e["pw_name"] == name:
                return e
        raise KeyError("getpwnam(): name not found in passwd file: " + name)

    def getpwuid(self, uid: int) -> dict[str, Any]:
        """
        Get passwd entry for uid
        """
        for e in self.passwd:
            if uid == e["pw_uid"]:
                return e
        raise KeyError("getpwuid(): uid not found in passwd file: " + str(uid))

    def setpwentry(self, name: str) -> dict[str, Any]:
        """
        If the user is not in /etc/passwd, creates a new user entry for the session

        The account is numbered as useradd numbers a new one: the next uid
        after the highest regular one in use, with a group of the same name
        and number. A name keeps its entry for the life of the process.
        """
        entry = _session_users.get(name)
        if entry is None:
            groups = Group()
            used = {e["pw_uid"] for e in self.passwd}
            used |= {e["gr_gid"] for e in groups.group}
            uid = 1 + max(
                (u for u in used if _UID_MIN <= u < _UID_MAX), default=_UID_MIN - 1
            )
            while uid in used:
                uid += 1
            entry = {
                "pw_name": name,
                "pw_passwd": "x",
                "pw_gecos": ",,,",
                "pw_dir": "/home/" + name,
                "pw_shell": "/bin/bash",
                "pw_uid": uid,
                "pw_gid": uid,
            }
            _session_users[name] = entry
            _session_groups.setdefault(
                name, {"gr_name": name, "gr_gid": uid, "gr_mem": ""}
            )
            while len(_session_users) > MAX_SESSION_USERS:
                old, _ = _session_users.popitem(last=False)
                _session_groups.pop(old, None)
        else:
            _session_users.move_to_end(name)
        if entry not in self.passwd:
            self.passwd.append(entry)
        return entry


def passwd_line(entry: dict[str, Any]) -> str:
    """An entry as its /etc/passwd line."""
    return ":".join(
        str(entry[key])
        for key in (
            "pw_name",
            "pw_passwd",
            "pw_uid",
            "pw_gid",
            "pw_gecos",
            "pw_dir",
            "pw_shell",
        )
    )


_CRYPT_ALPHABET = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _crypt_chars(seed: bytes, count: int) -> str:
    digest = b""
    block = seed
    while len(digest) < count:
        block = hashlib.sha256(block).digest()
        digest += block
    return "".join(_CRYPT_ALPHABET[b % 64] for b in digest[:count])


def account_created(name: str, earliest: float) -> float:
    """When a session account was made, as the files useradd wrote say: a
    fixed day for the name, some weeks to months after ``earliest`` and
    before now."""
    days = 30 + crc32(name.encode("utf-8", errors="replace")) % 240
    created = earliest + days * 86400 + 9 * 3600 + crc32(b"t" + name.encode()) % 28800
    return min(created, time.time() - 7 * 86400)


def install_session_user(fs: HoneyPotFilesystem, entry: dict[str, Any]) -> None:
    """Make a session account look like one useradd created: its lines in
    /etc/passwd, /etc/group, /etc/shadow and /etc/gshadow, and a home made
    from /etc/skel. Anything already there is left as it is."""
    import stat

    from cowrie.shell import fs as fsmod

    name = str(entry["pw_name"])
    uid = int(entry["pw_uid"])
    gid = int(entry["pw_gid"])
    home = str(entry["pw_dir"])
    seed = name.encode("utf-8", errors="replace")

    base = fs.getfile("/home") or fs.getfile("/")
    created = account_created(name, float(base[fsmod.A_CTIME]) if base else time.time())
    shadow_hash = f"$y$j9T${_crypt_chars(b'salt' + seed, 22)}${_crypt_chars(b'hash' + seed, 43)}"
    lines = {
        "/etc/passwd": passwd_line(entry),
        "/etc/group": f"{name}:x:{gid}:",
        "/etc/shadow": f"{name}:{shadow_hash}:{int(created // 86400)}:0:99999:7:::",
        "/etc/gshadow": f"{name}:!::",
    }
    for path, line in lines.items():
        try:
            data = fs.file_contents(path)
        except Exception:
            continue
        if any(
            existing.split(b":", 1)[0] == name.encode("utf-8", errors="replace")
            for existing in data.splitlines()
        ):
            continue
        if data and not data.endswith(b"\n"):
            data += b"\n"
        data += line.encode("utf-8", errors="replace") + b"\n"
        fs._ensure_private_fs()
        node = fs.getfile(path)
        if node is None:
            continue
        node[fsmod.A_CONTENTS] = data
        node[fsmod.A_REALFILE] = None
        node[fsmod.A_SIZE] = len(data)
        node[fsmod.A_CTIME] = created

    if fs.exists(home):
        return
    try:
        fs.mkdir(home, uid, gid, 4096, stat.S_IFDIR | 0o750, ctime=created)
    except (OSError, fsmod.OperationNotPermitted):
        return
    skel = fs.getfile("/etc/skel")
    if not skel or skel[fsmod.A_TYPE] != fsmod.T_DIR:
        return
    for item in list(skel[fsmod.A_CONTENTS]):
        if item[fsmod.A_TYPE] != fsmod.T_FILE:
            continue
        src = "/etc/skel/" + item[fsmod.A_NAME]
        try:
            data = fs.file_contents(src)
        except Exception:
            continue
        dest = home + "/" + item[fsmod.A_NAME]
        try:
            if not fs.mkfile(dest, uid, gid, len(data), stat.S_IFREG | 0o644, ctime=created):
                continue
        except (OSError, fsmod.OperationNotPermitted):
            continue
        node = fs.getfile(dest)
        if node is not None:
            node[fsmod.A_CONTENTS] = data


def session_accounts(
    fs: HoneyPotFilesystem,
) -> tuple[list[tuple[str, int, int, str]], list[tuple[str, int, list[str]]]]:
    """The users and groups as this session's /etc/passwd and /etc/group
    list them: (name, uid, gid, home) and (name, gid, members). Falls back
    to the process-wide tables when a file cannot be read."""
    users: list[tuple[str, int, int, str]] = []
    groups: list[tuple[str, int, list[str]]] = []
    try:
        for raw in fs.file_contents("/etc/passwd").decode("utf-8", "replace").splitlines():
            parts = raw.split(":")
            if len(parts) == 7 and parts[2].isdigit() and parts[3].isdigit():
                users.append((parts[0], int(parts[2]), int(parts[3]), parts[5]))
    except Exception:
        users = [
            (e["pw_name"], e["pw_uid"], e["pw_gid"], e["pw_dir"]) for e in Passwd().passwd
        ]
    try:
        for raw in fs.file_contents("/etc/group").decode("utf-8", "replace").splitlines():
            parts = raw.split(":")
            if len(parts) == 4 and parts[2].isdigit():
                members = [m for m in parts[3].split(",") if m]
                groups.append((parts[0], int(parts[2]), members))
    except Exception:
        groups = [
            (e["gr_name"], e["gr_gid"], [m for m in str(e["gr_mem"]).split(",") if m])
            for e in Group().group
        ]
    return users, groups


def user_groups(
    name: str, gid: int, groups: list[tuple[str, int, list[str]]]
) -> list[tuple[int, str]]:
    """A user's groups as initgroups() gives them: the primary group first,
    then each group that lists the user as a member, in file order."""
    names = {g: n for n, g, _ in reversed(groups)}
    result = [(gid, names.get(gid, str(gid)))]
    for gname, ggid, members in groups:
        if name in members and all(ggid != g for g, _ in result):
            result.append((ggid, gname))
    return result


class Group:
    """
    This class contains code to handle the groups and their properties in
    /etc/group.
    """

    _log = Logger()

    group: list[dict[str, Any]]

    def __init__(self) -> None:
        self.group = []
        self.load()

    def load(self) -> None:
        """
        Load /etc/group
        """
        try:
            raw = read_honeyfs_bytes("etc/group").decode("ascii")
        except Exception:
            self._log.failure("ERROR: Failed to load /etc/group")
            sys.exit(2)

        for rawline in raw.splitlines():
            line = rawline.strip()
            if not line:
                continue

            if line.startswith("#"):
                continue

            (gr_name, _, gr_gid, gr_mem) = line.split(":")

            e: dict[str, str | int] = {}
            e["gr_name"] = gr_name
            try:
                e["gr_gid"] = int(gr_gid)
            except ValueError:
                e["gr_gid"] = 1001
            e["gr_mem"] = gr_mem

            self.group.append(e)

        names = {e["gr_name"] for e in self.group}
        for e in _session_groups.values():
            if e["gr_name"] not in names:
                self.group.append(e)

    def save(self) -> None:
        """
        Save the group db
        Note: this is subject to races between cowrie instances, but hey ...
        """
        raise NotImplementedError

    def getgrnam(self, name: str) -> dict[str, Any]:
        """
        Get group entry for groupname
        """
        for e in self.group:
            if name == e["gr_name"]:
                return e
        raise KeyError("getgrnam(): name not found in group file: " + name)

    def getgrgid(self, uid: int) -> dict[str, Any]:
        """
        Get group entry for gid
        """
        for e in self.group:
            if uid == e["gr_gid"]:
                return e
        raise KeyError("getgruid(): uid not found in group file: " + str(uid))
