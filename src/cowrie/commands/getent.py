# SPDX-FileCopyrightText: 2026 Cowrie H100 Classroom Honeypot
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Emulates glibc getent over the honeypot's virtual /etc databases.
# ABOUTME: Never performs real DNS or host NSS lookups.

from __future__ import annotations

import getopt
from typing import Any

from cowrie.shell import fs, stock_usage
from cowrie.shell.command import HoneyPotCommand

commands: dict[str, Any] = {}

_KNOWN_DBS = frozenset(
    {
        "passwd",
        "group",
        "shadow",
        "gshadow",
        "hosts",
        "ahosts",
        "ahostsv4",
        "services",
        "protocols",
        "networks",
        "ethers",
    }
)


class Command_getent(HoneyPotCommand):
    """glibc getent command backed solely by the honeypot's fake filesystem."""

    def _read_lines(self, path: str) -> list[str]:
        try:
            raw = self.fs.file_contents(path)
        except (fs.FileNotFound, Exception):
            return []
        return raw.decode("utf-8", errors="replace").splitlines()

    def _is_root(self) -> bool:
        return int(self.user.get("uid", 0)) == 0

    def call(self) -> None:
        argv0 = getattr(self.pp, "argv0", None) or "getent"
        resp = stock_usage.lookup("getent", self.args, argv0=argv0, path="/usr/bin/getent")
        if resp is not None:
            out, err, rc = resp
            if err:
                self.errorWrite(err)
            if out:
                self.write(out)
            self.exit_code = rc
            return

        try:
            opts, pos = getopt.gnu_getopt(
                self.args,
                "s:iV?",
                ["service=", "no-idn", "help", "usage", "version"],
            )
        except getopt.GetoptError as err:
            if err.opt and len(err.opt) > 1:
                self.errorWrite(f"{argv0}: unrecognized option '--{err.opt}'\n")
            else:
                self.errorWrite(f"{argv0}: invalid option -- '{err.opt}'\n")
            self.errorWrite(
                f"Try `{argv0} --help' or `{argv0} --usage' for more information.\n"
            )
            self.exit_code = 64
            return

        for opt, _val in opts:
            if opt in ("--help", "-?"):
                r = stock_usage.lookup("getent", ["--help"], argv0=argv0, path="/usr/bin/getent")
                if r is not None:
                    self.write(r[0])
                return
            if opt in ("--version", "-V"):
                r = stock_usage.lookup("getent", ["--version"], argv0=argv0, path="/usr/bin/getent")
                if r is not None:
                    self.write(r[0])
                return
            if opt == "--usage":
                self.write(
                    f"Usage: {argv0} [-i?V] [-s CONFIG] [--service=CONFIG] [--no-idn] [--help]\n"
                    "            [--usage] [--version] database [key ...]\n"
                )
                return

        if not pos:
            r = stock_usage.lookup("getent", [], argv0=argv0, path="/usr/bin/getent")
            if r is not None:
                if r[1]:
                    self.errorWrite(r[1])
                if r[0]:
                    self.write(r[0])
                self.exit_code = r[2]
            return

        db = pos[0]
        keys = pos[1:]

        if db not in _KNOWN_DBS:
            self.errorWrite(f"Unknown database: {db}\n")
            self.write(f"Try `{argv0} --help' or `{argv0} --usage' for more information.\n")
            self.exit_code = 1
            return

        if db == "passwd":
            self._colon_db("/etc/passwd", keys, id_col=2, root_only=False)
        elif db == "group":
            self._colon_db("/etc/group", keys, id_col=2, root_only=False)
        elif db == "shadow":
            self._colon_db("/etc/shadow", keys, id_col=None, root_only=True)
        elif db == "gshadow":
            self._colon_db("/etc/gshadow", keys, id_col=None, root_only=True)
        elif db in ("hosts", "ahosts", "ahostsv4"):
            self._hosts_db(db, keys)
        elif db == "services":
            self._services_db(keys)
        elif db == "protocols":
            self._table_db("/etc/protocols", keys)
        elif db == "networks":
            self._table_db("/etc/networks", keys)
        elif db == "ethers":
            self._ethers_db(keys)

    def _colon_db(
        self, path: str, keys: list[str], id_col: int | None, root_only: bool
    ) -> None:
        if root_only and not self._is_root():
            if keys:
                self.exit_code = 2
            return
        lines = [ln for ln in self._read_lines(path) if ln.strip() and not ln.startswith("#")]
        if not keys:
            for ln in lines:
                self.write(ln + "\n")
            return
        for key in keys:
            found = False
            is_num = id_col is not None and key.isdigit()
            for ln in lines:
                parts = ln.split(":")
                if not parts:
                    continue
                if parts[0] == key or (
                    is_num and id_col is not None and len(parts) > id_col and parts[id_col] == key
                ):
                    self.write(ln + "\n")
                    found = True
                    break
            if not found:
                self.exit_code = 2

    def _parse_hosts(self) -> list[tuple[str, list[str]]]:
        entries: list[tuple[str, list[str]]] = []
        for raw in self._read_lines("/etc/hosts"):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) >= 2:
                entries.append((parts[0], parts[1:]))
        return entries

    def _hosts_db(self, db: str, keys: list[str]) -> None:
        entries = self._parse_hosts()
        if db == "ahostsv4":
            entries = [(ip, names) for ip, names in entries if ":" not in ip]

        if not keys:
            for ip, names in entries:
                self.write(f"{ip:<15} {' '.join(names)}\n")
            return

        for key in keys:
            key_l = key.lower()
            matches = [
                (ip, names)
                for ip, names in entries
                if ip.lower() == key_l or any(n.lower() == key_l for n in names)
            ]
            if not matches:
                self.exit_code = 2
                continue
            if db == "hosts":
                # Prefer IPv6 if present for hostname lookup (like glibc), else first match.
                ip, names = matches[-1] if any(":" in m[0] for m in matches) else matches[0]
                self.write(f"{ip:<15} {' '.join(names)}\n")
            else:
                for ip, names in matches:
                    canon = names[0]
                    self.write(f"{ip:<15} STREAM {canon}\n")
                    self.write(f"{ip:<15} DGRAM  \n")
                    self.write(f"{ip:<15} RAW    \n")

    def _services_db(self, keys: list[str]) -> None:
        entries: list[tuple[str, str, list[str]]] = []
        for raw in self._read_lines("/etc/services"):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) >= 2 and "/" in parts[1]:
                entries.append((parts[0], parts[1], parts[2:]))

        def fmt(name: str, port_proto: str, aliases: list[str]) -> str:
            tail = (" " + " ".join(aliases)) if aliases else ""
            return f"{name:<21} {port_proto}{tail}\n"

        if not keys:
            for name, pp, aliases in entries:
                self.write(fmt(name, pp, aliases))
            return

        for key in keys:
            found = False
            for name, pp, aliases in entries:
                port, _proto = pp.split("/", 1)
                if key == name or key in aliases or key == pp or (key.isdigit() and key == port):
                    self.write(fmt(name, pp, aliases))
                    found = True
                    break
            if not found:
                self.exit_code = 2

    def _table_db(self, path: str, keys: list[str]) -> None:
        entries: list[tuple[str, str, list[str]]] = []
        for raw in self._read_lines(path):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) >= 2:
                entries.append((parts[0], parts[1], parts[2:]))

        def fmt(name: str, val: str, aliases: list[str]) -> str:
            tail = (" " + " ".join(aliases)) if aliases else ""
            return f"{name:<21} {val}{tail}\n"

        if not keys:
            for name, val, aliases in entries:
                self.write(fmt(name, val, aliases))
            return

        for key in keys:
            found = False
            for name, val, aliases in entries:
                if key == name or key == val or key in aliases:
                    self.write(fmt(name, val, aliases))
                    found = True
                    break
            if not found:
                self.exit_code = 2

    def _ethers_db(self, keys: list[str]) -> None:
        if not keys:
            self.errorWrite("Enumeration not supported on ethers\n")
            self.exit_code = 3
            return
        entries: list[tuple[str, str]] = []
        for raw in self._read_lines("/etc/ethers"):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) >= 2:
                entries.append((parts[0], parts[1]))
        for key in keys:
            key_l = key.lower()
            found = False
            for mac, host in entries:
                if mac.lower() == key_l or host.lower() == key_l:
                    self.write(f"{mac} {host}\n")
                    found = True
                    break
            if not found:
                self.exit_code = 2


commands["/usr/bin/getent"] = Command_getent
commands["/bin/getent"] = Command_getent
commands["getent"] = Command_getent
