# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
This module contains authentication code
"""

from __future__ import annotations

import configparser
import ipaddress
import json
import re
from collections import OrderedDict
from os import path
from pathlib import Path
from random import randint
from re import Pattern
from typing import Any

from twisted.logger import Logger

from cowrie.core.config import CowrieConfig
from cowrie.core.resources import read_data_bytes

_USERDB_DEFAULTS: list[str] = [
    "root:x:!root",
    "root:x:!123456",
    "root:x:!/honeypot/i",
    "root:x:*",
    "phil:x:*",
    "phil:x:fout",
]

# Per-client-instance password overrides set via `passwd` or `chpasswd` inside
# an instance, bounded LRU so attacker-driven `chpasswd` loops cannot grow it
# without limit.
_IP_PASSWORDS: OrderedDict[tuple[str, bytes], bytes] = OrderedDict()
MAX_IP_PASSWORDS = 4096


def client_instance_key(ip: str) -> str:
    """Normalize a client IP to its instance-sharing key.

    When ``[honeypot] share_instance_scope = subnet24`` (Class C /24 for IPv4,
    /64 for IPv6), all hosts in the same /24 share one virtual filesystem,
    authorized_keys, per-instance password overrides, and AuthRandom state.
    Otherwise returns the exact IP string.
    """
    if not ip:
        return ""
    scope = (
        CowrieConfig.get("honeypot", "share_instance_scope", fallback="ip")
        .strip()
        .lower()
    )
    if scope in ("subnet24", "class_c", "24", "/24"):
        try:
            addr = ipaddress.ip_address(ip)
            if isinstance(addr, ipaddress.IPv4Address):
                return str(ipaddress.ip_network(f"{ip}/24", strict=False))
            return str(ipaddress.ip_network(f"{ip}/64", strict=False))
        except ValueError:
            return ip
    return ip


def set_ip_password(
    src_ip: str, username: str | bytes, password: str | bytes
) -> None:
    key = client_instance_key(src_ip)
    if not key:
        return
    u = username.encode("utf-8") if isinstance(username, str) else username
    p = password.encode("utf-8") if isinstance(password, str) else password
    _IP_PASSWORDS[(key, u)] = p
    _IP_PASSWORDS.move_to_end((key, u))
    while len(_IP_PASSWORDS) > MAX_IP_PASSWORDS:
        _IP_PASSWORDS.popitem(last=False)


def clear_ip_passwords() -> None:
    _IP_PASSWORDS.clear()


class UserDB:
    """
    By Walter de Jong <walter@sara.nl>
    """

    _log = Logger()

    def __init__(self) -> None:
        self.userdb: dict[
            tuple[Pattern[bytes] | bytes, Pattern[bytes] | bytes], bool
        ] = OrderedDict()
        self.load()

    def load(self) -> None:
        """
        load the user db
        """

        dblines: list[str]
        try:
            etc_path = CowrieConfig.get("honeypot", "etc_path")
        except configparser.Error:
            etc_path = ""

        userdb_path = Path(etc_path) / "userdb.txt" if etc_path else None
        if userdb_path and userdb_path.is_file():
            dblines = userdb_path.read_text(encoding="ascii").splitlines()
        else:
            try:
                dblines = (
                    read_data_bytes("etc", "userdb.example")
                    .decode("ascii")
                    .splitlines()
                )
            except FileNotFoundError:
                self._log.info(
                    "Could not read etc/userdb.txt, default database activated"
                )
                dblines = _USERDB_DEFAULTS

        for user in dblines:
            if not user.startswith("#"):
                try:
                    login = user.split(":")[0].encode("utf8")
                    password = user.split(":")[2].strip().encode("utf8")
                except IndexError:
                    continue
                else:
                    self.adduser(login, password)

    def checklogin(
        self, thelogin: bytes, thepasswd: bytes, src_ip: str = "0.0.0.0"
    ) -> bool:
        if CowrieConfig.getboolean("honeypot", "share_instance_by_ip", fallback=False):
            override = _IP_PASSWORDS.get((client_instance_key(src_ip), thelogin))
            if override is not None:
                return thepasswd == override

        for credentials, policy in self.userdb.items():
            login: bytes | Pattern[bytes]
            passwd: bytes | Pattern[bytes]
            login, passwd = credentials

            if self.match_rule(login, thelogin):
                if self.match_rule(passwd, thepasswd):
                    return policy

        return False

    def match_rule(self, rule: bytes | Pattern[bytes], data: bytes) -> bool | bytes:
        if isinstance(rule, bytes):
            return rule in [b"*", data]
        return bool(rule.search(data))

    def re_or_bytes(self, rule: bytes) -> Pattern[bytes] | bytes:
        """
        Convert a /.../ type rule to a regex, otherwise return the string as-is

        @param login: rule
        @type login: bytes
        """
        res = re.match(rb"/(.+)/(i)?$", rule)
        if res:
            return re.compile(res.group(1), re.IGNORECASE if res.group(2) else 0)

        return rule

    def adduser(self, login: bytes, passwd: bytes) -> None:
        """
        All arguments are bytes

        @param login: user id
        @type login: bytes
        @param passwd: password
        @type passwd: bytes
        """
        user = self.re_or_bytes(login)

        if passwd.startswith(b"!"):
            policy = False
            passwd = passwd[1:]
        else:
            policy = True

        p = self.re_or_bytes(passwd)
        self.userdb[(user, p)] = policy


class AuthRandom:
    """
    Alternative class that defines the checklogin() method.
    Users will be authenticated after a random number of attempts.
    """

    _log = Logger()

    def __init__(self) -> None:
        # Default values
        self.mintry: int
        self.maxtry: int
        self.maxcache: int

        try:
            parameters: str = CowrieConfig.get("honeypot", "auth_class_parameters")
            parlist: list[str] = parameters.split(",")
            self.mintry = int(parlist[0])
            self.maxtry = int(parlist[1])
            self.maxcache = int(parlist[2])
        except configparser.Error:
            self.mintry = 2
            self.maxtry = 5
            self.maxcache = 10

        if self.maxtry < self.mintry:
            self.maxtry = self.mintry + 1
            self._log.info(
                "maxtry < mintry, adjusting maxtry to: {maxtry}", maxtry=self.maxtry
            )

        self.uservar: dict[Any, Any] = {}
        self.uservar_file: str = "{}/auth_random.json".format(
            CowrieConfig.get("honeypot", "state_path")
        )
        self.loadvars()

    def loadvars(self) -> None:
        """
        Load user vars from json file
        """
        if path.isfile(self.uservar_file):
            with open(self.uservar_file, encoding="utf-8") as fp:
                try:
                    self.uservar = json.load(fp)
                except Exception:
                    self.uservar = {}

    def savevars(self) -> None:
        """
        Save the user vars to json file
        """
        data = self.uservar
        # Note: this is subject to races between cowrie logins
        with open(self.uservar_file, "w", encoding="utf-8") as fp:
            json.dump(data, fp)

    def checklogin(self, thelogin: bytes, thepasswd: bytes, src_ip: str) -> bool:
        """
        Every new source IP will have to try a random number of times between
        'mintry' and 'maxtry' before succeeding to login.
        All username/password combinations  must be different.
        The successful login combination is stored with the IP address.
        Successful username/passwords pairs are also cached for 'maxcache' times.
        This is to allow access for returns from different IP addresses.
        Variables are saved in 'uservar.json' in the data directory.
        """
        if CowrieConfig.getboolean("honeypot", "share_instance_by_ip", fallback=False):
            override = _IP_PASSWORDS.get((client_instance_key(src_ip), thelogin))
            if override is not None:
                return thepasswd == override

        auth: bool = False
        # Decode once and store/compare the text form everywhere, so an
        # attacker's stored credentials always match on return (and the JSON
        # state file stays readable instead of holding "b'root'").
        login: str = thelogin.decode("utf-8", errors="replace")
        passwd: str = thepasswd.decode("utf-8", errors="replace")
        userpass: str = login + ":" + passwd

        # Always reject honeypot-detection canary probes and nologin system accounts
        _nologin_accounts = {
            "daemon",
            "bin",
            "sys",
            "sync",
            "games",
            "man",
            "lp",
            "mail",
            "news",
            "uucp",
            "proxy",
            "www-data",
            "backup",
            "list",
            "irc",
            "gnats",
            "nobody",
            "sshd",
            "systemd-network",
            "systemd-resolve",
            "messagebus",
        }
        if login.lower() in _nologin_accounts or any(
            tok in userpass.lower() for tok in ("honeypot", "cowrie", "kippo")
        ):
            return False

        if "cache" not in self.uservar:
            self.uservar["cache"] = []
        cache = self.uservar["cache"]

        instance_key = client_instance_key(src_ip)
        # Check if it is the first visit from this client / subnet
        if instance_key not in self.uservar:
            self.uservar[instance_key] = {}
            ipinfo = self.uservar[instance_key]
            ipinfo["try"] = 0
            ipinfo["max"] = randint(self.mintry, self.maxtry)

            _generic_pws = {"123456", "password", "root", "admin"}
            if userpass in cache and passwd.lower() not in _generic_pws:
                ipinfo["try"] = ipinfo["max"]
                ipinfo["user"] = login
                ipinfo["pw"] = passwd
                self._log.info(
                    "Cross-subnet Stage-2 loader {src_ip} matched cached non-generic creds",
                    src_ip=src_ip,
                )
                self.savevars()
                return True

            self._log.info(
                "first time for {src_ip} (key={key}), need: {need}",
                src_ip=src_ip,
                key=instance_key,
                need=ipinfo["max"],
            )
        else:
            ipinfo = self.uservar[instance_key]
            if ipinfo.get("user") == login and ipinfo.get("pw") == passwd:
                self._log.info("Returning IP {src_ip} matched saved creds", src_ip=src_ip)
                return True

        ipinfo = self.uservar[instance_key]

        # Fill in missing variables
        if "max" not in ipinfo:
            ipinfo["max"] = randint(self.mintry, self.maxtry)
        if "try" not in ipinfo:
            ipinfo["try"] = 0
        if "tried" not in ipinfo:
            ipinfo["tried"] = []

        # Don't count repeated username/password combinations
        if userpass in ipinfo["tried"]:
            self._log.info("already tried this combination")
            self.savevars()
            return auth

        ipinfo["try"] += 1
        attempts: int = ipinfo["try"]
        need: int = ipinfo["max"]
        self._log.info("login attempt: {attempts}", attempts=attempts)

        # Check if enough login attempts are tried
        if attempts < need:
            ipinfo["tried"].append(userpass)
        elif attempts == need:
            ipinfo["user"] = login
            ipinfo["pw"] = passwd
            cache.append(userpass)
            if len(cache) > self.maxcache:
                cache.pop(0)
            auth = True
        # Returning after successful login
        elif attempts > need:
            if "user" not in ipinfo or "pw" not in ipinfo:
                self._log.info("return, but username or password not set!!!")
                ipinfo["tried"].append(userpass)
                ipinfo["try"] = 1
            else:
                self._log.info(
                    "login return, expect: [{user}/{pw}]",
                    user=ipinfo["user"],
                    pw=ipinfo["pw"],
                )
                if login == ipinfo["user"] and passwd == ipinfo["pw"]:
                    auth = True
        self.savevars()
        return auth
