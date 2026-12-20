# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
This module contains authentication code
"""

from __future__ import annotations

import configparser
import hashlib
import ipaddress
import json
import os
import re
import secrets
import tempfile
from collections import OrderedDict
from os import path
from pathlib import Path
from random import randint
from re import Pattern
from typing import Any

from twisted.internet import reactor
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

# Bounded LRU cap on tracked source IPs / /24 subnets in AuthRandom.
MAX_TRACKED_SUBNETS = 4096

# Debounced checkpoint interval (seconds) when Twisted reactor is running.
CHECKPOINT_INTERVAL = 5.0

_META_KEYS = frozenset({"cache", "_salt"})

# Singleton caches keyed by config path / mtime so login attempts do not
# re-read and re-parse userdb.txt or auth_random.json from disk every time.
_USERDB_CACHE: dict[tuple[str, int, int], UserDB] = {}
_AUTHRANDOM_CACHE: dict[tuple[str, str], AuthRandom] = {}


def clear_auth_cache() -> None:
    """Clear singleton auth caches (primarily for tests)."""
    for inst in list(_AUTHRANDOM_CACHE.values()):
        call = getattr(inst, "_checkpoint_call", None)
        if call is not None and call.active():
            call.cancel()
            inst._checkpoint_call = None
    _USERDB_CACHE.clear()
    _AUTHRANDOM_CACHE.clear()


def _userdb_cache_key() -> tuple[str, int, int]:
    try:
        etc_path = CowrieConfig.get("honeypot", "etc_path")
    except configparser.Error:
        etc_path = ""
    if etc_path:
        userdb_path = Path(etc_path) / "userdb.txt"
        try:
            st = userdb_path.stat()
            if userdb_path.is_file():
                return (str(userdb_path), st.st_mtime_ns, st.st_size)
        except OSError:
            pass
    return ("", 0, 0)


def _authrandom_cache_key() -> tuple[str, str]:
    try:
        state_path = CowrieConfig.get("honeypot", "state_path")
    except configparser.Error:
        state_path = ""
    try:
        params = CowrieConfig.get("honeypot", "auth_class_parameters")
    except configparser.Error:
        params = ""
    return (f"{state_path}/auth_random.json", params)


def get_auth_instance(auth_cls: Any) -> Any:
    """Return a singleton-cached auth backend for ``UserDB`` / ``AuthRandom``.

    Custom auth classes or test mocks bypass the cache and are instantiated
    directly.
    """
    if auth_cls is _USERDB_CLASS:
        key = _userdb_cache_key()
        cached = _USERDB_CACHE.get(key)
        if cached is not None:
            return cached
        if len(_USERDB_CACHE) >= 8:
            _USERDB_CACHE.clear()
        inst = _USERDB_CLASS()
        _USERDB_CACHE[key] = inst
        return inst

    if auth_cls is _AUTHRANDOM_CLASS:
        key_ar = _authrandom_cache_key()
        cached_ar = _AUTHRANDOM_CACHE.get(key_ar)
        if cached_ar is not None:
            return cached_ar
        if len(_AUTHRANDOM_CACHE) >= 8:
            _AUTHRANDOM_CACHE.clear()
        inst_ar = _AUTHRANDOM_CLASS()
        _AUTHRANDOM_CACHE[key_ar] = inst_ar
        return inst_ar

    return auth_cls()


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
    checkpoint_interval: float = CHECKPOINT_INTERVAL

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

        self.uservar: OrderedDict[Any, Any] = OrderedDict()
        self.uservar_file: str = "{}/auth_random.json".format(
            CowrieConfig.get("honeypot", "state_path")
        )
        self._dirty: bool = False
        self._checkpoint_call: Any = None
        self._shutdown_registered: bool = False
        self._salt: str = ""
        self.loadvars()
        if not self._salt:
            self._salt = secrets.token_hex(16)
            self.uservar["_salt"] = self._salt

    def _digest_tried(self, userpass: str) -> str:
        """Salted SHA-256 digest for tried password deduplication."""
        return hashlib.sha256(
            f"{self._salt}:{userpass}".encode("utf-8", errors="replace")
        ).hexdigest()

    def _evict_if_needed(self) -> None:
        """Bound tracked subnet/IP entries to MAX_TRACKED_SUBNETS using LRU.

        Evicts unauthenticated/in-progress entries first so successful logins
        are preserved wherever possible; only evicts oldest successful logins
        if every tracked entry has already succeeded.
        """
        tracked = [k for k in self.uservar if k not in _META_KEYS]
        excess = len(tracked) - MAX_TRACKED_SUBNETS
        if excess <= 0:
            return
        unauthenticated = [
            k
            for k in tracked
            if not (
                isinstance(self.uservar[k], dict)
                and "user" in self.uservar[k]
                and "pw" in self.uservar[k]
            )
        ]
        for key in unauthenticated[:excess]:
            self.uservar.pop(key, None)
            excess -= 1
        if excess > 0:
            remaining = [k for k in self.uservar if k not in _META_KEYS]
            for key in remaining[:excess]:
                self.uservar.pop(key, None)

    def loadvars(self) -> None:
        """
        Load user vars from json file into bounded OrderedDict.
        """
        if path.isfile(self.uservar_file):
            with open(self.uservar_file, encoding="utf-8") as fp:
                try:
                    loaded = json.load(fp)
                except Exception:
                    loaded = {}
            if isinstance(loaded, dict):
                self.uservar = OrderedDict(loaded)
                salt = self.uservar.get("_salt")
                if isinstance(salt, str) and salt:
                    self._salt = salt
                self._evict_if_needed()
            else:
                self.uservar = OrderedDict()

    def flush_checkpoint(self) -> None:
        """Atomically persist uservar to disk via tempfile + os.replace."""
        if self._checkpoint_call is not None:
            if self._checkpoint_call.active():
                self._checkpoint_call.cancel()
            self._checkpoint_call = None
        if not self._dirty:
            return
        parent_dir = path.dirname(self.uservar_file) or "."
        os.makedirs(parent_dir, exist_ok=True)
        tmp_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=parent_dir,
                prefix=".auth_random_",
                suffix=".tmp",
                delete=False,
            ) as fp:
                tmp_path = fp.name
                json.dump(self.uservar, fp)
                fp.flush()
                try:
                    os.fsync(fp.fileno())
                except OSError:
                    pass
            os.replace(tmp_path, self.uservar_file)
            self._dirty = False
        except Exception:
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            raise

    def savevars(self) -> None:
        """Coalesce disk writes into debounced atomic checkpoints when the
        Twisted reactor is running, or flush immediately otherwise."""
        self._dirty = True
        if getattr(reactor, "running", False):
            if self._checkpoint_call is None or not self._checkpoint_call.active():
                self._checkpoint_call = reactor.callLater(
                    self.checkpoint_interval, self.flush_checkpoint
                )
            if not self._shutdown_registered and hasattr(
                reactor, "addSystemEventTrigger"
            ):
                reactor.addSystemEventTrigger(
                    "before", "shutdown", self.flush_checkpoint
                )
                self._shutdown_registered = True
        else:
            self.flush_checkpoint()

    def checklogin(self, thelogin: bytes, thepasswd: bytes, src_ip: str) -> bool:
        """
        Every new source IP will have to try a random number of times between
        'mintry' and 'maxtry' before succeeding to login.
        All username/password combinations must be different.
        The successful login combination is stored with the IP address.
        Successful username/passwords pairs are also cached for 'maxcache' times.
        This is to allow access for returns from different IP addresses.
        Variables are saved in 'auth_random.json' in the state directory.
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
            self.uservar.move_to_end(instance_key)
            self._evict_if_needed()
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
            self.uservar.move_to_end(instance_key)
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

        tried_digest = self._digest_tried(userpass)
        # Don't count repeated username/password combinations
        if tried_digest in ipinfo["tried"] or userpass in ipinfo["tried"]:
            self._log.info("already tried this combination")
            self.savevars()
            return auth

        ipinfo["try"] += 1
        attempts: int = ipinfo["try"]
        need: int = ipinfo["max"]
        self._log.info("login attempt: {attempts}", attempts=attempts)

        # Check if enough login attempts are tried
        if attempts < need:
            ipinfo["tried"].append(tried_digest)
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
                ipinfo["tried"].append(tried_digest)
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


_USERDB_CLASS = UserDB
_AUTHRANDOM_CLASS = AuthRandom
