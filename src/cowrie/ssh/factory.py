# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2016-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
SSH server factory with OpenSSH-aligned KEX/cipher proposals and MaxStartups
pre-auth admission control.
"""

from __future__ import annotations

import ipaddress
import random
import re
import time
from configparser import NoOptionError, NoSectionError
from typing import TYPE_CHECKING, Any

from twisted.conch.openssh_compat import primes
from twisted.conch.ssh import factory, keys, transport
from twisted.logger import Logger

from cowrie.core.config import CowrieConfig
from cowrie.ssh import connection
from cowrie.ssh import keys as cowriekeys
from cowrie.ssh import transport as shellTransport
from cowrie.ssh.userauth import HoneyPotSSHUserAuthServer

if TYPE_CHECKING:
    from twisted.cred import portal as tp

# OpenSSH default MaxStartups start:rate:full and per-/24 pre-auth socket cap.
DEFAULT_MAX_STARTUPS: tuple[int, int, int] = (10, 30, 100)
DEFAULT_MAX_STARTUPS_PER_SUBNET: int = 4

_IPV4_MAPPED_RE = re.compile(r"^::ffff:(\d+\.\d+\.\d+\.\d+)$", re.IGNORECASE)


def parse_max_startups(spec: str) -> tuple[int, int, int]:
    """Parse an OpenSSH MaxStartups string ('start:rate:full' or 'full')."""
    raw = spec.strip()
    if not raw:
        return DEFAULT_MAX_STARTUPS
    parts = raw.split(":")
    try:
        if len(parts) == 1:
            full = max(1, int(parts[0]))
            return (full, 100, full)
        if len(parts) == 3:
            start = max(1, int(parts[0]))
            rate = max(0, min(100, int(parts[1])))
            full = max(start, int(parts[2]))
            return (start, rate, full)
    except ValueError:
        pass
    return DEFAULT_MAX_STARTUPS


def _preauth_subnet_key(host: str) -> str:
    """Group pre-auth peers by IPv4 /24 or IPv6 /64 subnet."""
    if not host:
        return ""
    m = _IPV4_MAPPED_RE.match(host)
    if m:
        host = m.group(1)
    try:
        addr = ipaddress.ip_address(host)
        if isinstance(addr, ipaddress.IPv4Address):
            return str(ipaddress.ip_network(f"{host}/24", strict=False))
        return str(ipaddress.ip_network(f"{host}/64", strict=False))
    except ValueError:
        return host


# [ssh] ciphers/macs/compression exactly as shipped in upstream Cowrie's
# cowrie.cfg.dist and stock factory -- a well-known HASSH-server fingerprint.
_STOCK_COWRIE_LISTS: dict[str, tuple[tuple[bytes, ...], ...]] = {
    "ciphers": (
        (
            b"aes128-ctr", b"aes192-ctr", b"aes256-ctr", b"aes256-cbc",
            b"aes192-cbc", b"aes128-cbc", b"3des-cbc", b"cast128-cbc",
        ),
        (
            b"aes128-ctr", b"aes192-ctr", b"aes256-ctr", b"aes256-cbc",
            b"aes192-cbc", b"aes128-cbc", b"3des-cbc", b"blowfish-cbc", b"cast128-cbc",
        ),
    ),
    "macs": (
        (b"hmac-sha2-512", b"hmac-sha2-384", b"hmac-sha2-256", b"hmac-sha1", b"hmac-md5"),
    ),
    "compression": ((b"zlib@openssh.com", b"zlib", b"none"),),
}


class CowrieSSHFactory(factory.SSHFactory):
    """
    This factory creates HoneyPotSSHTransport instances
    They listen directly to the TCP port
    """

    _log = Logger()
    starttime: float | None = None
    privateKeys: dict[bytes, bytes]
    publicKeys: dict[bytes, bytes]
    primes: dict[int, list[tuple[int, int]]] | None = None
    portal: tp.Portal | None = None  # gets set by plugin
    ourVersionString: bytes = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"

    def __init__(self, backend: str = "shell", pool_handler: Any = None) -> None:
        self.pool_handler = pool_handler
        self.backend: str = backend
        self.privateKeys = {}
        self.publicKeys = {}
        self.services = {
            b"ssh-userauth": HoneyPotSSHUserAuthServer,
            b"ssh-connection": connection.CowrieSSHConnection,
        }
        start, rate, full = parse_max_startups(
            CowrieConfig.get("ssh", "max_startups", fallback="10:30:100")
        )
        self.max_startups_start: int = start
        self.max_startups_rate: int = rate
        self.max_startups_full: int = full
        self.max_startups_per_subnet: int = max(
            1,
            CowrieConfig.getint(
                "ssh",
                "max_startups_per_subnet",
                fallback=DEFAULT_MAX_STARTUPS_PER_SUBNET,
            ),
        )
        self._preauth_total: int = 0
        self._preauth_by_subnet: dict[str, int] = {}
        self._preauth_transports: dict[Any, str] = {}
        super().__init__()

    def _admit_preauth(self, peer_host: str) -> bool:
        """OpenSSH-shaped MaxStartups admission control plus per-/24 pre-auth cap."""
        subnet = _preauth_subnet_key(peer_host)
        if subnet and self._preauth_by_subnet.get(subnet, 0) >= self.max_startups_per_subnet:
            self._log.info(
                "MaxStartups per-subnet cap reached for {subnet} ({count}/{limit}); dropping pre-auth connection",
                subnet=subnet,
                count=self._preauth_by_subnet[subnet],
                limit=self.max_startups_per_subnet,
            )
            return False

        n = self._preauth_total
        if n >= self.max_startups_full:
            self._log.info(
                "MaxStartups full ({count}/{full}); dropping pre-auth connection from {host}",
                count=n,
                full=self.max_startups_full,
                host=peer_host,
            )
            return False

        if n >= self.max_startups_start:
            span = max(1, self.max_startups_full - self.max_startups_start)
            drop_prob = self.max_startups_rate + (
                (100.0 - self.max_startups_rate) * (n - self.max_startups_start) / span
            )
            if random.uniform(0.0, 100.0) < drop_prob:
                self._log.info(
                    "MaxStartups RED drop ({count}/{start}:{rate}:{full}, p={prob:.1f}%) for {host}",
                    count=n,
                    start=self.max_startups_start,
                    rate=self.max_startups_rate,
                    full=self.max_startups_full,
                    prob=drop_prob,
                    host=peer_host,
                )
                return False

        return True

    def register_preauth(self, proto: Any, peer_host: str) -> None:
        """Track a newly accepted unauthenticated SSH transport."""
        if proto in self._preauth_transports:
            return
        subnet = _preauth_subnet_key(peer_host)
        self._preauth_transports[proto] = subnet
        self._preauth_total += 1
        if subnet:
            self._preauth_by_subnet[subnet] = self._preauth_by_subnet.get(subnet, 0) + 1

    def release_preauth(self, proto: Any) -> None:
        """Decrement pre-auth tracking on auth completion or disconnect (idempotent)."""
        subnet = self._preauth_transports.pop(proto, None)
        if subnet is None:
            return
        self._preauth_total = max(0, self._preauth_total - 1)
        if subnet:
            remaining = self._preauth_by_subnet.get(subnet, 0) - 1
            if remaining <= 0:
                self._preauth_by_subnet.pop(subnet, None)
            else:
                self._preauth_by_subnet[subnet] = remaining

    def startFactory(self) -> None:
        # For use by the uptime command
        self.starttime = time.time()

        # Load/create keys
        try:
            public_key_auth = [
                i.encode("utf-8")
                for i in CowrieConfig.get("ssh", "public_key_auth").split(",")
            ]
        except (NoOptionError, NoSectionError):
            # no keys defined, use the three most common pub keys of OpenSSH
            public_key_auth = [b"ssh-rsa", b"ecdsa-sha2-nistp256", b"ssh-ed25519"]
        for key in public_key_auth:
            if key == b"ssh-rsa":
                rsaPubKeyString, rsaPrivKeyString = cowriekeys.getRSAKeys()
                self.publicKeys[key] = keys.Key.fromString(data=rsaPubKeyString)
                self.privateKeys[key] = keys.Key.fromString(data=rsaPrivKeyString)
            elif key == b"ecdsa-sha2-nistp256":
                ecdsaPuKeyString, ecdsaPrivKeyString = cowriekeys.getECDSAKeys()
                self.publicKeys[key] = keys.Key.fromString(data=ecdsaPuKeyString)
                self.privateKeys[key] = keys.Key.fromString(data=ecdsaPrivKeyString)
            elif key == b"ssh-ed25519":
                ed25519PubKeyString, ed25519PrivKeyString = cowriekeys.geted25519Keys()
                self.publicKeys[key] = keys.Key.fromString(data=ed25519PubKeyString)
                self.privateKeys[key] = keys.Key.fromString(data=ed25519PrivKeyString)

        _modulis = "/etc/ssh/moduli", "/private/etc/moduli"
        for _moduli in _modulis:
            try:
                self.primes = primes.parseModuliFile(_moduli)
                break
            except OSError:
                pass

        # this can come from backend in the future, check HonSSH's slim client
        self.ourVersionString = CowrieConfig.get(
            "ssh", "version", fallback="SSH-2.0-OpenSSH_6.0p1 Debian-4+deb7u2"
        ).encode("ascii")

        factory.SSHFactory.startFactory(self)
        self._log.info("Ready to accept SSH connections")

    def stopFactory(self) -> None:
        factory.SSHFactory.stopFactory(self)

    def buildProtocol(self, addr):
        """
        Create an instance of the server side of the SSH protocol, or return
        None when MaxStartups admission control drops the pre-auth connection.

        @type addr: L{twisted.internet.interfaces.IAddress} provider
        @param addr: The peer address connecting to the server.

        @rtype: L{cowrie.ssh.transport.HoneyPotSSHTransport} | None
        @return: The built transport, or None if refused by MaxStartups.
        """
        peer_host = str(getattr(addr, "host", "") or "")
        if not self._admit_preauth(peer_host):
            return None

        t: transport.SSHServerTransport = shellTransport.HoneyPotSSHTransport()

        t.ourVersionString = self.ourVersionString
        # Host-key algorithms for the keys actually loaded, in sshd order.
        t.supportedPublicKeys = shellTransport.openssh_host_key_algorithms(
            list(self.privateKeys.keys())
        )

        # KEX: OpenSSH 8.9p1-9.6p1 order, restricted to what Twisted implements.
        ske = list(shellTransport.OPENSSH_KEX)
        if not self.primes and b"diffie-hellman-group-exchange-sha256" in ske:
            ske.remove(b"diffie-hellman-group-exchange-sha256")
            self._log.info("No moduli, no diffie-hellman-group-exchange-sha256")
        t.supportedKeyExchanges = ske

        t.supportedCiphers = self._name_list(
            "ciphers", shellTransport.IMPLEMENTED_CIPHERS, shellTransport.OPENSSH_CIPHERS
        )
        t.supportedMACs = self._name_list(
            "macs", shellTransport.IMPLEMENTED_MACS, shellTransport.OPENSSH_MACS
        )
        t.supportedCompressions = self._name_list(
            "compression",
            shellTransport.IMPLEMENTED_COMPRESSIONS,
            shellTransport.OPENSSH_COMPRESSIONS,
        )

        t.factory = self
        self.register_preauth(t, peer_host)

        return t

    def _name_list(
        self, option: str, implemented: frozenset[bytes], default: list[bytes]
    ) -> list[bytes]:
        """
        An operator override from [ssh] <option>, minus names Twisted cannot
        negotiate (advertising those breaks clients and fingerprints us), or
        the OpenSSH-aligned default.
        """
        try:
            raw = CowrieConfig.get("ssh", option)
        except (NoOptionError, NoSectionError):
            return list(default)
        names = [i.strip().encode("utf-8") for i in raw.split(",") if i.strip()]
        if tuple(names) in _STOCK_COWRIE_LISTS.get(option, ()):
            # Upstream cowrie.cfg.dist values are the stock-Cowrie HASSH-server
            # signature (and include names Twisted cannot negotiate): treat
            # them as "not configured".
            return list(default)
        kept = shellTransport.filter_implemented(names, implemented, default)
        dropped = [n for n in names if n not in implemented]
        if dropped:
            self._log.info(
                "Ignoring unsupported [ssh] {option}: {dropped}",
                option=option,
                dropped=b",".join(dropped).decode("ascii", "replace"),
            )
        return kept
