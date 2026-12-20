from __future__ import annotations

from collections import OrderedDict

from twisted.conch.interfaces import IConchUser
from twisted.conch.telnet import ITelnetProtocol
from twisted.cred.portal import IRealm
from zope.interface import implementer

from cowrie.core.auth import client_instance_key
from cowrie.core.config import CowrieConfig
from cowrie.shell import avatar as shellavatar
from cowrie.shell import server as shellserver
from cowrie.shell import telnet


_ACTIVE_REALM: HoneyPotRealm | None = None

# Shared per-IP machines kept for returning clients. Past this many, the least
# recently used idle ones (no live session) are dropped so a scan from many
# addresses cannot grow memory without bound.
MAX_CACHED_REALMS = 512
MAX_SHARED_SERVERS = MAX_CACHED_REALMS


def get_server_for_ip(ip: str) -> shellserver.CowrieServer | None:
    if not ip or _ACTIVE_REALM is None:
        return None
    return _ACTIVE_REALM._servers_by_ip.get(client_instance_key(ip))


@implementer(IRealm)
class HoneyPotRealm:
    def __init__(self) -> None:
        global _ACTIVE_REALM
        self._servers_by_ip: OrderedDict[str, shellserver.CowrieServer] = OrderedDict()
        _ACTIVE_REALM = self

    def _server_for_client(self, mind: object) -> shellserver.CowrieServer:
        share_by_ip = CowrieConfig.getboolean(
            "honeypot", "share_instance_by_ip", fallback=False
        )
        if share_by_ip and isinstance(mind, str) and mind:
            key = client_instance_key(mind)
            serv = self._servers_by_ip.get(key)
            if serv is None:
                serv = shellserver.CowrieServer(self)
                self._servers_by_ip[key] = serv
                self._evict_idle_servers()
            else:
                self._servers_by_ip.move_to_end(key)
            return serv
        return shellserver.CowrieServer(self)

    def _evict_idle_servers(self) -> None:
        cap = min(MAX_CACHED_REALMS, MAX_SHARED_SERVERS)
        excess = len(self._servers_by_ip) - cap
        if excess <= 0:
            return
        idle = [
            key
            for key, serv in self._servers_by_ip.items()
            if getattr(serv, "active_sessions", 0) == 0
        ]
        for key in idle[:excess]:
            del self._servers_by_ip[key]

    def requestAvatar(self, avatarId, _mind, *interfaces):
        if IConchUser in interfaces:
            serv = self._server_for_client(_mind)
            conch_user = shellavatar.CowrieUser(avatarId, serv)
            return interfaces[0], conch_user, conch_user.logout
        if ITelnetProtocol in interfaces:
            serv = self._server_for_client(_mind)
            telnet_user = telnet.HoneyPotTelnetSession(avatarId, serv)
            return interfaces[0], telnet_user, telnet_user.logout
        raise NotImplementedError
