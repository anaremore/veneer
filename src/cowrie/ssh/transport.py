# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2015-2025 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The honeypot's SSH transport layer: version exchange, key exchange
# ABOUTME: and packet framing, with logging of what each client sends.

"""
The lowest level SSH protocol. This handles the key negotiation, the
encryption and the compression. The transport layer is described in
RFC 4253.
"""

from __future__ import annotations

import re
import struct
import time
import uuid
import zlib
from typing import Any

from twisted.conch.ssh import transport
from twisted.conch.ssh.common import NS, getNS
from twisted.internet.protocol import connectionDone
from twisted.logger import Logger
from twisted.protocols.policies import ProtocolWrapper, TimeoutMixin
from twisted.python import failure, randbytes

from cowrie.core.config import CowrieConfig
from cowrie.core.events import EventLog, transport_events
from cowrie.core.utils import escape_nonprintable, hassh_client
from cowrie.ssh.kex import KexMessageTransport

# Server-side KEXINIT name-lists, in the order a stock OpenSSH 8.9p1 - 9.6p1
# sshd advertises them (sshd_config defaults, myproposal.h). Algorithms Twisted
# Conch does not implement (sntrup761, chacha20-poly1305, AES-GCM, *-etm, umac,
# fixed-group DH-SHA2, kex-strict) are filtered out by _implemented() below, so
# every advertised name can really be negotiated -- a name that cannot be is
# itself a fingerprint (and breaks the client that picks it). Legacy names that
# OpenSSH no longer offers server-side (SHA-1 kex, CBC/3DES/blowfish/cast,
# hmac-md5, ssh-rsa/ssh-dss signatures, ML-KEM from 9.9) are never advertised:
# together with Twisted's own default ordering they form the well-known stock
# Twisted/Cowrie HASSH-server signature.
OPENSSH_KEX_ORDER: tuple[bytes, ...] = (
    b"curve25519-sha256",
    b"curve25519-sha256@libssh.org",
    b"ecdh-sha2-nistp256",
    b"ecdh-sha2-nistp384",
    b"ecdh-sha2-nistp521",
    b"sntrup761x25519-sha512@openssh.com",
    b"diffie-hellman-group-exchange-sha256",
    b"diffie-hellman-group16-sha512",
    b"diffie-hellman-group18-sha512",
    b"diffie-hellman-group14-sha256",
)
OPENSSH_HOSTKEY_ORDER: tuple[bytes, ...] = (
    b"rsa-sha2-512",
    b"rsa-sha2-256",
    b"ecdsa-sha2-nistp256",
    b"ssh-ed25519",
)
OPENSSH_CIPHER_ORDER: tuple[bytes, ...] = (
    b"chacha20-poly1305@openssh.com",
    b"aes128-ctr",
    b"aes192-ctr",
    b"aes256-ctr",
    b"aes128-gcm@openssh.com",
    b"aes256-gcm@openssh.com",
)
OPENSSH_MAC_ORDER: tuple[bytes, ...] = (
    b"umac-64-etm@openssh.com",
    b"umac-128-etm@openssh.com",
    b"hmac-sha2-256-etm@openssh.com",
    b"hmac-sha2-512-etm@openssh.com",
    b"hmac-sha1-etm@openssh.com",
    b"umac-64@openssh.com",
    b"umac-128@openssh.com",
    b"hmac-sha2-256",
    b"hmac-sha2-512",
    b"hmac-sha1",
)
# sshd's default "Compression yes" (delayed compression after auth).
OPENSSH_COMPRESSION_ORDER: tuple[bytes, ...] = (b"none", b"zlib@openssh.com")

# Longest client identification line sshd reads (kex.h SSH_MAX_BANNER_LEN).
SSH_MAX_BANNER_LEN = 8192

# Twisted failures sshd answers by just closing the connection. Sending their
# text in an SSH_MSG_DISCONNECT identifies Twisted.
SILENT_DISCONNECTS: tuple[bytes, ...] = (
    b"bad packet length",
    b"couldn't match all kex parts",
)

# What this Twisted Conch build can actually negotiate.
IMPLEMENTED_KEX: frozenset[bytes] = frozenset(
    transport.SSHServerTransport.supportedKeyExchanges
)
IMPLEMENTED_CIPHERS: frozenset[bytes] = frozenset(
    transport.SSHServerTransport.supportedCiphers
)
IMPLEMENTED_MACS: frozenset[bytes] = frozenset(transport.SSHCiphers.macMap) - {b"none"}
IMPLEMENTED_PUBLIC_KEYS: frozenset[bytes] = frozenset(
    transport.SSHServerTransport.supportedPublicKeys
)
# zlib@openssh.com is switched on by HoneyPotSSHTransport.setService().
IMPLEMENTED_COMPRESSIONS: frozenset[bytes] = frozenset(
    (*transport.SSHServerTransport.supportedCompressions, b"zlib@openssh.com")
)


def _implemented(order: tuple[bytes, ...], implemented: frozenset[bytes]) -> list[bytes]:
    return [name for name in order if name in implemented]


OPENSSH_KEX: list[bytes] = _implemented(OPENSSH_KEX_ORDER, IMPLEMENTED_KEX)
OPENSSH_CIPHERS: list[bytes] = _implemented(OPENSSH_CIPHER_ORDER, IMPLEMENTED_CIPHERS)
OPENSSH_MACS: list[bytes] = _implemented(OPENSSH_MAC_ORDER, IMPLEMENTED_MACS)
OPENSSH_COMPRESSIONS: list[bytes] = _implemented(
    OPENSSH_COMPRESSION_ORDER, IMPLEMENTED_COMPRESSIONS
)


def openssh_host_key_algorithms(key_types: list[bytes] | tuple[bytes, ...]) -> list[bytes]:
    """
    Host-key algorithms sshd advertises for the given loaded host key types,
    in OpenSSH order. An RSA host key is offered as rsa-sha2-512/rsa-sha2-256
    only (OpenSSH >= 8.8 no longer signs with ssh-rsa/SHA-1).
    """
    loaded: set[bytes] = set()
    for kt in key_types:
        if kt in (b"ssh-rsa", b"rsa-sha2-512", b"rsa-sha2-256"):
            loaded.update((b"rsa-sha2-512", b"rsa-sha2-256"))
        else:
            loaded.add(kt)
    return [
        alg
        for alg in OPENSSH_HOSTKEY_ORDER
        if alg in loaded and alg in IMPLEMENTED_PUBLIC_KEYS
    ]


def filter_implemented(
    names: list[bytes], implemented: frozenset[bytes], fallback: list[bytes]
) -> list[bytes]:
    """
    Keep an operator-configured name-list's order but drop names Twisted cannot
    negotiate; fall back to the OpenSSH default when nothing usable remains.
    """
    kept = [n for n in names if n in implemented]
    return kept or list(fallback)


class HoneyPotSSHTransport(KexMessageTransport, TimeoutMixin):
    _log = Logger()
    # OpenSSH-aligned KEXINIT proposal (the factory narrows host keys and the
    # group-exchange KEX to what is actually loaded).
    supportedKeyExchanges = list(OPENSSH_KEX)
    supportedPublicKeys = openssh_host_key_algorithms(OPENSSH_HOSTKEY_ORDER)
    supportedCiphers = list(OPENSSH_CIPHERS)
    supportedMACs = list(OPENSSH_MACS)
    supportedCompressions = list(OPENSSH_COMPRESSIONS)
    startTime: float = 0.0
    gotVersion: bool = False
    buf: bytes
    transportId: str
    # The session's event emitter, bound in connectionMade (or, under the
    # PROXY protocol, on the first dataReceived) when the running application
    # provides a dispatcher.
    events: EventLog | None = None
    # Set when running behind a PROXY-protocol proxy: cowrie.session.connect is
    # held back until the PROXY header has been parsed and getPeer() reflects
    # the real client.
    _emit_connect_pending: bool = False
    # Set once auth succeeds: from then on client data resets the timeout.
    _idle_timer_running: bool = False
    ipv4rex = re.compile(r"^::ffff:(\d+\.\d+\.\d+\.\d+)$")
    auth_timeout: int = CowrieConfig.getint(
        "honeypot", "authentication_timeout", fallback=120
    )
    interactive_timeout: int = CowrieConfig.getint(
        "honeypot", "interactive_timeout", fallback=300
    )
    ourVersionString: bytes  # set by factory
    transport: Any
    outgoingCompression: Any
    _blockedByKeyExchange: Any

    def __repr__(self) -> str:
        """
        Return a pretty representation of this object.

        @return Pretty representation of this object as a string
        @rtype: L{str}
        """
        return f"Cowrie SSH Transport to {self.transport.getPeer().host}"

    def connectionMade(self) -> None:
        """
        Called when the connection is made from the other side.
        We send our version, but wait with sending KEXINIT
        """
        self.buf = b""

        self.transportId = uuid.uuid4().hex[:12]

        if isinstance(self.transport, ProtocolWrapper):
            # A protocol wrapper in front of us (the haproxy: endpoint's PROXY
            # parser) only resolves the real client address once it has read
            # the header, which happens on the first dataReceived(). Defer
            # cowrie.session.connect until then so it carries the real IP
            # rather than the proxy's.
            self._emit_connect_pending = True
        else:
            self._emit_connect()
            if self._instance_rebooting():
                # The client's machine is still coming back from a reboot it
                # was given: sshd is not listening yet.
                self.transport.loseConnection()
                return

        self.transport.write(self.ourVersionString + b"\r\n")
        self.currentEncryptions = transport.SSHCiphers(
            b"none", b"none", b"none", b"none"
        )
        self.currentEncryptions.setKeys(b"", b"", b"", b"", b"", b"")

        self.startTime = time.time()
        self.setTimeout(self.auth_timeout)

    def _instance_rebooting(self) -> bool:
        from cowrie.core import reboot_gate

        try:
            peer = self.transport.getPeer().host
        except Exception:
            return False
        m = self.ipv4rex.search(peer)
        return reboot_gate.is_rebooting(m.group(1) if m else peer)

    def _emit_connect(self) -> None:
        """
        Bind the session event log and announce cowrie.session.connect using
        the current (possibly PROXY-resolved) peer address.
        """
        src_ip: str = self.transport.getPeer().host
        ipv4_search = self.ipv4rex.search(src_ip)
        if ipv4_search is not None:
            src_ip = ipv4_search.group(1)

        self.events = transport_events(
            self.factory,
            self.transport,
            session=self.transportId,
            protocol="ssh",
            src_ip=src_ip,
        )

    def sendKexInit(self) -> None:
        """
        Don't send key exchange prematurely
        """
        if not self.gotVersion:
            return
        # A client that sends a second KEXINIT before the first key exchange
        # completes drives the base sendKexInit into raising a RuntimeError.
        # Disconnect such a protocol violation cleanly instead.
        if self._keyExchangeState != self._KEY_EXCHANGE_NONE:
            self._log.info("Duplicate KEXINIT during key exchange, disconnecting")
            self.transport.loseConnection()
            return
        transport.SSHServerTransport.sendKexInit(self)

    def _unsupportedVersionReceived(self, remoteVersion: bytes) -> None:
        """
        Change message to be like OpenSSH
        """
        self.transport.write(b"Protocol major versions differ.\r\n")
        self.transport.loseConnection()

    def _invalid_identification(self, line: bytes) -> None:
        """
        Answer a bad identification line the way sshd does: plain text, then
        close. No SSH packet is sent before the version exchange completes.
        """
        self._log.info("Bad protocol version identification: {version!r}", version=line)
        self.transport.write(b"Invalid SSH identification string.\r\n")
        self.transport.loseConnection()

    def dataReceived(self, data: bytes) -> None:
        """
        First, check for the version string (SSH-2.0-*).  After that has been
        received, this method adds data to the buffer, and pulls out any
        packets.

        @type data: C{str}
        """
        if self._emit_connect_pending:
            # First bytes have arrived, which under the PROXY protocol means
            # the header has been parsed and getPeer() now reflects the real
            # client. Announce the connection before processing the data.
            self._emit_connect_pending = False
            self._emit_connect()

        if self._idle_timer_running:
            # After auth the timeout is an idle timeout: traffic from the
            # client (an SFTP upload, a channel's stdin) keeps the session
            # open, as sshd would, so a slow transfer is not cut at a fixed
            # time after login.
            self.resetTimeout()

        self.buf = self.buf + data
        if not self.gotVersion:
            if self.transport.disconnecting:
                return  # already refused; ignore what is still in flight
            # sshd reads up to the newline and gives up on an over-long line or
            # an embedded NUL/CR at once, without waiting for the newline.
            line, newline, _ = self.buf.partition(b"\n")
            line = line.rstrip(b"\r")
            malformed = (
                len(line) > SSH_MAX_BANNER_LEN or b"\0" in line or b"\r" in line
            )
            if not newline and not malformed:
                return
            self.otherVersionString: bytes = line[:SSH_MAX_BANNER_LEN].strip()
            if self.events:
                self.events.dispatch(
                    "cowrie.client.version",
                    "Remote SSH version: %(version)s",
                    version=escape_nonprintable(self.otherVersionString),
                )
            m = re.match(rb"SSH-(\d+\.\d+)-(.*)", self.otherVersionString)
            if m is None or malformed:
                self._invalid_identification(self.otherVersionString)
                return
            self.gotVersion = True
            remote_version = m.group(1)
            if remote_version not in self.supportedVersions:
                self._unsupportedVersionReceived(self.otherVersionString)
                return
            i = self.buf.index(b"\n")
            self.buf = self.buf[i + 1 :]
            self.sendKexInit()
        packet = self.getPacket()
        while packet:
            messageNum = ord(packet[0:1])
            self.dispatchMessage(messageNum, packet[1:])
            # loseConnection() only schedules the close. A packet that made us
            # drop the connection must also be the last one we process, even
            # when the client sent more packets in the same read.
            if self.transport is None or self.transport.disconnecting:
                return
            packet = self.getPacket()

    def dispatchMessage(self, messageNum: int, payload: bytes) -> None:
        try:
            transport.SSHServerTransport.dispatchMessage(self, messageNum, payload)
        except struct.error:
            # A truncated or garbage message body underflows getNS()/struct
            # parsing inside a handler (any message type: service-request,
            # userauth, channel ops, ...). Real OpenSSH treats this as a fatal
            # protocol error, logging server-side and dropping the connection
            # without a SSH_MSG_DISCONNECT; match that (which also avoids a
            # cowrie-specific disconnect string), and record the probe -- these
            # malformed pre-auth packets are a common exploit/scanner signal.
            if self.events:
                self.events.dispatch(
                    "cowrie.client.malformed_packet",
                    "Malformed SSH packet (message %(messagenum)d, %(datalen)d bytes); disconnecting",
                    messagenum=messageNum,
                    datalen=len(payload),
                    data=payload[:256].hex(),
                )
            self.transport.loseConnection()

    def sendPacket(self, messageType: int, payload: bytes) -> None:
        """
        Override because OpenSSH pads with 0 on KEXINIT
        """
        if self.transport is None:
            return
        if self._keyExchangeState != self._KEY_EXCHANGE_NONE:
            if not self._allowedKeyExchangeMessageType(messageType):
                self._blockedByKeyExchange.append((messageType, payload))
                return

        payload = bytes((messageType,)) + payload
        if self.outgoingCompression:
            payload = self.outgoingCompression.compress(
                payload
            ) + self.outgoingCompression.flush(2)
        bs = self.currentEncryptions.encBlockSize
        # 4 for the packet length and 1 for the padding length
        totalSize = 5 + len(payload)
        lenPad = bs - (totalSize % bs)
        if lenPad < 4:
            lenPad = lenPad + bs
        padding: bytes
        if messageType == transport.MSG_KEXINIT:
            padding = b"\0" * lenPad
        else:
            padding = randbytes.secureRandom(lenPad)

        packet = struct.pack(b"!LB", totalSize + lenPad - 4, lenPad) + payload + padding
        encPacket = self.currentEncryptions.encrypt(
            packet
        ) + self.currentEncryptions.makeMAC(self.outgoingPacketSequence, packet)
        self.transport.write(encPacket)
        self.outgoingPacketSequence += 1

    def ssh_KEXINIT(self, packet: bytes) -> Any:
        k = getNS(packet[16:], 10)
        strings, _ = k[:-1], k[-1]
        (kexAlgs, keyAlgs, encCS, _, macCS, _, compCS, _, langCS, _) = (
            s.split(b",") for s in strings
        )

        hasshAlgorithms, hassh = hassh_client(kexAlgs, encCS, macCS, compCS)

        if self.events:
            self.events.dispatch(
                "cowrie.client.kex",
                "SSH client hassh fingerprint: %(hassh)s",
                hassh=hassh,
                hasshAlgorithms=hasshAlgorithms,
                kexAlgs=kexAlgs,
                keyAlgs=keyAlgs,
                encCS=encCS,
                macCS=macCS,
                compCS=compCS,
                langCS=langCS,
            )

        return transport.SSHServerTransport.ssh_KEXINIT(self, packet)

    def timeoutConnection(self) -> None:
        """
        Make sure all sessions time out eventually.
        Timeout is reset when authentication succeeds.
        """
        self._log.info("Timeout reached in HoneyPotSSHTransport")
        self.transport.loseConnection()

    def setService(self, service):
        """
        Remove login grace timeout, set zlib compression after auth
        """
        # Reset timeout. Not everyone opens shell so need timeout at transport level
        if service.name == b"ssh-connection":
            self.setTimeout(self.interactive_timeout)
            self._idle_timer_running = True
            release = getattr(getattr(self, "factory", None), "release_preauth", None)
            if callable(release):
                release(self)

        # when auth is successful we enable compression
        # this is called right after MSG_USERAUTH_SUCCESS
        if service.name == b"ssh-connection":
            if self.outgoingCompressionType == b"zlib@openssh.com":
                self.outgoingCompression = zlib.compressobj(6)
            if self.incomingCompressionType == b"zlib@openssh.com":
                self.incomingCompression = zlib.decompressobj()

        transport.SSHServerTransport.setService(self, service)

    def connectionLost(self, reason: failure.Failure | None = connectionDone) -> None:
        """
        This seems to be the only reliable place of catching lost connection
        """
        self.setTimeout(None)
        release = getattr(getattr(self, "factory", None), "release_preauth", None)
        if callable(release):
            release(self)
        transport.SSHServerTransport.connectionLost(self, reason)
        if self._emit_connect_pending:
            # A proxied connection whose PROXY header carried no trailing data
            # never reached dataReceived(), so the deferred announce never
            # fired. getPeer() is resolved by now; announce it before closing
            # so the connection is still logged (as a direct one would be).
            self._emit_connect_pending = False
            self._emit_connect()
        self.transport = None
        duration_ms = round((time.time() - self.startTime) * 1000)
        if self.events is not None:
            self.events.session_closed(duration_ms)

    def sendDisconnect(self, reason, desc):
        """
        http://kbyte.snowpenguin.org/portal/2013/04/30/kippo-protocol-mismatch-workaround/
        Workaround for the "bad packet length" error message: answering it
        with SSH_MSG_DISCONNECT (or "Packet corrupt") is used to detect Cowrie
        behaviour, so that reason only drops the connection. So does a failed
        algorithm negotiation, which sshd logs but never reports to the client.
        Every reason is logged as a single line.

        @param reason: the reason for the disconnect.  Should be one of the
                       DISCONNECT_* values.
        @type reason: C{int}
        @param desc: a description of the reason for the disconnection.
        @type desc: C{str}
        """
        if isinstance(desc, str):
            desc = desc.encode("utf-8", errors="replace")
        if not any(silent in desc for silent in SILENT_DISCONNECTS):
            self.sendPacket(
                transport.MSG_DISCONNECT,
                struct.pack(">L", reason) + NS(desc) + NS(b""),
            )
        self._log.info(
            "Disconnecting with error, code {code} reason: {desc}",
            code=reason,
            desc=desc,
        )
        self.transport.loseConnection()

    def receiveError(self, reasonCode, description):
        """
        Called when we receive a disconnect error message from the other side.

        @param reasonCode: the reason for the disconnect, one of the
                           DISCONNECT_ values.
        @type reasonCode: L{int}
        @param description: a human-readable description of the
                            disconnection.
        @type description: L{str}
        """
        self._log.info(
            "Got remote error, code {code} reason: {description}",
            code=reasonCode,
            description=description,
        )
