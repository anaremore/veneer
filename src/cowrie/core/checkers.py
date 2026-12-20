# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
This module contains ...
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from twisted.conch import error
from twisted.conch.ssh import keys
from twisted.cred.checkers import ICredentialsChecker
from twisted.cred.credentials import ISSHPrivateKey
from twisted.cred.error import UnauthorizedLogin, UnhandledCredentials
from twisted.internet import defer
from twisted.logger import Logger
from twisted.python import failure
from zope.interface import implementer

from cowrie.core import auth
from cowrie.core import credentials as conchcredentials
from cowrie.core.config import CowrieConfig
from cowrie.core.utils import escape_nonprintable

if TYPE_CHECKING:
    from cowrie.core.events import EventLog


def is_possible_username(username: bytes) -> bool:
    """Whether a Unix account could have this name. POSIX does not allow "/"
    in a user name, so sshd refuses such a login whatever the password. The
    session would also have no home directory to start in."""
    return b"/" not in username


def _is_authorized_key_for_ip(
    ip: str, username: bytes, pub_key: keys.Key
) -> bool:
    """Return True if ``pub_key`` is present in the per-IP virtual filesystem's
    ``~/.ssh/authorized_keys`` for ``username``.

    This makes attacker SSH-key persistence (e.g. ``echo 'ssh-ed25519 ...' >>
    ~/.ssh/authorized_keys`` followed by a pubkey SSH login) work seamlessly for
    the originating IP when ``share_instance_by_ip`` is enabled.
    """
    if not ip or not CowrieConfig.getboolean(
        "honeypot", "share_instance_by_ip", fallback=False
    ):
        return False

    from cowrie.shell.realm import get_server_for_ip

    serv = get_server_for_ip(ip)
    fs = getattr(serv, "fs", None)
    if fs is None:
        return False

    uname = username.decode("utf-8", errors="ignore")
    if not uname or "/" in uname:
        return False

    home = "/root" if uname == "root" else f"/home/{uname}"
    candidate_paths = (
        f"{home}/.ssh/authorized_keys",
        f"{home}/.ssh/authorized_keys2",
    )

    openssh_bytes = pub_key.toString("OPENSSH")
    if isinstance(openssh_bytes, str):
        openssh_bytes = openssh_bytes.encode("ascii", errors="ignore")
    parts = openssh_bytes.split()
    key_blob_b64 = parts[1] if len(parts) >= 2 else openssh_bytes

    for path in candidate_paths:
        try:
            if not fs.exists(path) or not fs.isfile(path):
                continue
            content = fs.file_contents(path)
        except Exception:
            continue
        if isinstance(content, str):
            content = content.encode("utf-8", errors="ignore")
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith(b"#"):
                continue
            if key_blob_b64 in line.split():
                return True
    return False


@implementer(ICredentialsChecker)
class HoneypotPublicKeyChecker:
    """
    Checker that accepts, logs and denies public key authentication attempts
    """

    credentialInterfaces = (ISSHPrivateKey,)

    def requestAvatarId(self, credentials):
        _pubKey = keys.Key.fromString(credentials.blob)
        # Twisted constructs this credential; the userauth service attaches
        # the transport's emitter before portal.login.
        events = getattr(credentials, "events", None)
        # Every pubkey event carries the same attacker key material.
        keyfields = {
            "username": escape_nonprintable(credentials.username),
            "fingerprint": _pubKey.fingerprint(),
            "key": _pubKey.toString("OPENSSH"),
            "type": _pubKey.sshType(),
        }
        if events:
            events.dispatch(
                "cowrie.client.fingerprint",
                "public key attempt for user %(username)s of type %(type)s with fingerprint %(fingerprint)s",
                **keyfields,
            )

        allow_any = CowrieConfig.getboolean(
            "ssh", "auth_publickey_allow_any", fallback=False
        )
        src_ip = getattr(credentials, "ip", "") or ""
        authorized_by_fs = _is_authorized_key_for_ip(
            src_ip, credentials.username, _pubKey
        )

        if (allow_any or authorized_by_fs) and is_possible_username(
            credentials.username
        ):
            if authorized_by_fs and not allow_any:
                signature = getattr(credentials, "signature", None)
                if signature is None:
                    # RFC 4252 probe: tell Twisted to reply with SSH_MSG_USERAUTH_PK_OK
                    return failure.Failure(error.ValidPublicKey())
                sig_data = getattr(credentials, "sigData", None)
                if sig_data is not None and not _pubKey.verify(signature, sig_data):
                    if events:
                        events.dispatch(
                            "cowrie.login.failed",
                            "public key login attempt for [%(username)s] failed",
                            **keyfields,
                        )
                    return failure.Failure(error.ConchError("Incorrect signature"))

            if events:
                events.dispatch(
                    "cowrie.login.success",
                    "public key login attempt for [%(username)s] succeeded",
                    **keyfields,
                )
            return defer.succeed(credentials.username)
        else:
            if events:
                events.dispatch(
                    "cowrie.login.failed",
                    "public key login attempt for [%(username)s] failed",
                    **keyfields,
                )
            return failure.Failure(error.ConchError("Incorrect signature"))


@implementer(ICredentialsChecker)
class HoneypotNoneChecker:
    """
    Checker that does no authentication check
    """

    credentialInterfaces = (conchcredentials.IUsername,)

    def requestAvatarId(self, credentials):
        if not is_possible_username(credentials.username):
            if credentials.events:
                credentials.events.dispatch(
                    "cowrie.login.failed",
                    "login attempt [%(username)s] failed",
                    username=escape_nonprintable(credentials.username),
                )
            return defer.fail(UnauthorizedLogin())
        if credentials.events:
            credentials.events.dispatch(
                "cowrie.login.success",
                "login attempt [%(username)s] succeeded",
                username=escape_nonprintable(credentials.username),
            )
        return defer.succeed(credentials.username)


@implementer(ICredentialsChecker)
class HoneypotPasswordChecker:
    """
    Checker that accepts "keyboard-interactive" and "password"
    """

    _log = Logger()

    credentialInterfaces = (
        conchcredentials.IUsernamePasswordIP,
        conchcredentials.IPluggableAuthenticationModulesIP,
    )

    def requestAvatarId(self, credentials):
        if hasattr(credentials, "password"):
            if self.checkUserPass(
                credentials.username,
                credentials.password,
                credentials.ip,
                credentials.events,
            ):
                return defer.succeed(credentials.username)
            return defer.fail(UnauthorizedLogin())
        if hasattr(credentials, "pamConversion"):
            return self.checkPamUser(
                credentials.username,
                credentials.pamConversion,
                credentials.ip,
                credentials.events,
            )
        return defer.fail(UnhandledCredentials())

    def checkPamUser(self, username, pamConversion, ip, events):
        r = pamConversion((("Password:", 1),))
        return r.addCallback(self.cbCheckPamUser, username, ip, events)

    def cbCheckPamUser(self, responses, username, ip, events):
        for response, _ in responses:
            if self.checkUserPass(username, response, ip, events):
                return defer.succeed(username)
        return defer.fail(UnauthorizedLogin())

    def checkUserPass(
        self,
        theusername: bytes,
        thepassword: bytes,
        ip: str,
        events: EventLog | None,
    ) -> bool:
        # Is the auth_class defined in the config file?
        authclass = CowrieConfig.get("honeypot", "auth_class", fallback="UserDB")

        # Check if authclass exists in the auth module, fall back to UserDB
        if hasattr(auth, authclass):
            authname = getattr(auth, authclass)
        else:
            self._log.info(
                "auth_class: {authclass} not found in cowrie.core.auth, using UserDB",
                authclass=authclass,
            )
            authname = auth.UserDB

        theauth = auth.get_auth_instance(authname)

        if is_possible_username(theusername) and theauth.checklogin(
            theusername, thepassword, ip
        ):
            if events:
                events.dispatch(
                    "cowrie.login.success",
                    "login attempt [%(username)s/%(password)s] succeeded",
                    username=escape_nonprintable(theusername),
                    password=escape_nonprintable(thepassword),
                )
            return True

        if events:
            events.dispatch(
                "cowrie.login.failed",
                "login attempt [%(username)s/%(password)s] failed",
                username=escape_nonprintable(theusername),
                password=escape_nonprintable(thepassword),
            )
        return False
