# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import os
import sys
from typing import Any, ClassVar

from twisted._version import __version__ as __twisted_version__
from twisted.application import service
from twisted.application.service import IServiceMaker
from twisted.cred import portal
from twisted.internet import reactor
from twisted.logger import ILogObserver, Logger, globalLogPublisher
from twisted.plugin import IPlugin
from twisted.python import usage
from zope.interface import implementer, provider

import cowrie.shell.realm
import cowrie.ssh.factory
import cowrie.telnet.factory
from cowrie import __version__ as __cowrie_version__
from cowrie.core import checkers, uuid
from cowrie.core.artifact import abort_open_artifacts, store_leftover_artifacts
from cowrie.core.config import CowrieConfig
from cowrie.core.events import ConsoleRenderer, EventDispatcher
from cowrie.core.output import Output, load_plugins
from cowrie.core.utils import create_endpoint_services, get_endpoints_from_section

# Explicit namespace: this module lives under twisted.plugins, but its
# lines are Cowrie startup diagnostics and must answer to the operator's
# log_level_cowrie configuration like every other cowrie.* namespace.
_log = Logger(namespace="cowrie.plugin")


class Options(usage.Options):
    """
    This defines commandline options and flags
    """

    # The '-c' parameters is currently ignored
    optParameters: ClassVar[list[str]] = []
    optFlags: ClassVar[list[list[str]]] = [["help", "h", "Display this help and exit."]]


def _store_leftover_artifacts() -> None:
    try:
        store_leftover_artifacts()
    except OSError:
        _log.failure("Could not store partial downloads left by an earlier run")


@provider(ILogObserver)
def importFailureObserver(event: dict[str, Any]) -> None:
    # Legacy log.err events carry "failure"; twisted.logger failures
    # carry "log_failure". Critical so the hint still reaches stderr
    # before logging starts.
    error = event.get("failure", event.get("log_failure"))
    if error is not None and error.type is ImportError:
        _log.critical(
            "ERROR: {error}. Please run `pip install -U -r requirements.txt` "
            "from Cowrie's install directory and virtualenv to install "
            "the new dependency",
            error=str(error.value),
        )


globalLogPublisher.addObserver(importFailureObserver)


@implementer(IServiceMaker, IPlugin)
class CowrieServiceMaker:
    tapname: ClassVar[str] = "cowrie"
    description: ClassVar[str] = "She sells sea shells by the sea shore."
    options = Options
    output_plugins: list[Output]
    topService: service.Service

    def __init__(self) -> None:
        self.pool_handler = None

        self.output_plugins = []

        # ssh is enabled by default
        self.enableSSH: bool = CowrieConfig.getboolean("ssh", "enabled", fallback=True)

        # telnet is disabled by default
        self.enableTelnet: bool = CowrieConfig.getboolean(
            "telnet", "enabled", fallback=False
        )

        self.uuid = uuid.get_uuid()
        CowrieConfig.set("honeypot", "uuid", str(self.uuid))

    def makeService(self, options: dict[str, Any]) -> service.Service:
        """
        Construct a TCPServer from a factory defined in Cowrie.
        """

        if options["help"] is True:
            print(
                """Usage: twistd [options] cowrie [-h]
Options:
  -h, --help             print this help message.

Makes a Cowrie SSH/Telnet honeypot.
"""
            )
            sys.exit(1)

        if os.name == "posix" and os.getuid() == 0:
            print("ERROR: You must not run cowrie as root!")
            sys.exit(1)

        tz: str = CowrieConfig.get("honeypot", "timezone", fallback="UTC")
        # `system` means use the system time zone
        if tz != "system":
            os.environ["TZ"] = tz

        _log.info(
            "Python Version {version}", version=str(sys.version).replace(chr(10), "")
        )
        _log.info(
            "Twisted Version {major}.{minor}.{micro}",
            major=__twisted_version__.major,
            minor=__twisted_version__.minor,
            micro=__twisted_version__.micro,
        )
        _log.info("Cowrie Version {version}", version=__cowrie_version__.__version__)
        _log.info("Sensor UUID: {uuid}", uuid=self.uuid)

        # check configurations
        if not self.enableTelnet and not self.enableSSH:
            print(
                "ERROR: You must at least enable SSH or Telnet"
            )
            sys.exit(1)

        # The event pipeline: session EventLogs deliver through this
        # dispatcher to the output plugins and the console renderer
        # (see docs/EVENT_PIPELINE.rst). It exists before the plugins so
        # events they dispatch from start() are delivered; the plugin
        # sinks join the fan-out once loading is complete.
        renderer = ConsoleRenderer()
        self.dispatcher = EventDispatcher([renderer])
        self.dispatcher.registerShutdown(reactor)
        Output.dispatcher = self.dispatcher
        # Downloads still running at shutdown are stopped and reported before
        # sessions close, so their temp files are stored rather than left behind.
        reactor.addSystemEventTrigger("before", "shutdown", abort_open_artifacts)
        # Temp files an earlier run left behind when it was killed or crashed.
        # Run once the reactor runs, after twistd has applied --umask, so the
        # stored files get the same permissions as every other download.
        reactor.callWhenRunning(_store_leftover_artifacts)

        # Load output modules
        self.output_plugins = load_plugins(reactor)

        self.dispatcher.sinks = [*self.output_plugins, renderer]

        self.topService = service.MultiService()
        application = service.Application("cowrie")
        self.topService.setServiceParent(application)

        self.pool_ready()

        return self.topService

    def pool_ready(self) -> None:
        backend: str = CowrieConfig.get("honeypot", "backend", fallback="shell")
        if backend != "shell":
            raise ValueError(f"Unsupported backend: {backend!r}")

        if self.enableSSH:
            factory = cowrie.ssh.factory.CowrieSSHFactory(backend, self.pool_handler)
            factory.tac = self  # type: ignore[attr-defined]
            factory.portal = portal.Portal(cowrie.shell.realm.HoneyPotRealm())

            factory.portal.registerChecker(checkers.HoneypotPublicKeyChecker())
            factory.portal.registerChecker(checkers.HoneypotPasswordChecker())

            if CowrieConfig.getboolean("ssh", "auth_none_enabled", fallback=False):
                factory.portal.registerChecker(checkers.HoneypotNoneChecker())

            if CowrieConfig.has_section("ssh"):
                listen_endpoints = get_endpoints_from_section(CowrieConfig, "ssh", 2222)
            else:
                listen_endpoints = get_endpoints_from_section(
                    CowrieConfig, "honeypot", 2222
                )

            create_endpoint_services(
                reactor, self.topService, listen_endpoints, factory
            )

        if self.enableTelnet:
            f = cowrie.telnet.factory.HoneyPotTelnetFactory(backend, self.pool_handler)
            f.tac = self
            f.portal = portal.Portal(cowrie.shell.realm.HoneyPotRealm())

            f.portal.registerChecker(checkers.HoneypotPasswordChecker())

            listen_endpoints = get_endpoints_from_section(CowrieConfig, "telnet", 2223)
            create_endpoint_services(reactor, self.topService, listen_endpoints, f)


# Now construct an object which *provides* the relevant interfaces
# The name of this variable is irrelevant, as long as there is *some*
# name bound to a provider of IPlugin and IServiceMaker.
serviceMaker = CowrieServiceMaker()
