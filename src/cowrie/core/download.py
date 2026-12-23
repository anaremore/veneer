# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Shared machinery for the commands that fetch files from the network.
# ABOUTME: Rate limiting, address-pinned HTTP connections and artifact capture.

from __future__ import annotations

import ipaddress
import time
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import urljoin, urlparse

import treq
from twisted.internet.defer import Deferred, inlineCallbacks, succeed
from twisted.internet.endpoints import HostnameEndpoint, wrapClientTLS
from twisted.internet.protocol import Protocol, connectionDone
from twisted.python.failure import Failure
from twisted.web.client import Agent, BrowserLikePolicyForHTTPS, ResponseDone
from twisted.web.http import PotentialDataLoss

from cowrie.core.config import CowrieConfig
from cowrie.core.network import outbound_bind_address, resolve_allowed
from cowrie.core.rate_limiter import RateLimiter

if TYPE_CHECKING:
    from collections.abc import Callable, Generator

    from twisted.internet.interfaces import IPushProducer, IReactorCore
    from twisted.web.client import URI
    from twisted.web.iweb import IResponse

    from cowrie.core.artifact import Artifact

# Redirect codes that send the client to a new location.
_REDIRECT_CODES = (301, 302, 303, 307, 308)


class BlockedAddress(Exception):
    """The requested host resolves to an address the honeypot must not reach."""

    def __init__(self, host: str) -> None:
        super().__init__(f"blocked address for host {host}")
        self.host = host


class UnreachableAddress(Exception):
    """The requested host has no route the honeypot can take."""

    def __init__(self, host: str) -> None:
        super().__init__(f"no route to host {host}")
        self.host = host


class TooManyRedirects(Exception):
    """A redirect chain ran past its hop limit."""


def outbound_rate_limiter(command: str) -> RateLimiter:
    """Build the outbound rate limiter for one fetching command.

    Each command reads its own ``[shell] <command>_rate_limit_*`` settings so
    an operator can loosen one without loosening the rest.
    """
    return RateLimiter(
        enabled=CowrieConfig.getboolean(
            "shell", f"{command}_rate_limit_enabled", fallback=True
        ),
        max_requests=CowrieConfig.getint(
            "shell", f"{command}_rate_limit_requests", fallback=5
        ),
        window_seconds=CowrieConfig.getint(
            "shell", f"{command}_rate_limit_window", fallback=60
        ),
        max_keys=CowrieConfig.getint(
            "shell", f"{command}_rate_limit_max_hosts", fallback=1000
        ),
    )


class OutboundBudget:
    """Long-window cap on real fetches, shared by every fetching command.

    The per-command limiters above only count requests per destination over a
    short window, which a patient actor stays under indefinitely: one source
    drove tens of thousands of ``curl https://<host>/<token>`` requests through
    a sensor in a few days without tripping them. Malware collection needs a
    handful of fetches per attacker, so this budget counts real fetches per
    attacker source IP and per destination host over a long window, across
    curl, wget, ftpget and tftp together. Past it the command simulates a
    timeout, exactly like the per-command limiters.
    """

    def __init__(
        self,
        enabled: bool = True,
        per_source: int = 10,
        per_destination: int = 20,
        window_seconds: int = 3600,
        max_keys: int = 5000,
    ) -> None:
        self.enabled = enabled
        self.sources = RateLimiter(True, per_source, window_seconds, max_keys)
        self.destinations = RateLimiter(True, per_destination, window_seconds, max_keys)

    def allow(self, source: str, destination: str) -> bool:
        """Record one real fetch from ``source`` to ``destination`` if both have budget."""
        if not self.enabled:
            return True
        # Peek before recording, so a fetch refused for one key does not use up
        # the other key's budget.
        if source and self._exhausted(self.sources, source):
            return False
        if self._exhausted(self.destinations, destination):
            return False
        if source:
            self.sources.check(source)
        self.destinations.check(destination)
        return True

    def _exhausted_for(self, source: str, destination: str) -> bool:
        """Whether a fetch from ``source`` to ``destination`` would be refused (records nothing)."""
        if not self.enabled:
            return False
        return bool(source and self._exhausted(self.sources, source)) or self._exhausted(
            self.destinations, destination
        )

    @staticmethod
    def _exhausted(limiter: RateLimiter, key: str) -> bool:
        now = time.time()
        key = key.lower()
        recent = [t for t in limiter.request_tracker.get(key, []) if now - t < limiter.window_seconds]
        return len(recent) >= limiter.max_requests

    def reset(self) -> None:
        self.sources.reset()
        self.destinations.reset()


def _build_outbound_budget() -> OutboundBudget:
    return OutboundBudget(
        enabled=CowrieConfig.getboolean("shell", "outbound_budget_enabled", fallback=True),
        per_source=CowrieConfig.getint("shell", "outbound_budget_per_source", fallback=10),
        per_destination=CowrieConfig.getint(
            "shell", "outbound_budget_per_destination", fallback=20
        ),
        window_seconds=CowrieConfig.getint("shell", "outbound_budget_window", fallback=3600),
    )


outbound_budget = _build_outbound_budget()

# Requests whose body is thrown away (curl -o /dev/null, curl -I, wget -O
# /dev/null) capture nothing. Bots use a few of them as a connectivity check
# before dropping a payload, so a small allowance still goes out; relays use
# thousands of them to probe status codes or enumerate tokens, so the
# allowance is kept far below the download budget.
probe_budget = OutboundBudget(
    enabled=CowrieConfig.getboolean("shell", "outbound_budget_enabled", fallback=True),
    per_source=CowrieConfig.getint("shell", "outbound_probe_budget_per_source", fallback=3),
    per_destination=CowrieConfig.getint(
        "shell", "outbound_probe_budget_per_destination", fallback=10
    ),
    window_seconds=CowrieConfig.getint("shell", "outbound_budget_window", fallback=3600),
)


class StatusCache:
    """The last real response seen for each URL, kept for ``ttl_seconds``.

    Once the probe budget is spent, a repeated connectivity check (``curl -so
    /dev/null -w '%{http_code}' https://github.com``) is answered from here
    instead of timing out: a bot polling the same URL keeps seeing what it saw,
    while a relay enumerating unique URLs (tokens, keys, paths) gets nothing,
    because only URLs that were really fetched are ever in it. Bounded: the
    oldest entry is dropped when full.
    """

    def __init__(self, ttl_seconds: int = 3600, max_entries: int = 2000) -> None:
        self.ttl = ttl_seconds
        self.max_entries = max_entries
        self._entries: dict[str, tuple[float, dict[str, Any]]] = {}

    def record(self, url: str, response: dict[str, Any]) -> None:
        if not url or self.max_entries <= 0:
            return
        self._entries.pop(url, None)
        while len(self._entries) >= self.max_entries:
            self._entries.pop(next(iter(self._entries)))
        self._entries[url] = (time.monotonic(), response)

    def get(self, url: str) -> dict[str, Any] | None:
        entry = self._entries.get(url)
        if entry is None:
            return None
        stamp, response = entry
        if time.monotonic() - stamp > self.ttl:
            del self._entries[url]
            return None
        return response

    def reset(self) -> None:
        self._entries.clear()


probe_status_cache = StatusCache(
    ttl_seconds=CowrieConfig.getint("shell", "outbound_budget_window", fallback=3600)
)


def reset_outbound_budgets() -> None:
    """Forget every recorded fetch (tests share the module-level budgets)."""
    outbound_budget.reset()
    probe_budget.reset()
    probe_status_cache.reset()


def client_source(command: Any) -> str:
    """The attacker's address for a running command ('' when unknown)."""
    protocol = getattr(command, "protocol", None)
    return str(
        getattr(protocol, "realClientIP", "") or getattr(protocol, "clientIP", "") or ""
    )


def outbound_allowed(
    command: Any, name: str, destination: str, body_discarded: bool = False
) -> bool:
    """Charge one real fetch to the shared budget; log and refuse when it is spent.

    ``body_discarded`` requests must also fit the much smaller probe budget.
    """
    source = client_source(command)
    if body_discarded and probe_budget._exhausted_for(source, destination):
        allowed = False
    else:
        allowed = outbound_budget.allow(source, destination)
        if allowed and body_discarded:
            probe_budget.allow(source, destination)
    if allowed:
        return True
    log = getattr(command, "_log", None)
    if log is not None:
        log.info(
            "{name}: outbound {kind} budget exhausted (source {source}, host {host}). "
            "Simulating connection timeout",
            name=name,
            kind="probe" if body_discarded else "download",
            source=source,
            host=destination,
        )
    return False


class _PinnedEndpointFactory:
    """Builds connections to one pre-validated address.

    The URI's hostname still drives TLS verification and SNI; only the
    address we connect to is fixed.
    """

    def __init__(self, reactor: IReactorCore, address: str, policy: Any = None) -> None:
        self._reactor = reactor
        self._address = address
        self._policy = policy if policy is not None else BrowserLikePolicyForHTTPS()

    def endpointForURI(self, uri: URI) -> Any:
        endpoint = HostnameEndpoint(
            self._reactor,
            self._address,
            uri.port,
            bindAddress=(outbound_bind_address(), 0),
        )
        if uri.scheme == b"https":
            return wrapClientTLS(
                self._policy.creatorForNetloc(uri.host, uri.port), endpoint
            )
        return endpoint


def pinned_agent(reactor: IReactorCore, address: str, policy: Any = None) -> Agent:
    """An HTTP agent that connects to ``address`` instead of resolving again.

    The blocklist check resolves the hostname once; connecting by name would
    resolve it a second time, letting a malicious DNS server answer the
    validation lookup with a public address and the connection lookup with a
    private one.
    """
    agent = Agent.usingEndpointFactory(
        reactor, _PinnedEndpointFactory(reactor, address, policy)
    )
    return cast("Agent", agent)


@inlineCallbacks
def fetch(
    reactor: IReactorCore,
    url: str,
    method: str = "get",
    headers: dict[Any, Any] | None = None,
    timeout: int = 10,
    max_redirects: int = 5,
) -> Generator[Deferred[Any], Any, Any]:
    """Fetch ``url``, validating every hop and connecting to what was validated.

    Redirects are followed here rather than by the agent so each new location
    is checked against the blocklist; an agent following them itself would
    reach whatever the redirect names. With ``max_redirects`` at 0 the
    redirect response is returned as-is, for callers that report redirects
    instead of following them.
    """
    for hop in range(max_redirects + 1):
        host = urlparse(url).hostname or ""
        address = yield resolve_allowed(host)
        if address is None:
            raise BlockedAddress(host)
        if ipaddress.ip_address(address).version == 6:
            # Fetching over IPv6 is out of reach twice over: the outbound
            # source address is an IPv4 one, and treq cannot even render a URL
            # whose host is an IPv6 literal (hyperlink IDNA-encodes the host,
            # which rejects the colons). Report what a host without an IPv6
            # route reports.
            raise UnreachableAddress(host)

        response = yield getattr(treq, method)(
            url=url,
            agent=pinned_agent(reactor, address),
            allow_redirects=False,
            headers=headers,
            timeout=timeout,
        )

        location = response.headers.getRawHeaders("location")
        if not max_redirects or response.code not in _REDIRECT_CODES or not location:
            return response
        if hop == max_redirects:
            raise TooManyRedirects

        url = urljoin(url, location[0])


class _BodyReader(Protocol):
    """Hands each chunk of a response body to a collector, and fires
    ``finished`` once, when the body ends, fails, or is stopped."""

    def __init__(self, collector: Callable[[bytes], None]) -> None:
        self.collector = collector
        self.finished: Deferred[None] | None = None

    def dataReceived(self, data: bytes) -> None:
        if self.finished is None:
            return
        try:
            self.collector(data)
        except BaseException:
            finished, self.finished = self.finished, None
            self.stop()
            finished.errback(Failure())

    def connectionLost(self, reason: Failure = connectionDone) -> None:
        finished, self.finished = self.finished, None
        if finished is None:
            return
        if reason.check(ResponseDone, PotentialDataLoss):
            finished.callback(None)
        else:
            finished.errback(reason)

    def stop(self) -> None:
        """Close the connection; nothing more reaches the collector."""
        self.finished = None
        if self.transport is not None:
            # A response body's transport is a producer; stopping it closes
            # the connection.
            cast("IPushProducer", self.transport).stopProducing()


def collect_body(
    response: IResponse, collector: Callable[[bytes], None]
) -> Deferred[None]:
    """Pass each chunk of ``response``'s body to ``collector``, like
    treq.collect, but cancelling the result closes the connection, so a
    stalled or unwanted transfer stops instead of running on. A collector
    that raises also closes it, and the result fails with that error."""
    if response.length == 0:
        return succeed(None)
    reader = _BodyReader(collector)
    finished: Deferred[None] = Deferred(lambda _: reader.stop())
    reader.finished = finished
    response.deliverBody(reader)
    return finished


def capture_download(
    command: Any,
    artifact: Artifact,
    url: str,
    outfile: str | None = None,
    size: int = 0,
) -> None:
    """Record a completed download: honeyfs entry plus the session event.

    ``outfile`` is the path inside the honeyfs the attacker asked for, or
    None when the payload was written to stdout and never landed in the
    fake filesystem.
    """
    if outfile and command.protocol.user:
        from cowrie.shell.fs import OperationNotPermitted

        try:
            command.fs.mkfile(
                outfile,
                command.user["uid"],
                command.user["gid"],
                size,
                33188,
            )
            command.fs.update_realfile(
                command.fs.getfile(outfile), artifact.shasumFilename
            )
        except OperationNotPermitted:
            # The target carries chattr +i/+a: it keeps its old contents,
            # but the payload capture below must still be recorded.
            pass

    command.protocol.events.dispatch(
        "cowrie.session.file_download",
        "Downloaded URL (%(url)s) with SHA-256 %(shasum)s to %(outfile)s",
        url=url,
        outfile=artifact.shasumFilename,
        shasum=artifact.shasum,
        duplicate=artifact.duplicate,
    )


def report_download_failure(command: Any, url: str) -> None:
    """Record a download that never completed, discarding its temp file."""
    artifact = getattr(command, "artifact", None)
    if artifact is not None:
        artifact.close()

    command.protocol.events.dispatch(
        "cowrie.session.file_download.failed",
        "Attempt to download file(s) from URL (%(url)s) failed",
        url=url,
    )
