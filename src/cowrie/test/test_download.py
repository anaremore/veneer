# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the shared machinery behind the file-fetching commands.
# ABOUTME: Covers rate limiters, pinned connections, and reading a body that can be cancelled.

from __future__ import annotations

import os
import tempfile
import unittest
from typing import Any, cast
from unittest import mock
from unittest.mock import MagicMock

from twisted.internet import defer, reactor
from twisted.internet.error import ConnectionLost
from twisted.python.failure import Failure
from twisted.web.client import URI, ResponseDone
from twisted.web.http_headers import Headers

from cowrie.core import download
from cowrie.core.config import CowrieConfig

os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()


class TestOutboundRateLimiter(unittest.TestCase):
    """Every fetching command reads the same four settings under its own name."""

    def test_reads_the_commands_own_settings(self) -> None:
        CowrieConfig.read_string(
            "[shell]\n"
            "wget_rate_limit_requests = 7\n"
            "wget_rate_limit_window = 30\n"
            "wget_rate_limit_max_hosts = 12\n"
        )
        self.addCleanup(CowrieConfig.remove_section, "shell")

        limiter = download.outbound_rate_limiter("wget")

        self.assertTrue(limiter.enabled)
        self.assertEqual(limiter.max_requests, 7)
        self.assertEqual(limiter.window_seconds, 30)
        self.assertEqual(limiter.max_keys, 12)

    def test_defaults_when_unconfigured(self) -> None:
        limiter = download.outbound_rate_limiter("tftp")

        self.assertTrue(limiter.enabled)
        self.assertEqual(limiter.max_requests, 5)
        self.assertEqual(limiter.window_seconds, 60)
        self.assertEqual(limiter.max_keys, 1000)


class TestOutboundBudget(unittest.TestCase):
    """Real fetches are capped per attacker source and per destination host."""

    def test_caps_one_source_across_many_hosts(self) -> None:
        budget = download.OutboundBudget(per_source=3, per_destination=100)
        allowed = [budget.allow("198.51.100.7", f"h{i}.example") for i in range(5)]
        self.assertEqual(allowed, [True, True, True, False, False])
        # Another source still has its own allowance.
        self.assertTrue(budget.allow("198.51.100.8", "h9.example"))

    def test_caps_one_destination_across_many_sources(self) -> None:
        budget = download.OutboundBudget(per_source=100, per_destination=2)
        allowed = [budget.allow(f"198.51.100.{i}", "victim.example") for i in range(4)]
        self.assertEqual(allowed, [True, True, False, False])
        self.assertTrue(budget.allow("198.51.100.1", "other.example"))

    def test_refusal_does_not_spend_the_other_budget(self) -> None:
        budget = download.OutboundBudget(per_source=5, per_destination=1)
        self.assertTrue(budget.allow("198.51.100.7", "a.example"))
        for _ in range(10):
            self.assertFalse(budget.allow("198.51.100.7", "a.example"))
        # The refused fetches to a.example must not have used up the source.
        for i in range(4):
            self.assertTrue(budget.allow("198.51.100.7", f"b{i}.example"))

    def test_host_case_variants_share_a_budget(self) -> None:
        budget = download.OutboundBudget(per_source=100, per_destination=1)
        self.assertTrue(budget.allow("198.51.100.7", "Victim.Example"))
        self.assertFalse(budget.allow("198.51.100.8", "victim.example"))

    def test_disabled_allows_everything(self) -> None:
        budget = download.OutboundBudget(enabled=False, per_source=1, per_destination=1)
        self.assertTrue(all(budget.allow("198.51.100.7", "a.example") for _ in range(5)))

    def test_reads_settings(self) -> None:
        CowrieConfig.read_string(
            "[shell]\n"
            "outbound_budget_per_source = 4\n"
            "outbound_budget_per_destination = 6\n"
            "outbound_budget_window = 120\n"
        )
        self.addCleanup(CowrieConfig.remove_section, "shell")
        budget = download._build_outbound_budget()
        self.assertEqual(budget.sources.max_requests, 4)
        self.assertEqual(budget.destinations.max_requests, 6)
        self.assertEqual(budget.sources.window_seconds, 120)

    def test_outbound_allowed_charges_the_command_source(self) -> None:
        command = MagicMock()
        command.protocol.realClientIP = "198.51.100.7"
        with mock.patch.object(
            download, "outbound_budget", download.OutboundBudget(per_source=1)
        ):
            self.assertTrue(download.outbound_allowed(command, "curl", "a.example"))
            self.assertFalse(download.outbound_allowed(command, "curl", "b.example"))
        command._log.info.assert_called_once()

    def test_body_discarded_fetches_use_the_small_probe_budget(self) -> None:
        command = MagicMock()
        command.protocol.realClientIP = "198.51.100.7"
        with (
            mock.patch.object(download, "outbound_budget", download.OutboundBudget(per_source=10)),
            mock.patch.object(download, "probe_budget", download.OutboundBudget(per_source=2)),
        ):
            probes = [
                download.outbound_allowed(command, "curl", f"h{i}.example", body_discarded=True)
                for i in range(4)
            ]
            self.assertEqual(probes, [True, True, False, False])
            # Real downloads still have their own, larger allowance left.
            self.assertTrue(download.outbound_allowed(command, "curl", "drop.example"))
            self.assertEqual(len(download.outbound_budget.sources.request_tracker["198.51.100.7"]), 3)


class TestPinnedAgent(unittest.TestCase):
    """HTTP requests must go to the validated address, not re-resolve the name."""

    def test_connects_to_the_pinned_address(self) -> None:
        # Re-resolving at connect time lets a malicious server answer the
        # validation lookup with a public IP and the connection lookup with
        # a private one.
        agent = download.pinned_agent(reactor, "203.0.113.9")

        endpoint = agent._endpointFactory.endpointForURI(
            URI.fromBytes(b"http://example.invalid/payload")
        )

        self.assertEqual(endpoint._hostText, "203.0.113.9")
        self.assertEqual(endpoint._port, 80)

    def test_https_still_negotiates_tls_for_the_hostname(self) -> None:
        # The pinned address is only where we connect; TLS verification and
        # SNI still belong to the name the attacker asked for, so the
        # endpoint must stay wrapped rather than becoming a bare connection.
        agent = download.pinned_agent(reactor, "203.0.113.9")

        endpoint = agent._endpointFactory.endpointForURI(
            URI.fromBytes(b"https://example.invalid/payload")
        )

        inner = endpoint._wrappedEndpoint
        self.assertEqual(inner._hostText, "203.0.113.9")
        self.assertEqual(inner._port, 443)

    def test_tls_is_negotiated_for_the_requested_hostname(self) -> None:
        # Certificate validation and SNI must use the hostname; pinning the
        # address must not downgrade them to the bare IP.
        policy = MagicMock()
        agent = download.pinned_agent(reactor, "203.0.113.9", policy=policy)

        agent._endpointFactory.endpointForURI(
            URI.fromBytes(b"https://example.invalid/payload")
        )

        policy.creatorForNetloc.assert_called_once_with(b"example.invalid", 443)


class FakeResponse:
    def __init__(self, code: int = 200, location: str | None = None) -> None:
        self.code = code
        self.headers = Headers()
        if location is not None:
            self.headers.setRawHeaders("location", [location])


class TestFetch(unittest.TestCase):
    """Every hop of a fetch is validated and connected to by address."""

    def setUp(self) -> None:
        self.validated: list[str] = []
        self.requested: list[tuple[str, str]] = []
        self.responses: list[FakeResponse] = []

        def fake_resolve(host: str) -> Any:
            self.validated.append(host)
            return defer.succeed(None if host.startswith("blocked") else "203.0.113.9")

        def fake_get(url: str, agent: Any = None, **kwargs: Any) -> Any:
            self.requested.append((url, agent._endpointFactory._address))
            return defer.succeed(self.responses.pop(0))

        for target, replacement in (
            ("cowrie.core.download.resolve_allowed", fake_resolve),
            ("cowrie.core.download.treq.get", fake_get),
        ):
            patcher = mock.patch(target, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _fetch(self, url: str) -> Any:
        result: list[Any] = []
        failure: list[Any] = []
        download.fetch(reactor, url).addCallbacks(result.append, failure.append)
        return result, failure

    def test_returns_the_response_for_a_direct_hit(self) -> None:
        self.responses = [FakeResponse()]

        _result, failure = self._fetch("http://example.invalid/payload")

        self.assertFalse(failure)
        self.assertEqual(self.validated, ["example.invalid"])
        self.assertEqual(
            self.requested, [("http://example.invalid/payload", "203.0.113.9")]
        )

    def test_blocked_host_is_refused(self) -> None:
        result, failure = self._fetch("http://blocked.invalid/payload")

        self.assertFalse(result)
        self.assertIsInstance(failure[0].value, download.BlockedAddress)

    def test_each_redirect_hop_is_validated(self) -> None:
        # An agent that follows redirects itself would reach the new location
        # unchecked, which is how a public URL smuggles you to a private one.
        self.responses = [
            FakeResponse(302, "http://blocked.invalid/inner"),
            FakeResponse(),
        ]

        result, failure = self._fetch("http://example.invalid/payload")

        self.assertFalse(result)
        self.assertIsInstance(failure[0].value, download.BlockedAddress)
        self.assertEqual(self.validated, ["example.invalid", "blocked.invalid"])

    def test_relative_redirect_resolves_against_the_current_url(self) -> None:
        self.responses = [FakeResponse(302, "/second"), FakeResponse()]

        _result, failure = self._fetch("http://example.invalid/first")

        self.assertFalse(failure)
        self.assertEqual(
            [url for url, _ in self.requested],
            ["http://example.invalid/first", "http://example.invalid/second"],
        )

    def test_redirect_is_returned_when_not_following(self) -> None:
        # curl reports a redirect rather than following it, so the response
        # must come back instead of being treated as an over-long chain.
        self.responses = [FakeResponse(302, "http://elsewhere.invalid/x")]

        collected: list[Any] = []
        failure: list[Any] = []
        download.fetch(
            reactor, "http://example.invalid/x", max_redirects=0
        ).addCallbacks(collected.append, failure.append)

        self.assertFalse(failure)
        self.assertEqual(collected[0].code, 302)
        self.assertEqual(self.validated, ["example.invalid"])

    def test_redirect_loop_gives_up(self) -> None:
        self.responses = [FakeResponse(302, "http://example.invalid/x")] * 10

        result, failure = self._fetch("http://example.invalid/x")

        self.assertFalse(result)
        self.assertIsInstance(failure[0].value, download.TooManyRedirects)


class FakeBodyTransport:
    def __init__(self) -> None:
        self.stopped = False

    def stopProducing(self) -> None:
        self.stopped = True


class FakeBodyResponse:
    """A response whose body the test feeds by hand through `reader`."""

    def __init__(self, length: int = 100) -> None:
        self.length = length
        self.transport = FakeBodyTransport()
        self.reader: Any = None

    def deliverBody(self, protocol: Any) -> None:
        self.reader = protocol
        protocol.makeConnection(self.transport)


class TestCollectBody(unittest.TestCase):
    """collect_body() hands each chunk to the collector, and cancelling it
    closes the connection instead of leaving the transfer running."""

    def setUp(self) -> None:
        self.response = FakeBodyResponse()
        self.chunks: list[bytes] = []
        self.results: list[Any] = []
        self.d = download.collect_body(cast("Any", self.response), self.chunks.append)
        self.d.addBoth(self.results.append)

    def test_chunks_reach_the_collector_until_the_body_ends(self) -> None:
        self.response.reader.dataReceived(b"one")
        self.response.reader.dataReceived(b"two")
        self.response.reader.connectionLost(Failure(ResponseDone()))

        self.assertEqual(self.chunks, [b"one", b"two"])
        self.assertEqual(self.results, [None])

    def test_cancel_closes_the_connection(self) -> None:
        self.d.cancel()

        self.assertTrue(self.response.transport.stopped)
        self.assertIsInstance(self.results[0].value, defer.CancelledError)
        # The connection closing afterwards neither fires the result again
        # nor delivers data.
        self.response.reader.dataReceived(b"late")
        self.response.reader.connectionLost(Failure(ConnectionLost()))
        self.assertEqual(len(self.results), 1)
        self.assertEqual(self.chunks, [])

    def test_collector_error_closes_the_connection(self) -> None:
        def refuse(_data: bytes) -> None:
            raise ValueError

        response = FakeBodyResponse()
        d = download.collect_body(cast("Any", response), refuse)
        results: list[Any] = []
        d.addBoth(results.append)

        response.reader.dataReceived(b"chunk")

        self.assertTrue(response.transport.stopped)
        self.assertIsInstance(results[0].value, ValueError)

    def test_empty_body_succeeds_at_once(self) -> None:
        results: list[Any] = []
        empty = cast("Any", FakeBodyResponse(length=0))
        download.collect_body(empty, self.chunks.append).addBoth(results.append)

        self.assertEqual(results, [None])


if __name__ == "__main__":
    unittest.main()


class TestStatusCache(unittest.TestCase):
    def test_records_and_replays_within_the_ttl(self) -> None:
        cache = download.StatusCache(ttl_seconds=60, max_entries=10)
        cache.record("GET http://a/", {"code": 204})
        self.assertEqual(cache.get("GET http://a/"), {"code": 204})
        self.assertIsNone(cache.get("GET http://b/"))

    def test_entries_expire(self) -> None:
        cache = download.StatusCache(ttl_seconds=60)
        with mock.patch("cowrie.core.download.time.monotonic", return_value=1000.0):
            cache.record("GET http://a/", {"code": 200})
        with mock.patch("cowrie.core.download.time.monotonic", return_value=1061.0):
            self.assertIsNone(cache.get("GET http://a/"))

    def test_bounded_drops_the_oldest(self) -> None:
        cache = download.StatusCache(max_entries=2)
        for i in range(3):
            cache.record(f"GET http://{i}/", {"code": 200})
        self.assertIsNone(cache.get("GET http://0/"))
        self.assertIsNotNone(cache.get("GET http://2/"))

    def test_reset_with_the_budgets(self) -> None:
        download.probe_status_cache.record("GET http://a/", {"code": 200})
        download.reset_outbound_budgets()
        self.assertIsNone(download.probe_status_cache.get("GET http://a/"))
