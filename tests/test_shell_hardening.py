# SPDX-License-Identifier: BSD-3-Clause

"""Regression tests for shell/session hardening: shared-filesystem /proc
callbacks, `return` outside a function, bounded caches, read-only /proc,
invalid ${x/pat/rep} patterns, SFTP setAttrs error translation, and tiny ELF
synthesis. Skipped when the interpreter running pytest has no Twisted."""

from __future__ import annotations

import errno
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

pytest.importorskip("twisted.internet")

REPO_ROOT = Path(__file__).resolve().parent.parent
os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = str(REPO_ROOT / "src/cowrie/data/fs.pickle")

from twisted.internet.protocol import connectionDone  # noqa: E402

from cowrie.core import auth  # noqa: E402
from cowrie.insults import insults  # noqa: E402
from cowrie.shell import elfsynth, fs, protocol, pwd, realm  # noqa: E402
from cowrie.shell.filetransfer import CowrieSFTPFile  # noqa: E402
from cowrie.shell.protocol import HoneyPotInteractiveProtocol  # noqa: E402
from cowrie.test.eventcapture import CaptureSink, make_exec_transport  # noqa: E402
from cowrie.test.fake_server import FakeAvatar, FakeServer  # noqa: E402
from cowrie.test.fake_transport import FakeTransport  # noqa: E402
SESSION_FILES = (
    "/proc/uptime",
    "/proc/loadavg",
    "/proc/meminfo",
    "/proc/sys/kernel/random/boot_id",
    "/proc/sys/kernel/hostname",
)


def _connect(server: FakeServer) -> tuple[HoneyPotInteractiveProtocol, FakeTransport]:
    proto = HoneyPotInteractiveProtocol(FakeAvatar(server))
    tr = FakeTransport("", "31337")
    proto.makeConnection(tr)
    tr.clear()
    return proto, tr


class SharedFilesystemTests(unittest.TestCase):
    """Sessions sharing one server (and so one fs.generated_files) must keep
    working when another session disconnects."""

    def test_survivor_reads_proc_after_other_session_disconnects(self) -> None:
        server = FakeServer()
        first, tr = _connect(server)
        self.addCleanup(first.connectionLost)
        second, _ = _connect(server)
        second.connectionLost()

        for path in (*SESSION_FILES, "/proc/self/stat", "/proc/self/status"):
            with self.subTest(path=path):
                self.assertTrue(first.fs.generated_files[path]())
        first.lineReceived(b"cat /proc/self/status\n")
        self.assertIn(b"Pid:", tr.value())

    def test_machine_files_readable_with_no_live_session(self) -> None:
        server = FakeServer()
        proto, _ = _connect(server)
        proto.connectionLost()
        for path in SESSION_FILES:
            with self.subTest(path=path):
                self.assertTrue(server.fs.generated_files[path]())
        self.assertEqual(server.fs.generated_files["/proc/self/stat"](), b"")

    def test_disconnect_unregisters_login_shell_proc_dir(self) -> None:
        server = FakeServer()
        proto, _ = _connect(server)
        pid = proto.cmdstack[0].pid
        self.assertTrue(server.fs.exists(f"/proc/{pid}"))
        proto.connectionLost()
        self.assertFalse(server.fs.exists(f"/proc/{pid}"))
        self.assertNotIn(f"/proc/{pid}/stat", server.fs.generated_files)


class ShellBehaviourTests(unittest.TestCase):
    def setUp(self) -> None:
        self.proto, self.tr = _connect(FakeServer())
        self.addCleanup(self.proto.connectionLost)

    def run_line(self, line: bytes) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line)
        out: bytes = self.tr.value()
        return out

    def test_append_redirect_to_proc_is_denied(self) -> None:
        for op in (b">", b">>"):
            with self.subTest(op=op):
                out = self.run_line(b"echo x " + op + b" /proc/cpuinfo; echo rc=$?\n")
                self.assertIn(b"/proc/cpuinfo: Permission denied", out)
                self.assertIn(b"rc=1", out)
        self.assertNotIn(b"\nx\n", self.proto.fs.file_contents("/proc/cpuinfo"))

    def test_invalid_bracket_pattern_does_not_match(self) -> None:
        out = self.run_line(b"x=abc; echo ${x/[z-a]/y} ${x//[z-a]/y} ${x/#[z-a]/y}\n")
        self.assertTrue(out.startswith(b"abc abc abc\n"), out)


class ExecReturnTests(unittest.TestCase):
    def test_return_outside_function_ends_exec_session(self) -> None:
        ended: list[int] = []
        transport = make_exec_transport(
            CaptureSink(),
            processEnded=lambda reason=None: ended.append(reason.value.exitCode),
        )
        lsp = insults.LoggingServerProtocol(
            protocol.HoneyPotExecProtocol, FakeAvatar(FakeServer()), b"return 3"
        )
        lsp.makeConnection(transport)
        self.addCleanup(
            lambda: lsp.terminalProtocol is not None and lsp.connectionLost(connectionDone)
        )
        self.assertEqual(ended, [3])


class _StubServer:
    def __init__(self, _realm: Any) -> None:
        self.active_sessions = 0


class BoundedCacheTests(unittest.TestCase):
    def test_realm_evicts_only_idle_servers(self) -> None:
        r = realm.HoneyPotRealm()
        with (
            patch.object(realm, "MAX_SHARED_SERVERS", 2),
            patch.object(realm.shellserver, "CowrieServer", _StubServer),
            patch.object(realm.CowrieConfig, "getboolean", return_value=True),
        ):
            busy = r._server_for_client("192.0.2.1")
            busy.active_sessions = 1
            r._server_for_client("198.51.100.1")
            r._server_for_client("203.0.113.1")
        self.assertEqual(list(r._servers_by_ip), [realm.client_instance_key(ip) for ip in ("192.0.2.1", "203.0.113.1")])

    def test_ip_passwords_are_bounded(self) -> None:
        self.addCleanup(auth.clear_ip_passwords)
        with patch.object(auth, "MAX_IP_PASSWORDS", 2):
            for name in ("a", "b", "c"):
                auth.set_ip_password("192.0.2.1", name, "pw")
        self.assertEqual([k[1] for k in auth._IP_PASSWORDS], [b"b", b"c"])

    def test_session_users_are_bounded(self) -> None:
        from collections import OrderedDict

        names = [f"lru-user-{i}" for i in range(3)]
        with (
            patch.object(pwd, "_session_users", OrderedDict()),
            patch.object(pwd, "_session_groups", OrderedDict()),
            patch.object(pwd, "MAX_SESSION_USERS", 2),
        ):
            for n in names:
                pwd.Passwd().setpwentry(n)
            self.assertEqual(list(pwd._session_users), names[1:])
            self.assertEqual(list(pwd._session_groups), names[1:])


class ElfSynthTests(unittest.TestCase):
    def test_tiny_executable_synthesizes(self) -> None:
        image = elfsynth.synthesize("/usr/bin/tiny", 600, "linux-x64-lsb")
        assert image is not None
        self.assertEqual(len(image), 600)


class SFTPSetAttrsTests(unittest.TestCase):
    def test_file_set_attrs_not_permitted_raises_eperm(self) -> None:
        handle = CowrieSFTPFile.__new__(CowrieSFTPFile)
        handle.filename = "/etc/immutable"
        handle.sftpserver = MagicMock()
        handle.sftpserver._setAttrs.side_effect = fs.OperationNotPermitted
        with self.assertRaises(OSError) as ctx:
            handle.setAttrs({"permissions": 0o777})
        self.assertEqual(ctx.exception.errno, errno.EPERM)


if __name__ == "__main__":
    unittest.main()
