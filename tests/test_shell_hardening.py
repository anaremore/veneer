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
from cowrie.core.config import CowrieConfig  # noqa: E402
from cowrie.insults import insults  # noqa: E402
from cowrie.shell import (  # noqa: E402
    arithmetic,
    bashparse,
    elfsynth,
    filetransfer,
    fs,
    honeypot,
    pipe,
    protocol,
    pwd,
    realm,
    telnet,
)
from cowrie.shell.filetransfer import CowrieSFTPFile  # noqa: E402
from cowrie.shell.protocol import (  # noqa: E402
    HoneyPotExecProtocol,
    HoneyPotInteractiveProtocol,
)
from cowrie.test.eventcapture import CaptureSink, make_exec_transport  # noqa: E402
from cowrie.test.fake_bash import FakeContext  # noqa: E402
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

    def test_param_sub_redos_is_bounded(self) -> None:
        subject = "a" * 3000
        for op, pat in (
            ("/", "a*a*a*a*a*a*b/X"),
            ("//", "a*a*a*a*a*a*b/X"),
            ("/#", "a*a*a*a*a*a*b/X"),
            ("/%", "a*a*a*a*a*a*b/X"),
            ("/", "a*" * 12 + "b/X"),
        ):
            with self.subTest(op=op, pat=pat):
                result = bashparse._expand_param_sub(subject, op, pat)
                self.assertEqual(result, subject)

    def test_function_recursion_is_capped(self) -> None:
        out = self.run_line(b"f() { f; }; f; echo survived=$?\n")
        self.assertIn(b"maximum function nesting level exceeded", out)
        self.assertIn(b"survived=1", out)

    def test_cpu_allowance_stops_advance_loop(self) -> None:
        server = FakeServer()
        proto, _ = _connect(server)
        self.addCleanup(proto.connectionLost)
        # Exhaust CPU allowance before running a multi-statement loop.
        server.cpu.available = 0.0
        server.cpu.refill_rate = 0.0
        ended: list[int] = []
        proto.end_process = lambda code=0: ended.append(code)  # type: ignore[method-assign]
        proto.lineReceived(b"while true; do echo never; done\n")
        self.assertEqual(ended, [137])
        self.assertEqual(proto.cmdstack[0].cmdpending, [])

    def test_variable_and_environ_sizes_are_capped(self) -> None:
        self.run_line(b"x=" + b"a" * 1024 + b"\n")
        for _ in range(8):
            self.run_line(b"x=$x$x\n")
        shell = self.proto.cmdstack[0]
        self.assertLessEqual(len(shell.environ["x"]), honeypot.MAX_VAR_VALUE_LEN)
        # Filling environ past MAX_ENVIRON_BYTES must not grow unboundedly.
        chunk = "b" * honeypot.MAX_VAR_VALUE_LEN
        for i in range(25):
            shell._assign_var(shell.environ, f"BIG_{i}", chunk)
        total = sum(len(k) + len(v) for k, v in shell.environ.items())
        self.assertLessEqual(total, honeypot.MAX_ENVIRON_BYTES)

    def test_param_op_prefix_suffix_caps_large_values(self) -> None:
        big = "a" * (bashparse._PARAM_OP_MAX_LEN + 100)
        self.proto.cmdstack[0].environ["big"] = big
        out = self.run_line(b"echo ${#big}\n")
        self.assertTrue(out.startswith(f"{len(big)}\n".encode()), out)
        # Wildcard prefix/suffix trim on oversized value returns unchanged without O(N^2).
        parser = self.proto.cmdstack[0].bashparser
        tree = parser._lark_parse("${big#*a*a*a*a*b}", "start")
        word = tree.children[0]
        param_op = word.children[0]
        self.assertEqual(parser._expand_param_op(param_op), big)

    def test_directory_redirections_do_not_overwrite_or_crash(self) -> None:
        for cmd in (
            b"echo hi > /tmp; echo rc=$?\n",
            b"echo hi >> /tmp; echo rc=$?\n",
            b"echo hi > /; echo rc=$?\n",
            b"cat < /tmp; echo rc=$?\n",
            b"cat < /; echo rc=$?\n",
        ):
            with self.subTest(cmd=cmd):
                out = self.run_line(cmd)
                self.assertIn(b"Is a directory", out)
                self.assertIn(b"rc=1", out)
        self.assertTrue(self.proto.fs.isdir("/tmp"))
        self.assertTrue(self.proto.fs.isdir("/"))
        with self.assertRaises(IsADirectoryError):
            self.proto.fs.mkfile("/tmp", 0, 0, 0, 0o100644)
        with self.assertRaises(IsADirectoryError):
            self.proto.fs.mkfile("/", 0, 0, 0, 0o100644)

    def test_redirect_file_write_enforces_limit(self) -> None:
        with patch.object(pipe, "_max_redirect_size", return_value=16):
            self.run_line(b"echo " + b"A" * 64 + b" > /tmp/capped.txt\n")
        data = self.proto.fs.file_contents("/tmp/capped.txt")
        self.assertEqual(len(data), 16)

    def test_tab_completion_on_file_with_slash_and_listdir_on_file(self) -> None:
        self.proto.lineBuffer = [bytes([b]) for b in b"cat /etc/passwd/"]
        self.proto.lineBufferIndex = len(self.proto.lineBuffer)
        # Must not raise TypeError.
        self.proto.cmdstack[0].handle_TAB()
        with self.assertRaises(NotADirectoryError):
            self.proto.fs.listdir("/etc/passwd")

    def test_operator_txtcmds_rejects_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir) / "txtcmds"
            root.mkdir()
            secret = Path(tmpdir) / "secret.txt"
            secret.write_bytes(b"TOPSECRET\n")
            with patch.object(CowrieConfig, "get", return_value=str(root)):
                for bad in (
                    "/../secret.txt",
                    r"/..\secret.txt",
                    r"\..\secret.txt",
                    "/bin/../../secret.txt",
                ):
                    with self.subTest(path=bad):
                        self.assertIsNone(
                            self.proto._operator_text_command_output(bad)
                        )


class ArithmeticHardeningTests(unittest.TestCase):
    def test_exponential_dag_hits_budget(self) -> None:
        env = {f"v{i}": f"v{i + 1}+v{i + 1}" for i in range(25)}
        env["v25"] = "1"
        with self.assertRaises(arithmetic.ArithmeticExpansionError):
            arithmetic.evaluate("v0", env.get)

    def test_short_circuit_skips_variable_lookup(self) -> None:
        seen: list[str] = []

        def lookup(name: str) -> str | None:
            seen.append(name)
            return "1/0"

        self.assertEqual(arithmetic.evaluate("0 && boom", lookup), 0)
        self.assertEqual(arithmetic.evaluate("1 || boom", lookup), 1)
        self.assertEqual(arithmetic.evaluate("0 ? boom : 7", lookup), 7)
        self.assertEqual(seen, [])

    def test_deep_nesting_and_huge_ints_do_not_crash(self) -> None:
        for expr in (
            "(" * 200 + "1" + ")" * 200,
            "+" * 200 + "1",
            "1" * 5000 + "#1",
        ):
            with (
                self.subTest(expr=expr[:20]),
                self.assertRaises(arithmetic.ArithmeticExpansionError),
            ):
                arithmetic.evaluate(expr, lambda _: None)
        # >4300-digit decimal literal wraps cleanly without ValueError.
        val = arithmetic.evaluate("9" * 4500, lambda _: None)
        self.assertIsInstance(val, int)


class ParserHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.parser = bashparse.BashParser(FakeContext())

    def test_malformed_bang_and_pipe_return_syntax_error(self) -> None:
        for line in (
            "!",
            "! !",
            "! ; echo hi",
            "! && echo hi",
            "echo a | ;",
            "echo a | && b",
            "echo a | &",
        ):
            with self.subTest(line=line):
                stmts = self.parser.parse(line)
                self.assertTrue(
                    any(isinstance(s, bashparse.SyntaxError_) for s in stmts),
                    (line, stmts),
                )

    def test_deeply_nested_compounds_return_syntax_error(self) -> None:
        for line in (
            "{ " * 150 + "echo hi; " + "} " * 150,
            "if true; then " * 150 + "echo hi; " + "fi; " * 150,
        ):
            with self.subTest(prefix=line[:15]):
                stmts = self.parser.parse(line)
                self.assertEqual(len(stmts), 1)
                self.assertIsInstance(stmts[0], bashparse.SyntaxError_)


class FilesystemAndProtocolHardeningTests(unittest.TestCase):
    def test_symlink_cycle_returns_none(self) -> None:
        server = FakeServer()
        server.initFileSystem("/root")
        vfs = server.fs
        vfs._ensure_private_fs()
        tmp_dir = vfs.get_path("/tmp")
        tmp_dir.append(["loop_a", fs.T_LINK, 0, 0, 11, 0o120777, 0, [], None, "/tmp/loop_b"])
        tmp_dir.append(["loop_b", fs.T_LINK, 0, 0, 11, 0o120777, 0, [], None, "/tmp/loop_a"])
        self.assertIsNone(vfs.getfile("/tmp/loop_a"))
        self.assertFalse(vfs.exists("/tmp/loop_a"))

    def test_exec_protocol_keystroke_buffer_is_bounded(self) -> None:
        proto = HoneyPotExecProtocol(FakeAvatar(FakeServer()), b"true")
        proto.stdin_line_mode = False
        with patch.object(HoneyPotExecProtocol, "STDIN_DATA_MAX", 64):
            for _ in range(100):
                proto.keystrokeReceived(b"x", None)
        self.assertEqual(len(proto.input_data), 64)

    def test_telnet_logout_after_connection_lost_does_not_crash(self) -> None:
        server = FakeServer()
        server.cpu.used = 1.25
        server.logout = MagicMock()
        sess = telnet.HoneyPotTelnetSession(b"root", server)
        sess.transport = MagicMock()
        sess.connectionLost(connectionDone)
        self.assertIsNone(sess.server)
        sess.logout()

    def test_sftp_open_write_without_creat_and_streaming_close(self) -> None:
        server = FakeServer()
        server.initFileSystem("/root")
        vfs = server.fs
        vfs.events = MagicMock()
        # Missing file without O_CREAT -> ENOENT.
        with self.assertRaises(OSError) as ctx:
            vfs.open("/tmp/missing.bin", os.O_WRONLY, 0o777)
        self.assertEqual(ctx.exception.errno, errno.ENOENT)
        # Existing file with O_WRONLY (no O_CREAT) succeeds and closes cleanly.
        vfs.mkfile("/tmp/existing.bin", 0, 0, 0, 0o100644)
        fd = vfs.open("/tmp/existing.bin", os.O_WRONLY, 0o777)
        assert fd is not None
        vfs.write(fd, b"payload-bytes")
        vfs.close(fd)
        # O_CREAT | O_EXCL on existing file -> EEXIST.
        with self.assertRaises(OSError) as ctx2:
            vfs.open("/tmp/existing.bin", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        self.assertEqual(ctx2.exception.errno, errno.EEXIST)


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

    def test_write_chunk_rejects_negative_and_sparse_offsets(self) -> None:
        for offset, data, limit in (
            (-1, b"a", 1024),
            (1024, b"a", 1024),
            (filetransfer.DEFAULT_MAX_UPLOAD_SIZE, b"a", 0),
        ):
            with self.subTest(offset=offset, limit=limit):
                handle = CowrieSFTPFile.__new__(CowrieSFTPFile)
                handle.bytesReceived = 0
                handle.size = 0
                handle.bytesReceivedLimit = limit
                handle.fd = 1
                handle.sftpserver = MagicMock()
                with self.assertRaises(filetransfer.filetransfer.SFTPError):
                    handle.writeChunk(offset, data)
                handle.sftpserver.fs.lseek.assert_not_called()
                handle.sftpserver.fs.write.assert_not_called()


if __name__ == "__main__":
    unittest.main()
