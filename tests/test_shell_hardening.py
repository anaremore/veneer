# SPDX-License-Identifier: BSD-3-Clause

"""Regression tests for shell/session hardening: shared-filesystem /proc
callbacks, `return` outside a function, bounded caches, read-only /proc,
invalid ${x/pat/rep} patterns, SFTP setAttrs error translation, and tiny ELF
synthesis. Skipped when the interpreter running pytest has no Twisted."""

from __future__ import annotations

import builtins
import errno
import hashlib
import hmac
import os
import re
import stat
import tempfile
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

pytest.importorskip("twisted.internet")

REPO_ROOT = Path(__file__).resolve().parent.parent
os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = str(REPO_ROOT / "src/cowrie/data/fs.pickle")

from twisted.internet.protocol import connectionDone  # noqa: E402
from twisted.internet.task import Clock  # noqa: E402

from cowrie.core import artifact, auth, honeyfs  # noqa: E402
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
    procfs,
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
from cowrie.ssh import factory as ssh_factory  # noqa: E402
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
        self.assertEqual(realm.MAX_CACHED_REALMS, 512)
        with (
            patch.object(realm, "MAX_CACHED_REALMS", 2),
            patch.object(realm, "MAX_SHARED_SERVERS", 2),
            patch.object(realm.shellserver, "CowrieServer", _StubServer),
            patch.object(realm.CowrieConfig, "getboolean", return_value=True),
        ):
            busy = r._server_for_client("192.0.2.1")
            busy.active_sessions = 1
            r._server_for_client("198.51.100.1")
            r._server_for_client("203.0.113.1")
        self.assertEqual(
            list(r._servers_by_ip),
            [realm.client_instance_key(ip) for ip in ("192.0.2.1", "203.0.113.1")],
        )

    def test_realm_lru_refreshes_on_revisit(self) -> None:
        r = realm.HoneyPotRealm()
        with (
            patch.object(realm, "MAX_CACHED_REALMS", 2),
            patch.object(realm.shellserver, "CowrieServer", _StubServer),
            patch.object(realm.CowrieConfig, "getboolean", return_value=True),
        ):
            r._server_for_client("192.0.2.1")
            r._server_for_client("198.51.100.1")
            # Revisit first IP so it becomes MRU; second IP becomes LRU.
            r._server_for_client("192.0.2.1")
            r._server_for_client("203.0.113.1")
        self.assertEqual(
            list(r._servers_by_ip),
            [realm.client_instance_key(ip) for ip in ("192.0.2.1", "203.0.113.1")],
        )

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


class SpineCowVFSTests(unittest.TestCase):
    def test_read_only_sessions_share_immutable_tuple_base(self) -> None:
        fs_a = fs.HoneyPotFilesystem("linux-x64-lsb", "/root")
        fs_b = fs.HoneyPotFilesystem("linux-x64-lsb", "/root")
        self.assertIsInstance(fs_a.fs, tuple)
        self.assertIs(fs_a.fs, fs_b.fs)
        self.assertFalse(fs_a._private_fs)
        with self.assertRaises(TypeError):
            fs_a.fs[fs.A_CTIME] = 0  # type: ignore[index]

    def test_spine_cow_copies_only_mutated_spine_and_isolates_sessions(self) -> None:
        base = honeyfs.get_tree()
        fs_a = fs.HoneyPotFilesystem("linux-x64-lsb", "/root")
        fs_b = fs.HoneyPotFilesystem("linux-x64-lsb", "/root")
        base_usr = fs_a.getfile("/usr", follow_symlinks=False)
        base_etc = fs_a.getfile("/etc", follow_symlinks=False)

        self.assertTrue(fs_a.mkfile("/tmp/session_a.txt", 0, 0, 5, stat.S_IFREG | 0o644))
        fs_a.mkdir("/tmp/sub_a", 0, 0, 4096, stat.S_IFDIR | 0o755)
        fs_a.chmod("/tmp/session_a.txt", 0o600)
        fs_a.update_size("/tmp/session_a.txt", 42)
        fs_a.rename("/tmp/session_a.txt", "/tmp/renamed_a.txt")

        # Only the mutated spine (/, /tmp) was thawed; untouched subtrees remain shared tuples.
        self.assertIsInstance(fs_a.fs, list)
        self.assertIsInstance(fs_a.getfile("/tmp", follow_symlinks=False), list)
        self.assertIs(fs_a.getfile("/usr", follow_symlinks=False), base_usr)
        self.assertIs(fs_a.getfile("/etc", follow_symlinks=False), base_etc)
        self.assertIsInstance(fs_a.getfile("/usr", follow_symlinks=False), tuple)

        # Shared base and sibling session remain completely isolated.
        self.assertIs(fs_b.fs, base)
        self.assertFalse(fs_b.exists("/tmp/renamed_a.txt"))
        self.assertFalse(fs_b.exists("/tmp/sub_a"))

        fs_b.mkfile("/tmp/session_b.txt", 0, 0, 3, stat.S_IFREG | 0o644)
        self.assertFalse(fs_a.exists("/tmp/session_b.txt"))
        self.assertTrue(fs_b.exists("/tmp/session_b.txt"))

        fs_a.remove("/tmp/renamed_a.txt")
        self.assertFalse(fs_a.exists("/tmp/renamed_a.txt"))
        self.assertTrue(fs_b.exists("/tmp/session_b.txt"))

    def test_persona_sqlite_loads_into_immutable_tuple_tree(self) -> None:
        from veneer.runtime.vfs_sqlite import write_vfs_sqlite

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "persona.sqlite"
            payload = b"persona-host-01\n"
            mini_tree = [
                "/", fs.T_DIR, 0, 0, 4096, stat.S_IFDIR | 0o755, 1700000000,
                [
                    [
                        "etc", fs.T_DIR, 0, 0, 4096, stat.S_IFDIR | 0o755, 1700000000,
                        [
                            [
                                "hostname", fs.T_FILE, 0, 0, len(payload),
                                stat.S_IFREG | 0o644, 1700000000, payload, None, None,
                            ],
                        ],
                        None, None,
                    ],
                ],
                None, None,
            ]
            write_vfs_sqlite(mini_tree, db_path)

            orig_fs = os.environ.get("COWRIE_SHELL_FILESYSTEM")
            try:
                os.environ["COWRIE_SHELL_FILESYSTEM"] = str(Path(tmpdir) / "fs.pickle")
                honeyfs.clear_tree_cache()
                vfs = fs.HoneyPotFilesystem("linux-x64-lsb", "/root")
                self.assertIsInstance(vfs.fs, tuple)
                self.assertEqual(vfs.file_contents("/etc/hostname"), payload)
            finally:
                if orig_fs is not None:
                    os.environ["COWRIE_SHELL_FILESYSTEM"] = orig_fs
                honeyfs.clear_tree_cache()


class AuthHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        auth.clear_auth_cache()
        self.addCleanup(auth.clear_auth_cache)

    def test_userdb_singleton_cache_and_mtime_invalidation(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            userdb_file = Path(tmpdir) / "userdb.txt"
            userdb_file.write_text("root:x:firstpass\n", encoding="ascii")
            old_etc = CowrieConfig.get("honeypot", "etc_path", fallback="")
            CowrieConfig.set("honeypot", "etc_path", tmpdir)
            try:
                first = auth.get_auth_instance(auth.UserDB)
                second = auth.get_auth_instance(auth.UserDB)
                self.assertIs(first, second)
                self.assertTrue(first.checklogin(b"root", b"firstpass", "192.0.2.1"))

                userdb_file.write_text("root:x:secondpassword\n", encoding="ascii")
                third = auth.get_auth_instance(auth.UserDB)
                self.assertIsNot(first, third)
                self.assertTrue(third.checklogin(b"root", b"secondpassword", "192.0.2.1"))
                self.assertFalse(third.checklogin(b"root", b"firstpass", "192.0.2.1"))
            finally:
                CowrieConfig.set("honeypot", "etc_path", old_etc)

    def test_authrandom_singleton_lru_salted_digests_and_debounced_checkpoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            old_state = CowrieConfig.get("honeypot", "state_path", fallback=".")
            old_params = CowrieConfig.get("honeypot", "auth_class_parameters", fallback="2,5,10")
            CowrieConfig.set("honeypot", "state_path", tmpdir)
            CowrieConfig.set("honeypot", "auth_class_parameters", "2,2,10")
            clock = Clock()
            clock.running = True  # type: ignore[attr-defined]
            clock.addSystemEventTrigger = MagicMock()  # type: ignore[attr-defined]
            try:
                with (
                    patch.object(auth, "reactor", clock),
                    patch.object(auth, "MAX_TRACKED_SUBNETS", 3),
                ):
                    ar1 = auth.get_auth_instance(auth.AuthRandom)
                    ar2 = auth.get_auth_instance(auth.AuthRandom)
                    self.assertIs(ar1, ar2)

                    # Subnet 1 fails once (stored as salted SHA-256, not plaintext), then succeeds.
                    self.assertFalse(ar1.checklogin(b"root", b"secret-attempt-1", "198.51.100.1"))
                    tried = ar1.uservar["198.51.100.1"]["tried"]
                    self.assertEqual(len(tried), 1)
                    self.assertNotIn("secret-attempt-1", tried[0])
                    self.assertRegex(tried[0], r"^[0-9a-f]{64}$")
                    # Replaying same password does not advance attempt counter.
                    self.assertFalse(ar1.checklogin(b"root", b"secret-attempt-1", "198.51.100.1"))
                    self.assertTrue(ar1.checklogin(b"root", b"secret-win", "198.51.100.1"))

                    # Flood 4 unauthenticated subnets past MAX_TRACKED_SUBNETS=3.
                    for octet in range(1, 5):
                        ar1.checklogin(b"root", b"probe-pw", f"203.0.113.{octet}")

                    tracked = [k for k in ar1.uservar if k not in auth._META_KEYS]
                    self.assertEqual(len(tracked), 3)
                    # Successful subnet is preserved while oldest failing subnets are evicted.
                    self.assertIn("198.51.100.1", ar1.uservar)
                    self.assertNotIn("203.0.113.1", ar1.uservar)

                    # Debounced checkpoint: no file written until interval elapses.
                    state_file = Path(tmpdir) / "auth_random.json"
                    self.assertFalse(state_file.exists())
                    self.assertEqual(len(clock.getDelayedCalls()), 1)

                    clock.advance(auth.CHECKPOINT_INTERVAL)
                    self.assertTrue(state_file.exists())
                    self.assertFalse(ar1._dirty)
            finally:
                CowrieConfig.set("honeypot", "state_path", old_state)
                CowrieConfig.set("honeypot", "auth_class_parameters", old_params)


class StreamingArtifactTests(unittest.TestCase):
    def test_artifact_incremental_sha256_skips_disk_reread(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            payload = b"chunk-1-" + b"A" * 4096 + b"-chunk-2"
            expected = hashlib.sha256(payload).hexdigest()
            with (
                patch.object(artifact.Artifact, "artifactDir", tmpdir),
                patch.object(artifact.Artifact, "idle_timeout", 0),
                patch.object(artifact.Artifact, "open_artifacts", set()),
            ):
                a = artifact.Artifact("streamed.bin")
                a.write(payload[:128])
                a.write(payload[128:])

                real_open = builtins.open
                read_opens: list[str] = []

                def spy_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
                    if "r" in mode and str(file) == a.tempFilename:
                        read_opens.append(str(file))
                    return real_open(file, mode, *args, **kwargs)

                with patch.object(builtins, "open", side_effect=spy_open):
                    res = a.close()

                self.assertEqual(read_opens, [])
                self.assertIsNotNone(res)
                self.assertEqual(a.shasum, expected)
                self.assertFalse(a.duplicate)
                self.assertEqual(Path(a.shasumFilename).read_bytes(), payload)

                # Duplicate upload also streams hash and deduplicates cleanly.
                b = artifact.Artifact("streamed-dup.bin")
                b.write(payload)
                b.close()
                self.assertEqual(b.shasum, expected)
                self.assertTrue(b.duplicate)


class MaxStartupsTests(unittest.TestCase):
    def test_per_subnet_preauth_cap_and_release_on_auth_or_disconnect(self) -> None:
        factory = ssh_factory.CowrieSSHFactory("shell", None)
        factory.max_startups_start = 10
        factory.max_startups_rate = 30
        factory.max_startups_full = 100
        factory.max_startups_per_subnet = 4

        admitted = []
        for octet in range(1, 5):
            proto = factory.buildProtocol(SimpleNamespace(host=f"203.0.113.{octet}", port=50000 + octet))
            self.assertIsNotNone(proto)
            admitted.append(proto)

        # 5th concurrent pre-auth connection from same /24 is dropped.
        self.assertIsNone(factory.buildProtocol(SimpleNamespace(host="203.0.113.5", port=50005)))
        # A different /24 is still admitted.
        other = factory.buildProtocol(SimpleNamespace(host="198.51.100.1", port=50006))
        self.assertIsNotNone(other)
        self.assertEqual(factory._preauth_total, 5)

        # Auth completion (setService ssh-connection) releases one pre-auth slot idempotently.
        admitted[0].setTimeout = MagicMock()
        admitted[0].transport = MagicMock()
        admitted[0].outgoingCompressionType = b"none"
        admitted[0].incomingCompressionType = b"none"
        with patch("twisted.conch.ssh.transport.SSHServerTransport.setService"):
            admitted[0].setService(SimpleNamespace(name=b"ssh-connection"))
        self.assertEqual(factory._preauth_total, 4)
        # Subsequent disconnect does not double-decrement.
        with patch("twisted.conch.ssh.transport.SSHServerTransport.connectionLost"):
            admitted[0].connectionLost(connectionDone)
        self.assertEqual(factory._preauth_total, 4)

        # Now 203.0.113.5 can connect again.
        retry = factory.buildProtocol(SimpleNamespace(host="203.0.113.5", port=50007))
        self.assertIsNotNone(retry)

        # Disconnecting a pre-auth transport releases its slot cleanly.
        admitted[1].setTimeout = MagicMock()
        admitted[1].transport = MagicMock()
        with patch("twisted.conch.ssh.transport.SSHServerTransport.connectionLost"):
            admitted[1].connectionLost(connectionDone)
        self.assertEqual(factory._preauth_by_subnet["203.0.113.0/24"], 3)

    def test_max_startups_full_limit_drops_connections(self) -> None:
        factory = ssh_factory.CowrieSSHFactory("shell", None)
        factory.max_startups_start = 2
        factory.max_startups_rate = 30
        factory.max_startups_full = 2
        factory.max_startups_per_subnet = 4

        self.assertIsNotNone(factory.buildProtocol(SimpleNamespace(host="192.0.2.1", port=1)))
        self.assertIsNotNone(factory.buildProtocol(SimpleNamespace(host="198.51.100.1", port=2)))
        self.assertIsNone(factory.buildProtocol(SimpleNamespace(host="203.0.113.1", port=3)))


class KeyedBootIdTests(unittest.TestCase):
    def test_procfs_boot_id_uses_hmac_sha256_with_seed_and_falls_back(self) -> None:
        from veneer.runtime.facts import boot_id as facts_boot_id

        proto = SimpleNamespace(
            hostname="gpu-node-01",
            boot_time=lambda: 1700000000.0,
            user=SimpleNamespace(server=SimpleNamespace(hostname="gpu-node-01")),
        )
        seed = "veneer-test-seed-42"
        expected_digest = hmac.new(seed.encode("utf-8"), b"boot_id", hashlib.sha256).digest()
        expected = f"{uuid.UUID(bytes=expected_digest[:16], version=4)}\n".encode()
        self.assertEqual(expected, f"{facts_boot_id(seed)}\n".encode())

        with patch("cowrie.core.node_profile.veneer_profile", return_value={"seed": seed}):
            got = procfs.boot_id(proto)
        self.assertEqual(got, expected)
        self.assertRegex(
            got,
            re.compile(rb"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\n$"),
        )

        # Fallback when no seed is present still produces a valid deterministic v4 UUID.
        with patch("cowrie.core.node_profile.veneer_profile", return_value={}):
            fallback_1 = procfs.boot_id(proto)
            fallback_2 = procfs.boot_id(proto)
        self.assertEqual(fallback_1, fallback_2)
        self.assertNotEqual(fallback_1, expected)
        self.assertRegex(
            fallback_1,
            re.compile(rb"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\n$"),
        )


if __name__ == "__main__":
    unittest.main()
