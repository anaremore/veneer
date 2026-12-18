# SPDX-FileCopyrightText: 2026 Cowrie H100 Classroom Honeypot
#
# SPDX-License-Identifier: BSD-3-Clause

"""Tests for stock-binary fallback and small coreutils (ln, seq, tac, printenv, tty, lsattr, nice)."""

from __future__ import annotations

import os
import stat
import tempfile
import unittest

from cowrie.shell import fs
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "


class StockBinaryFallbackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def _run(self, cmd: str) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(cmd.encode() + b"\n")
        out = self.tr.value()
        if out.endswith(PROMPT):
            out = out[: -len(PROMPT)]
        return out

    def test_stock_unimplemented_binary_exits_zero_and_logs(self) -> None:
        # /usr/bin/flock is a stock binary in fs.pickle with no command emulation
        self.assertTrue(self.proto.fs.isfile("/usr/bin/flock"))
        self.tr.dispatchedEvents.clear()
        out = self._run("flock -n /tmp/test.lock true")
        self.assertEqual(out, b"")
        stock_events = [
            e
            for e in self.tr.dispatchedEvents
            if e.get("stock_unimplemented") is True
        ]
        self.assertEqual(len(stock_events), 1)
        self.assertEqual(stock_events[0]["eventid"], "cowrie.command.success")
        self.assertEqual(stock_events[0]["path"], "/usr/bin/flock")
        self.assertEqual(self._run("echo $?"), b"0\n")

    def test_uploaded_non_elf_binary_gets_exec_format_error(self) -> None:
        # An uploaded Mach-O / arbitrary binary (non-ELF) must still get Exec format error
        self.proto.fs.mkfile("/tmp/badbin", 0, 0, 16, stat.S_IFREG | 0o755)
        node = self.proto.fs.getfile("/tmp/badbin")
        assert node is not None
        node[fs.A_CONTENTS] = b"\xfe\xed\xfa\xcf\x00\x00\x00\x00"
        node[fs.A_SIZE] = len(node[fs.A_CONTENTS])
        out = self._run("/tmp/badbin")
        self.assertIn(b"cannot execute binary file: Exec format error", out)
        self.assertEqual(self._run("echo $?"), b"126\n")


class SmallUtilsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def _run(self, cmd: str) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(cmd.encode() + b"\n")
        out = self.tr.value()
        if out.endswith(PROMPT):
            out = out[: -len(PROMPT)]
        return out

    def test_ln_symlink_force_no_deref_and_hardlink(self) -> None:
        self._run("echo hello > /tmp/orig.txt")
        # Symlink
        self.assertEqual(self._run("ln -s /tmp/orig.txt /tmp/sym.txt"), b"")
        self.assertTrue(self.proto.fs.islink("/tmp/sym.txt"))
        self.assertEqual(self._run("cat /tmp/sym.txt"), b"hello\n")

        # Existing without -f fails
        err = self._run("ln -s /tmp/orig.txt /tmp/sym.txt")
        self.assertIn(b"File exists", err)
        self.assertEqual(self._run("echo $?"), b"1\n")

        # Existing with -sf replaces
        self._run("echo world > /tmp/other.txt")
        self.assertEqual(self._run("ln -sf /tmp/other.txt /tmp/sym.txt"), b"")
        self.assertEqual(self._run("cat /tmp/sym.txt"), b"world\n")

        # -sfn replaces symlink to directory instead of linking inside it
        self._run("mkdir -p /tmp/dir1 /tmp/dir2")
        self._run("ln -s /tmp/dir1 /tmp/dirlink")
        self.assertEqual(self._run("ln -sfn /tmp/dir2 /tmp/dirlink"), b"")
        self.assertEqual(self.proto.fs.readlink("/tmp/dirlink"), "/tmp/dir2")

        # Hard link
        self.assertEqual(self._run("ln /tmp/orig.txt /tmp/hard.txt"), b"")
        self.assertFalse(self.proto.fs.islink("/tmp/hard.txt"))
        self.assertEqual(self._run("cat /tmp/hard.txt"), b"hello\n")

    def test_seq(self) -> None:
        self.assertEqual(self._run("seq 3"), b"1\n2\n3\n")
        self.assertEqual(self._run("seq 2 4"), b"2\n3\n4\n")
        self.assertEqual(self._run("seq 5 -2 1"), b"5\n3\n1\n")
        self.assertEqual(self._run("seq -s , 1 3"), b"1,2,3\n")
        self.assertEqual(self._run("seq -w 8 10"), b"08\n09\n10\n")

    def test_tac(self) -> None:
        self._run("printf 'a\\nb\\nc\\n' > /tmp/lines.txt")
        self.assertEqual(self._run("tac /tmp/lines.txt"), b"c\nb\na\n")
        self.assertEqual(self._run("printf '1\\n2\\n3\\n' | tac"), b"3\n2\n1\n")
        err = self._run("tac /tmp/no_such_file")
        self.assertIn(b"No such file or directory", err)
        self.assertEqual(self._run("echo $?"), b"1\n")

    def test_printenv(self) -> None:
        self._run("export MYVAR=abc123")
        self.assertEqual(self._run("printenv MYVAR"), b"abc123\n")
        self.assertEqual(self._run("echo $?"), b"0\n")
        self.assertEqual(self._run("printenv NO_SUCH_VAR_XYZ"), b"")
        self.assertEqual(self._run("echo $?"), b"1\n")
        all_env = self._run("printenv")
        self.assertIn(b"MYVAR=abc123\n", all_env)

    def test_tty(self) -> None:
        self.proto.terminal.has_pty = True
        self.assertEqual(self._run("tty"), b"/dev/pts/0\n")
        self.assertEqual(self._run("echo $?"), b"0\n")

        self.proto.terminal.has_pty = False
        self.assertEqual(self._run("tty"), b"not a tty\n")
        self.assertEqual(self._run("echo $?"), b"1\n")

        self.assertEqual(self._run("tty -s"), b"")
        self.assertEqual(self._run("echo $?"), b"1\n")

    def test_lsattr(self) -> None:
        self._run("touch /tmp/attrtest")
        out = self._run("lsattr /tmp/attrtest")
        self.assertEqual(out, b"--------------e------- /tmp/attrtest\n")
        self.assertEqual(self._run("echo $?"), b"0\n")

        err = self._run("lsattr /tmp/nope_attr")
        self.assertEqual(
            err,
            b"lsattr: No such file or directory while trying to stat /tmp/nope_attr\n",
        )
        self.assertEqual(self._run("echo $?"), b"1\n")

    def test_nice(self) -> None:
        self.assertEqual(self._run("nice"), b"0\n")
        self.assertEqual(self._run("nice -n 10 echo hello"), b"hello\n")
        self.assertEqual(self._run("echo $?"), b"0\n")
        self.assertEqual(self._run("nice -n 5 false"), b"")
        self.assertEqual(self._run("echo $?"), b"1\n")
        self.assertEqual(self._run("echo hi | nice cat"), b"hi\n")


class SourceBuiltinTests(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def _run(self, cmd: str) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(cmd.encode() + b"\n")
        out = self.tr.value()
        if out.endswith(PROMPT):
            out = out[: -len(PROMPT)]
        return out

    def test_source_persists_vars_exports_functions_and_cd(self) -> None:
        self._run("x=1; echo 'x=2; export EXP=ok; f() { echo hi:$1; }; cd /tmp' > /tmp/s1")
        self._run(". /tmp/s1")
        # Prompt is now /tmp, so strip prompt dynamically
        self.tr.clear()
        self.proto.lineReceived(b"echo $x $EXP; f world; pwd\n")
        out = self.tr.value()
        self.assertIn(b"2 ok\nhi:world\n/tmp\n", out)

    def test_source_os_release(self) -> None:
        self._run("echo 'ID=ubuntu' > /tmp/fake_os_release")
        out = self._run(". /tmp/fake_os_release; echo $ID")
        self.assertEqual(out, b"ubuntu\n")

    def test_source_positional_params_and_return(self) -> None:
        self._run("set -- outer1 outer2")
        self._run("printf 'echo $1 $2\\nreturn 7\\necho unreachable\\n' > /tmp/s2")
        out = self._run("source /tmp/s2 inner1 inner2; echo rc=$? $1 $2")
        self.assertEqual(out, b"inner1 inner2\nrc=7 outer1 outer2\n")

    def test_source_path_and_cwd_lookup(self) -> None:
        self._run("echo 'FOUND=cwd' > /tmp/cwd_inc.sh")
        self.proto.lineReceived(b"cd /tmp\n")
        self.tr.clear()
        self.proto.lineReceived(b". cwd_inc.sh; echo $FOUND\n")
        self.assertIn(b"cwd\n", self.tr.value())

    def test_source_errors_and_recursion_cap(self) -> None:
        out = self._run(". /nope; echo rc=$?")
        self.assertEqual(out, b"-bash: /nope: No such file or directory\nrc=1\n")

        out = self._run(".; echo rc=$?")
        self.assertEqual(
            out,
            b"-bash: .: filename argument required\n.: usage: . filename [arguments]\nrc=2\n",
        )

        out = self._run(". /etc; echo rc=$?")
        self.assertEqual(out, b"-bash: .: /etc: is a directory\nrc=1\n")

        self._run("echo '. /tmp/self_loop' > /tmp/self_loop")
        out = self._run(". /tmp/self_loop; echo rc=$?")
        self.assertIn(b"maximum source nesting level exceeded", out)
        self.assertIn(b"rc=1\n", out)


class ChattrLsattrTests(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def _run(self, cmd: str) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(cmd.encode() + b"\n")
        out = self.tr.value()
        if out.endswith(PROMPT):
            out = out[: -len(PROMPT)]
        return out

    def test_chattr_lsattr_state_and_immutable_enforcement(self) -> None:
        self._run("echo hello > /tmp/immut")
        self._run("chattr +ia /tmp/immut")
        self.assertEqual(
            self._run("lsattr /tmp/immut"),
            b"----ia--------e------- /tmp/immut\n",
        )
        self.assertEqual(
            self._run("rm /tmp/immut"),
            b"rm: cannot remove '/tmp/immut': Operation not permitted\n",
        )
        self.assertEqual(
            self._run("echo x > /tmp/immut"),
            b"-bash: /tmp/immut: Operation not permitted\n",
        )
        self.assertEqual(
            self._run("echo x >> /tmp/immut"),
            b"-bash: /tmp/immut: Operation not permitted\n",
        )
        self.assertEqual(
            self._run("mv /tmp/immut /tmp/immut2"),
            b"mv: cannot move '/tmp/immut' to '/tmp/immut2': Operation not permitted\n",
        )
        self.assertEqual(
            self._run("chmod 600 /tmp/immut"),
            b"chmod: changing permissions of '/tmp/immut': Operation not permitted\n",
        )
        self.assertEqual(
            self._run("chown root:root /tmp/immut"),
            b"chown: changing ownership of '/tmp/immut': Operation not permitted\n",
        )
        self.assertEqual(
            self._run("touch /tmp/immut"),
            b"touch: setting times of '/tmp/immut': Operation not permitted\n",
        )
        self.assertEqual(
            self._run("cp /etc/hostname /tmp/immut"),
            b"cp: cannot create regular file '/tmp/immut': Operation not permitted\n",
        )
        self.assertIn(b"Operation not permitted", self._run("echo x | tee /tmp/immut"))

        # Lift +i, keep +a: append succeeds, truncate/rm fail
        self._run("chattr -i /tmp/immut")
        self.assertEqual(
            self._run("lsattr /tmp/immut"),
            b"-----a--------e------- /tmp/immut\n",
        )
        self.assertEqual(self._run("echo world >> /tmp/immut; cat /tmp/immut"), b"hello\nworld\n")
        self.assertEqual(
            self._run("echo trunc > /tmp/immut"),
            b"-bash: /tmp/immut: Operation not permitted\n",
        )
        self.assertEqual(
            self._run("rm /tmp/immut"),
            b"rm: cannot remove '/tmp/immut': Operation not permitted\n",
        )

        # Lift +a: removal succeeds and recreating drops old attrs
        self._run("chattr -a /tmp/immut")
        self.assertEqual(self._run("rm /tmp/immut; echo $?"), b"0\n")
        self._run("touch /tmp/immut")
        self.assertEqual(
            self._run("lsattr /tmp/immut"),
            b"--------------e------- /tmp/immut\n",
        )

    def test_chattr_follows_mv_and_immutable_dir(self) -> None:
        self._run("mkdir -p /tmp/idir; touch /tmp/idir/f; chattr +A /tmp/idir/f")
        self._run("mv /tmp/idir/f /tmp/idir/f2")
        self.assertEqual(
            self._run("lsattr /tmp/idir/f2"),
            b"-------A------e------- /tmp/idir/f2\n",
        )
        self._run("chattr +i /tmp/idir")
        self.assertEqual(
            self._run("lsattr -d /tmp/idir"),
            b"----i---------e------- /tmp/idir\n",
        )
        self.assertIn(b"Operation not permitted", self._run("touch /tmp/idir/newf"))
        self.assertIn(b"Operation not permitted", self._run("rm /tmp/idir/f2"))
        self._run("chattr -i /tmp/idir")
        self.assertEqual(self._run("rm -rf /tmp/idir; echo $?"), b"0\n")

    def test_chattr_non_root_rejected(self) -> None:
        self._run("touch /tmp/nr")
        shell = self.proto.cmdstack[-1]
        shell.user["uid"] = 1000
        out = self._run("chattr +i /tmp/nr; echo rc=$?")
        self.assertIn(
            b"chattr: Operation not permitted while setting flags on /tmp/nr\nrc=1\n",
            out,
        )

    def test_download_capture_logged_when_target_immutable(self) -> None:
        from types import SimpleNamespace

        from cowrie.core.download import capture_download

        self._run("echo old > /tmp/dl; chattr +i /tmp/dl")
        events: list[tuple[str, dict]] = []
        command = SimpleNamespace(
            fs=self.proto.fs,
            user={"uid": 0, "gid": 0},
            protocol=SimpleNamespace(
                user=True,
                events=SimpleNamespace(
                    dispatch=lambda eid, fmt, **kw: events.append((eid, kw))
                ),
            ),
        )
        artifact = SimpleNamespace(
            shasumFilename="/nonexistent/abc", shasum="abc", duplicate=False
        )
        capture_download(command, artifact, "http://example.invalid/x", "/tmp/dl", 3)
        self.assertEqual([e[0] for e in events], ["cowrie.session.file_download"])
        self.assertEqual(events[0][1]["shasum"], "abc")
        self.assertEqual(self._run("cat /tmp/dl"), b"old\n")


class StockUsageTableTests(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def _run(self, cmd: str) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(cmd.encode() + b"\n")
        out = self.tr.value()
        if out.endswith(PROMPT):
            out = out[: -len(PROMPT)]
        return out

    def test_flock_no_args_and_version_and_unknown_opt(self) -> None:
        out = self._run("flock; echo rc=$?")
        self.assertEqual(
            out,
            b"flock: not enough arguments\nTry 'flock --help' for more information.\nrc=64\n",
        )
        self.assertEqual(
            self._run("flock --version"),
            b"flock from util-linux 2.37.2\n",
        )
        out = self._run("flock --bogus-opt; echo rc=$?")
        self.assertIn(b"flock: unrecognized option '--bogus-opt'", out)
        self.assertIn(b"rc=64\n", out)

    def test_gpasswd_no_args_and_sync_silent(self) -> None:
        out = self._run("gpasswd; echo rc=$?")
        self.assertIn(b"Usage: gpasswd [option] GROUP", out)
        self.assertIn(b"rc=2\n", out)
        self.assertEqual(self._run("sync; echo rc=$?"), b"rc=0\n")

    def test_usage_follows_argv0_as_typed(self) -> None:
        # coreutils prints argv[0] as typed; util-linux prints the basename.
        self.assertEqual(
            self._run("unlink"),
            b"unlink: missing operand\nTry 'unlink --help' for more information.\n",
        )
        self.assertEqual(
            self._run("/usr/bin/unlink"),
            b"/usr/bin/unlink: missing operand\n"
            b"Try '/usr/bin/unlink --help' for more information.\n",
        )
        self.assertEqual(
            self._run("/usr/bin/flock; echo rc=$?"),
            b"flock: not enough arguments\nTry 'flock --help' for more information.\nrc=64\n",
        )

    def test_getent_no_args_matches_glibc(self) -> None:
        self.assertEqual(
            self._run("getent; echo rc=$?"),
            b"getent: wrong number of arguments\n"
            b"Try `getent --help' or `getent --usage' for more information.\nrc=1\n",
        )
