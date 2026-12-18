# SPDX-FileCopyrightText: 2026 Cowrie H100 Classroom Honeypot
#
# SPDX-License-Identifier: BSD-3-Clause

"""Tests for cowrie/commands/mktemp.py."""

from __future__ import annotations

import os
import re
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


class ShellMktempTests(unittest.TestCase):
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

    def test_default_creates_file_with_mode_0600(self) -> None:
        out = self._run("mktemp").decode().strip()
        self.assertRegex(out, r"^/tmp/tmp\.[A-Za-z0-9]{10}$")
        node = self.proto.fs.getfile(out)
        self.assertIsNotNone(node)
        assert node is not None
        self.assertEqual(node[fs.A_TYPE], fs.T_FILE)
        self.assertEqual(stat.S_IMODE(node[fs.A_MODE]), 0o600)
        self.assertEqual(self._run("echo $?"), b"0\n")

    def test_directory_flag_creates_dir_with_mode_0700(self) -> None:
        out = self._run("mktemp -d").decode().strip()
        self.assertRegex(out, r"^/tmp/tmp\.[A-Za-z0-9]{10}$")
        node = self.proto.fs.getfile(out)
        self.assertIsNotNone(node)
        assert node is not None
        self.assertEqual(node[fs.A_TYPE], fs.T_DIR)
        self.assertEqual(stat.S_IMODE(node[fs.A_MODE]), 0o700)

    def test_dry_run_creates_nothing(self) -> None:
        out = self._run("mktemp -u 'XXXXXXXX'").decode().strip()
        self.assertRegex(out, r"^[A-Za-z0-9]{8}$")
        self.assertFalse(self.proto.fs.exists(self.proto.fs.resolve_path(out, self.proto.cmdstack[0].cwd)))
        out2 = self._run("mktemp --dry-run").decode().strip()
        self.assertRegex(out2, r"^/tmp/tmp\.[A-Za-z0-9]{10}$")
        self.assertFalse(self.proto.fs.exists(out2))

    def test_p_and_tmpdir(self) -> None:
        self._run("mkdir -p /var/tmp/mytemp")
        out = self._run("mktemp -p /var/tmp/mytemp").decode().strip()
        self.assertRegex(out, r"^/var/tmp/mytemp/tmp\.[A-Za-z0-9]{10}$")
        self.assertTrue(self.proto.fs.isfile(out))

        out_env = self._run("export TMPDIR=/var/tmp/mytemp; mktemp").decode().strip()
        self.assertRegex(out_env, r"^/var/tmp/mytemp/tmp\.[A-Za-z0-9]{10}$")
        self.assertTrue(self.proto.fs.isfile(out_env))

        out_flag = self._run("mktemp --tmpdir foo.XXXX").decode().strip()
        self.assertRegex(out_flag, r"^/var/tmp/mytemp/foo\.[A-Za-z0-9]{4}$")
        self.assertTrue(self.proto.fs.isfile(out_flag))
        self._run("unset TMPDIR")

    def test_template_with_suffix(self) -> None:
        out = self._run("mktemp --suffix=.sh foo.XXXX").decode().strip()
        self.assertRegex(out, r"^foo\.[A-Za-z0-9]{4}\.sh$")
        self.assertTrue(
            self.proto.fs.isfile(self.proto.fs.resolve_path(out, self.proto.cmdstack[0].cwd))
        )

        out2 = self._run("mktemp bar.XXXX.txt").decode().strip()
        self.assertRegex(out2, r"^bar\.[A-Za-z0-9]{4}\.txt$")
        self.assertTrue(
            self.proto.fs.isfile(self.proto.fs.resolve_path(out2, self.proto.cmdstack[0].cwd))
        )

    def test_too_few_x(self) -> None:
        out = self._run("mktemp foo")
        self.assertEqual(out, b"mktemp: too few X's in template 'foo'\n")
        self.assertEqual(self._run("echo $?"), b"1\n")

    def test_missing_directory_and_quiet(self) -> None:
        out = self._run("mktemp -p /nope")
        self.assertEqual(
            out,
            b"mktemp: failed to create file via template '/nope/tmp.XXXXXXXXXX': No such file or directory\n",
        )
        self.assertEqual(self._run("echo $?"), b"1\n")

        out_d = self._run("mktemp -d -p /nope")
        self.assertEqual(
            out_d,
            b"mktemp: failed to create directory via template '/nope/tmp.XXXXXXXXXX': No such file or directory\n",
        )
        self.assertEqual(self._run("echo $?"), b"1\n")

        out_q = self._run("mktemp -q -p /nope")
        self.assertEqual(out_q, b"")
        self.assertEqual(self._run("echo $?"), b"1\n")

    def test_invalid_template_separator_and_too_many_templates(self) -> None:
        out_t = self._run("mktemp -t a/bXXX")
        self.assertEqual(
            out_t,
            b"mktemp: invalid template, 'a/bXXX', contains directory separator\n",
        )
        self.assertEqual(self._run("echo $?"), b"1\n")

        out_p = self._run("mktemp -p /tmp a/bXXX")
        self.assertEqual(
            out_p,
            b"mktemp: invalid template, 'a/bXXX', contains directory separator\n",
        )
        self.assertEqual(self._run("echo $?"), b"1\n")

        out_many = self._run("mktemp aXXX bXXX")
        self.assertEqual(out_many, b"mktemp: too many templates\n")
        self.assertEqual(self._run("echo $?"), b"1\n")

    def test_backtick_mktemp_append_and_source(self) -> None:
        out = self._run("f=`mktemp`; echo 'echo hi' >> $f; . $f")
        self.assertEqual(out, b"hi\n")
        self.assertEqual(self._run("echo $?"), b"0\n")

    def test_registered_paths(self) -> None:
        for cmd in ("/usr/bin/mktemp", "/bin/mktemp"):
            out = self._run(cmd).decode().strip()
            self.assertTrue(re.match(r"^/tmp/tmp\.[A-Za-z0-9]{10}$", out), f"{cmd} -> {out!r}")
