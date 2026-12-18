# SPDX-FileCopyrightText: 2026 Cowrie H100 Classroom Honeypot
#
# SPDX-License-Identifier: BSD-3-Clause

"""Tests for crontab command and Ubuntu 22.04 cron filesystem entries."""

from __future__ import annotations

import copy
import os
import pickle
import stat
import tempfile
import unittest
from typing import Any

from cowrie.shell import fs
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()

PROMPT = b"root@unitTest:~# "


class ShellCrontabTests(unittest.TestCase):
    _h100_tree: Any = None

    @classmethod
    def setUpClass(cls) -> None:
        with open("etc/fs.pickle", "rb") as f:
            cls._h100_tree = pickle.load(f)

    def setUp(self) -> None:
        server = FakeServer()
        server.fs.fs = copy.deepcopy(self._h100_tree)
        server.fs._private_fs = True
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(server))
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

    def test_list_and_remove_without_crontab_exit_1_stderr(self) -> None:
        # Redirect stdout to /dev/null to verify the message goes to stderr.
        out = self._run("crontab -l > /dev/null")
        self.assertEqual(out, b"no crontab for root\n")
        self.assertEqual(self._run("echo $?"), b"1\n")

        out_r = self._run("crontab -r > /dev/null")
        self.assertEqual(out_r, b"no crontab for root\n")
        self.assertEqual(self._run("echo $?"), b"1\n")

    def test_install_from_stdin_and_list(self) -> None:
        self.tr.dispatchedEvents.clear()
        out = self._run('echo "*/5 * * * * /usr/local/bin/check.sh" | crontab -')
        self.assertEqual(out, b"")
        self.assertEqual(self._run("echo $?"), b"0\n")

        listed = self._run("crontab -l")
        self.assertEqual(listed, b"*/5 * * * * /usr/local/bin/check.sh\n")
        self.assertEqual(self._run("echo $?"), b"0\n")

        node = self.proto.fs.getfile("/var/spool/cron/crontabs/root")
        self.assertIsNotNone(node)
        assert node is not None
        self.assertEqual(stat.S_IMODE(node[fs.A_MODE]), 0o600)

        # Remove works and subsequent -l fails again
        self.assertEqual(self._run("crontab -r"), b"")
        self.assertEqual(self._run("echo $?"), b"0\n")
        self.assertEqual(self._run("crontab -l"), b"no crontab for root\n")
        self.assertEqual(self._run("echo $?"), b"1\n")

    def test_pipeline_append_does_not_leak_no_crontab_message(self) -> None:
        out = self._run('(crontab -l; echo "49 * * * * /bin/x") | crontab -')
        # stderr from crontab -l is shown on terminal, not piped into crontab -
        self.assertEqual(out, b"no crontab for root\n")
        self.assertEqual(self._run("echo $?"), b"0\n")

        listed = self._run("crontab -l")
        self.assertEqual(listed, b"49 * * * * /bin/x\n")

    def test_bad_minute_rejected_and_installs_nothing(self) -> None:
        out = self._run('echo "99 * * * * /bin/x" | crontab -')
        self.assertEqual(
            out,
            b'"-":1: bad minute\nerrors in crontab file, can\'t install.\n',
        )
        self.assertEqual(self._run("echo $?"), b"1\n")
        self.assertFalse(self.proto.fs.isfile("/var/spool/cron/crontabs/root"))

    def test_stdin_without_dash_is_usage_error(self) -> None:
        out = self._run('echo "* * * * * /bin/x" | crontab')
        self.assertTrue(
            out.startswith(
                b"crontab: usage error: file name must be specified for replace\n"
                b"usage:\tcrontab [-u user] file\n"
            )
        )
        self.assertEqual(self._run("echo $?"), b"1\n")
        self.assertFalse(self.proto.fs.isfile("/var/spool/cron/crontabs/root"))

    def test_list_with_operand_is_usage_error(self) -> None:
        out = self._run("crontab -l extra")
        self.assertTrue(
            out.startswith(
                b"crontab: usage error: no arguments permitted after this option\n"
            )
        )
        self.assertEqual(self._run("echo $?"), b"1\n")

    def test_reboot_and_env_accepted(self) -> None:
        self._run('printf "SHELL=/bin/sh\\n@reboot /tmp/run.sh\\n" > /tmp/my.cron')
        out = self._run("crontab /tmp/my.cron")
        self.assertEqual(out, b"")
        self.assertEqual(self._run("echo $?"), b"0\n")
        self.assertEqual(
            self._run("crontab -l"),
            b"SHELL=/bin/sh\n@reboot /tmp/run.sh\n",
        )

    def test_etc_crontab_stock_content(self) -> None:
        out = self._run("cat /etc/crontab").decode()
        self.assertIn("# /etc/crontab: system-wide crontab\n", out)
        self.assertIn("SHELL=/bin/sh\n", out)
        self.assertIn("17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly\n", out)
        self.assertIn("25 6\t* * *\troot\ttest -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )\n", out)
        self.assertIn("47 6\t* * 7\troot\ttest -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.weekly )\n", out)
        self.assertIn("52 6\t1 * *\troot\ttest -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.monthly )\n", out)

    def test_cron_spool_permissions_and_group(self) -> None:
        out = self._run("ls -ld /var/spool/cron/crontabs").decode()
        self.assertIn("drwx-wx--T", out)
        self.assertIn("crontab", out)

        self.assertTrue(self.proto.fs.isfile("/usr/sbin/cron"))
        self.assertTrue(self.proto.fs.isfile("/usr/bin/crontab"))
        self.assertTrue(self.proto.fs.isfile("/etc/cron.hourly/.placeholder"))
        self.assertTrue(self.proto.fs.isfile("/etc/cron.weekly/.placeholder"))
        self.assertTrue(self.proto.fs.isfile("/etc/cron.monthly/.placeholder"))
