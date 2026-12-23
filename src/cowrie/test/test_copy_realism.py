# SPDX-License-Identifier: BSD-3-Clause

"""Copies of binaries, cmp, dd and bash's dynamic variables, as probed by an
operator testing whether the host was a honeypot: byte copies that ran
silently, `cmp -l` reporting no differences between files with different
md5 sums, `dd skip=` rejected, copies keeping the source's date, and an
empty `$RANDOM`."""

from __future__ import annotations

import os
import re
import tempfile
import unittest

from cowrie.shell import fs
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"


class ShellCase(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        # Synthesized binaries need a real architecture.
        self.proto.fs.arch = "linux-x64-lsb"
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def run_line(self, line: str) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line.encode() + b"\n")
        return re.sub(rb"root@unitTest:[^#]*# $", b"", self.tr.value())


class ByteCopyTests(ShellCase):
    def test_same_file_through_merged_usr_hashes_the_same(self) -> None:
        out = self.run_line("md5sum /bin/uname /usr/bin/uname")
        sums = {line.split()[0] for line in out.splitlines()}
        self.assertEqual(len(sums), 1, out)

    def test_cp_copy_hashes_like_the_original(self) -> None:
        out = self.run_line("cp /bin/uname /tmp/ua; md5sum /bin/uname /tmp/ua")
        sums = {line.split()[0] for line in out.splitlines()}
        self.assertEqual(len(sums), 1, out)

    def test_cat_redirect_copy_runs_as_the_original(self) -> None:
        want = self.run_line("uname -a")
        self.assertTrue(want.startswith(b"Linux "), want)
        out = self.run_line("cat /bin/uname > /usr/bin/zz_un; chmod +x /usr/bin/zz_un; /usr/bin/zz_un -a")
        self.assertEqual(out, want)

    def test_full_dd_copy_runs_as_the_original(self) -> None:
        want = self.run_line("uname -s")
        out = self.run_line("dd if=/bin/uname of=/tmp/uc status=none; chmod +x /tmp/uc; /tmp/uc -s")
        self.assertEqual(out, want)

    def test_cp_restamps_unless_preserving(self) -> None:
        self.run_line("cp /bin/uname /tmp/new; cp -p /bin/uname /tmp/kept")
        orig = self.proto.fs.getfile("/bin/uname")[fs.A_CTIME]
        self.assertGreater(self.proto.fs.getfile("/tmp/new")[fs.A_CTIME], orig + 60)
        self.assertEqual(self.proto.fs.getfile("/tmp/kept")[fs.A_CTIME], orig)


class CmpTests(ShellCase):
    def setUp(self) -> None:
        super().setUp()
        self.run_line("printf 'abc\\ndef' > /tmp/a; printf 'abc\\nxeY' > /tmp/b; printf 'abc' > /tmp/c")

    def test_identical(self) -> None:
        self.assertEqual(self.run_line("cmp /tmp/a /tmp/a; echo rc=$?"), b"rc=0\n")

    def test_first_difference(self) -> None:
        self.assertEqual(
            self.run_line("cmp /tmp/a /tmp/b; echo rc=$?"),
            b"/tmp/a /tmp/b differ: byte 5, line 2\nrc=1\n",
        )

    def test_list_every_difference(self) -> None:
        self.assertEqual(
            self.run_line("cmp -l /tmp/a /tmp/b; echo rc=$?"),
            b"5 144 170\n7 146 131\nrc=1\n",
        )

    def test_list_counts_differences_in_binaries(self) -> None:
        # The operator's check: patch the ELF entry point, count cmp lines.
        self.run_line("cp /bin/uname /tmp/ub; printf 'XXXX' | dd of=/tmp/ub bs=1 seek=24 conv=notrunc status=none")
        out = self.run_line("cmp -l /bin/uname /tmp/ub | wc -l")
        self.assertNotEqual(out.strip(), b"0")

    def test_eof_and_silent(self) -> None:
        self.assertEqual(
            self.run_line("cmp /tmp/c /tmp/a; echo rc=$?"),
            b"cmp: EOF on /tmp/c after byte 3, line 1\nrc=1\n",
        )
        self.assertEqual(self.run_line("cmp -s /tmp/a /tmp/b; echo rc=$?"), b"rc=1\n")
        self.assertEqual(
            self.run_line("cmp /tmp/a /tmp/nope; echo rc=$?"),
            b"cmp: /tmp/nope: No such file or directory\nrc=2\n",
        )


class DdTests(ShellCase):
    def test_skip_seek_and_notrunc(self) -> None:
        self.run_line("printf '0123456789' > /tmp/src; printf 'abcdefghij' > /tmp/dst")
        out = self.run_line(
            "dd if=/tmp/src of=/tmp/dst bs=1 skip=2 seek=4 count=3 conv=notrunc 2>/dev/null; cat /tmp/dst"
        )
        self.assertEqual(out, b"abcd234hij")

    def test_seek_without_notrunc_truncates(self) -> None:
        self.run_line("printf 'abcdefghij' > /tmp/d2")
        out = self.run_line("printf 'XY' | dd of=/tmp/d2 bs=1 seek=3 status=none; cat /tmp/d2")
        self.assertEqual(out, b"abcXY")

    def test_unknown_operand_and_bad_number(self) -> None:
        self.assertEqual(
            self.run_line("dd bogus=1; echo rc=$?"), b"dd: unrecognized operand 'bogus=1'\nrc=1\n"
        )
        self.assertEqual(
            self.run_line("dd if=/dev/zero skip=abc; echo rc=$?"),
            b"dd: invalid number: 'abc'\nrc=1\n",
        )

    def test_huge_seek_is_refused(self) -> None:
        out = self.run_line("printf x | dd of=/tmp/big bs=1M seek=100000; echo rc=$?")
        self.assertIn(b"No space left on device", out)


class DynamicVariableTests(ShellCase):
    def test_random_changes_and_is_in_range(self) -> None:
        values = self.run_line("echo $RANDOM $RANDOM $RANDOM").split()
        self.assertEqual(len(values), 3)
        self.assertTrue(all(0 <= int(v) < 32768 for v in values))
        self.assertGreater(len(set(values)), 1)

    def test_random_names_distinct_files(self) -> None:
        out = self.run_line("cp /bin/uname /tmp/q_$RANDOM; ls /tmp | grep -c '^q_[0-9]'")
        self.assertEqual(out, b"1\n")

    def test_bash_variables(self) -> None:
        self.assertEqual(self.run_line("echo $BASH_VERSION"), b"5.1.16(1)-release\n")
        self.assertRegex(self.run_line("echo $SECONDS"), rb"^\d+\n$")
        # Assigning RANDOM seeds it in bash; it does not pin the value.
        values = set(self.run_line("RANDOM=7; echo $RANDOM $RANDOM $RANDOM $RANDOM").split())
        self.assertGreater(len(values), 1)

    def test_dash_has_none_of_them(self) -> None:
        self.assertEqual(self.run_line("sh -c 'echo [$RANDOM$BASH_VERSION]'"), b"[]\n")


if __name__ == "__main__":
    unittest.main()
