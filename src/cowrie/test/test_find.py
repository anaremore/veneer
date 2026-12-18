# ABOUTME: Tests for the find command (cowrie/commands/find.py).
# ABOUTME: Covers symlink handling, which must list links without following them.
# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause
from __future__ import annotations

import os
import tempfile
import unittest
from unittest import mock

from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "


class ShellFindCommandTests(unittest.TestCase):
    """Test for cowrie/commands/find.py."""

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def test_find_does_not_descend_into_symlinked_directory(self) -> None:
        # /bin links to usr/bin, so following it would also find /bin/dash
        self.proto.lineReceived(b"find / -maxdepth 3 -name dash\n")
        self.assertEqual(self.tr.value(), b"/usr/bin/dash\n" + PROMPT)

    def test_find_lists_broken_symlink(self) -> None:
        # /proc/1/root has an empty target, which the filesystem treats as broken
        self.proto.lineReceived(b"find /proc/1 -maxdepth 1 -name root\n")
        self.assertEqual(self.tr.value(), b"/proc/1/root\n" + PROMPT)

    def test_find_type_d_does_not_match_symlink_to_directory(self) -> None:
        # /bin is a link to usr/bin
        self.proto.lineReceived(b"find / -maxdepth 1 -type d -name bin\n")
        self.assertEqual(self.tr.value(), PROMPT)

    def test_find_type_f_does_not_match_symlink_to_file(self) -> None:
        # /proc/1/exe is a link to usr/bin/dash
        self.proto.lineReceived(b"find /proc/1 -maxdepth 1 -type f -name exe\n")
        self.assertEqual(self.tr.value(), PROMPT)

    def test_find_whole_filesystem_finishes(self) -> None:
        # following the relative links under /sys never finishes
        self.proto.lineReceived(b"find / -name compose.yaml\n")
        self.assertEqual(self.tr.value(), PROMPT)

    def test_find_resolves_paths_once_per_start_point(self) -> None:
        # find runs in the reactor thread, so a walk that looks up every
        # entry's path from / again stalls all sessions for over a second
        with mock.patch.object(
            self.proto.fs, "getfile", wraps=self.proto.fs.getfile
        ) as getfile:
            self.proto.lineReceived(b"find / -name compose.yaml\n")
        self.assertEqual(self.tr.value(), PROMPT)
        self.assertLess(getfile.call_count, 10)

    def test_find_follows_symlink_given_as_start_path(self) -> None:
        # /bin is a link to usr/bin
        self.proto.lineReceived(b"find /bin -maxdepth 1 -name dash\n")
        self.assertEqual(self.tr.value(), b"/bin/dash\n" + PROMPT)

    def test_find_multiple_start_paths(self) -> None:
        self.proto.lineReceived(b"find /etc/cron.d /etc/cron.daily -maxdepth 0\n")
        self.assertEqual(self.tr.value(), b"/etc/cron.d\n/etc/cron.daily\n" + PROMPT)
        self.tr.clear()
        self.proto.lineReceived(b"echo $?\n")
        self.assertEqual(self.tr.value(), b"0\n" + PROMPT)

    def test_find_missing_path_among_valid_ones(self) -> None:
        self.proto.lineReceived(b"find /etc/cron.d /no/such/path /etc/cron.daily -maxdepth 0\n")
        self.assertEqual(
            self.tr.value(),
            b"/etc/cron.d\nfind: '/no/such/path': No such file or directory\n/etc/cron.daily\n"
            + PROMPT,
        )
        self.tr.clear()
        self.proto.lineReceived(b"echo $?\n")
        self.assertEqual(self.tr.value(), b"1\n" + PROMPT)

    def test_find_unknown_predicate_and_paths_must_precede(self) -> None:
        self.proto.lineReceived(b"find / -foo\n")
        self.assertEqual(self.tr.value(), b"find: unknown predicate '-foo'\n" + PROMPT)
        self.tr.clear()
        self.proto.lineReceived(b"echo $?\n")
        self.assertEqual(self.tr.value(), b"1\n" + PROMPT)

        self.tr.clear()
        self.proto.lineReceived(b"find / -maxdepth 1 extra\n")
        self.assertEqual(
            self.tr.value(), b"find: paths must precede expression: 'extra'\n" + PROMPT
        )
        self.tr.clear()
        self.proto.lineReceived(b"echo $?\n")
        self.assertEqual(self.tr.value(), b"1\n" + PROMPT)

    def test_find_print0_mindepth_iname_and_type_l(self) -> None:
        self.proto.lineReceived(b"find / -mindepth 1 -maxdepth 1 -type l -iname BIN -print0\n")
        self.assertEqual(self.tr.value(), b"/bin\x00" + PROMPT)

    def test_find_default_dot_start_path(self) -> None:
        self.proto.lineReceived(b"mkdir -p /tmp/fdot && touch /tmp/fdot/a.txt\n")
        self.tr.clear()
        self.proto.lineReceived(b"cd /tmp/fdot && find -mindepth 1 -iname A.TXT\n")
        self.assertEqual(self.tr.value(), b"./a.txt\nroot@unitTest:/tmp/fdot# ")

    def test_find_boolean_grouping_perm_size_empty_and_path(self) -> None:
        self.proto.lineReceived(
            b"mkdir -p /tmp/fg/sub && echo hello > /tmp/fg/a.txt && "
            b"touch /tmp/fg/empty.txt && chmod 4755 /tmp/fg/a.txt\n"
        )
        self.tr.clear()
        self.proto.lineReceived(b"find /tmp/fg -perm -u=s\n")
        self.assertEqual(self.tr.value(), b"/tmp/fg/a.txt\n" + PROMPT)

        self.tr.clear()
        self.proto.lineReceived(b"find /tmp/fg -perm /6000\n")
        self.assertEqual(self.tr.value(), b"/tmp/fg/a.txt\n" + PROMPT)

        self.tr.clear()
        self.proto.lineReceived(
            b"find /tmp/fg \\( -name '*.txt' -a -empty \\) -o -name sub\n"
        )
        self.assertEqual(
            self.tr.value(), b"/tmp/fg/sub\n/tmp/fg/empty.txt\n" + PROMPT
        )

        self.tr.clear()
        self.proto.lineReceived(b"find /tmp/fg -type f -size +0c -size -10c\n")
        self.assertEqual(self.tr.value(), b"/tmp/fg/a.txt\n" + PROMPT)

        self.tr.clear()
        self.proto.lineReceived(b"find /tmp/fg -path '*/a.txt' ! -empty\n")
        self.assertEqual(self.tr.value(), b"/tmp/fg/a.txt\n" + PROMPT)

    def test_find_printf_prune_quit_and_global_warning(self) -> None:
        self.proto.lineReceived(
            b"mkdir -p /tmp/fp/skip && echo hi > /tmp/fp/keep.txt && touch /tmp/fp/skip/hidden.txt\n"
        )
        self.tr.clear()
        self.proto.lineReceived(
            b"find /tmp/fp -name skip -prune -o -type f -printf '%f:%s\\n'\n"
        )
        self.assertEqual(self.tr.value(), b"keep.txt:3\n" + PROMPT)

        self.tr.clear()
        self.proto.lineReceived(b"find /tmp/fp -name keep.txt -maxdepth 1\n")
        out = self.tr.value()
        self.assertIn(
            b"find: warning: you have specified the global option -maxdepth after the argument -name",
            out,
        )
        self.assertIn(b"/tmp/fp/keep.txt\n", out)

        self.tr.clear()
        self.proto.lineReceived(b"find /tmp/fp -name keep.txt -print -quit\n")
        self.assertEqual(self.tr.value(), b"/tmp/fp/keep.txt\n" + PROMPT)

    def test_find_exec_semicolon_plus_sh_and_ok(self) -> None:
        self.proto.lineReceived(
            b"mkdir -p /tmp/fe && echo 1 > /tmp/fe/a.txt && echo 2 > /tmp/fe/b.txt\n"
        )
        self.tr.clear()
        self.proto.lineReceived(
            b"find /tmp/fe -name a.txt -exec sh -c 'echo SH:$1' sh {} \\;\n"
        )
        self.assertEqual(self.tr.value(), b"SH:/tmp/fe/a.txt\n" + PROMPT)

        self.tr.clear()
        self.proto.lineReceived(b"find /tmp/fe -type f -exec echo {} +\n")
        self.assertEqual(
            self.tr.value(), b"/tmp/fe/a.txt /tmp/fe/b.txt\n" + PROMPT
        )

        # -ok denies without stdin 'y'
        self.tr.clear()
        self.proto.lineReceived(b"find /tmp/fe -name a.txt -ok echo NOPE {} \\;\n")
        self.assertEqual(self.tr.value(), PROMPT)

        # -exec ... + propagates failure as exit 1
        self.tr.clear()
        self.proto.lineReceived(b"find /tmp/fe -name a.txt -exec false {} +; echo $?\n")
        self.assertEqual(self.tr.value(), b"1\n" + PROMPT)

    def test_find_delete_respects_chattr(self) -> None:
        self.proto.lineReceived(
            b"mkdir -p /tmp/fd && touch /tmp/fd/ok.txt /tmp/fd/lock.txt && chattr +i /tmp/fd/lock.txt\n"
        )
        self.tr.clear()
        self.proto.lineReceived(b"find /tmp/fd -type f -delete; echo rc=$?\n")
        out = self.tr.value()
        self.assertIn(b"find: cannot delete '/tmp/fd/lock.txt': Operation not permitted\n", out)
        self.assertIn(b"rc=1\n", out)
        self.assertFalse(self.proto.fs.exists("/tmp/fd/ok.txt"))
        self.assertTrue(self.proto.fs.exists("/tmp/fd/lock.txt"))

    def test_find_exec_cap_stops_quietly(self) -> None:
        # The honeypot caps -exec invocations; hitting the cap must not print
        # anything a real find would not print.
        self.tr.clear()
        self.proto.lineReceived(b"find / -exec true {} \; ; echo rc=$?\n")
        self.assertEqual(self.tr.value(), b"rc=0\n" + PROMPT)
