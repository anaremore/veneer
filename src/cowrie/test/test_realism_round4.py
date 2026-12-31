# SPDX-FileCopyrightText: 2026 Cowrie H100 Classroom Honeypot
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Focused tests for cut, ls/find timestamps, getent, pidof, swap,
# ABOUTME: and OperationNotPermitted handling across commands.

from __future__ import annotations

import os
import pickle
import stat
import tarfile
import tempfile
import time
import unittest
import zipfile

from cowrie.core.artifact import Artifact
from cowrie.shell import fs, pwd as pwdmod
from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "


class _ShellBase(unittest.TestCase):
    def setUp(self) -> None:
        self.server = FakeServer()
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(self.server))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def run_cmd(self, cmd: str) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(cmd.encode("utf-8") + b"\n")
        out = self.tr.value()
        idx = out.rfind(b"root@unitTest:")
        if idx != -1 and out.endswith((b"# ", b"$ ")):
            return out[:idx]
        return out


class CutCoreutils832Tests(_ShellBase):
    """GNU coreutils 8.32 cut parity tests (verified against Ubuntu 22.04 WSL)."""

    def test_cut_chars_and_bytes_ranges(self) -> None:
        self.assertEqual(self.run_cmd("echo abcdef | cut -c1-3"), b"abc\n")
        self.assertEqual(self.run_cmd("echo abcdef | cut -b2,4-5"), b"bde\n")
        self.assertEqual(self.run_cmd("echo abcdef | cut -c-2"), b"ab\n")
        self.assertEqual(self.run_cmd("echo abcdef | cut -c4-"), b"def\n")
        self.assertEqual(self.run_cmd("echo abcdef | cut -c3,1,2-4"), b"abcd\n")
        self.assertEqual(self.run_cmd("echo abcdef | cut -c10-20"), b"\n")
        self.assertEqual(self.run_cmd("echo abcdef | cut -b1-2 -n"), b"ab\n")

    def test_cut_multibyte_c_matches_b(self) -> None:
        # In GNU coreutils 8.32, -c is byte-oriented like -b.
        # UTF-8 U+00E9 is 2 bytes (\xc3\xa9), so -c1-3 on "\xc3\xa9bc" yields "\xc3\xa9b".
        self.proto.fs.mkfile("/tmp/mb", 0, 0, 5, stat.S_IFREG | 0o644)
        node = self.proto.fs.getfile("/tmp/mb")
        node[fs.A_CONTENTS] = b"\xc3\xa9bc\n"
        self.assertEqual(self.run_cmd("cut -c1-3 /tmp/mb"), b"\xc3\xa9b\n")
        self.assertEqual(self.run_cmd("cut -b1-3 /tmp/mb"), b"\xc3\xa9b\n")

    def test_cut_complement_and_output_delimiter(self) -> None:
        self.assertEqual(
            self.run_cmd("echo abcdef | cut -c2-3 --complement"), b"adef\n"
        )
        self.assertEqual(
            self.run_cmd("echo abcdef | cut -c2-3 --complement --output-delimiter=:"),
            b"a:def\n",
        )
        self.assertEqual(
            self.run_cmd("echo abcdef | cut -c1-2,4-5 --output-delimiter=:"),
            b"ab:de\n",
        )
        self.assertEqual(
            self.run_cmd("echo abcdef | cut -c1-2,3-4 --output-delimiter=:"),
            b"ab:cd\n",
        )
        self.assertEqual(
            self.run_cmd("echo abcdef | cut -c1-3,2-4 --output-delimiter=:"),
            b"abcd\n",
        )
        self.assertEqual(
            self.run_cmd("echo a:b:c | cut -f2 -d: --complement"), b"a:c\n"
        )
        self.assertEqual(
            self.run_cmd("echo a:b:c | cut -f1,3 -d: --output-delimiter=--"),
            b"a--c\n",
        )

    def test_cut_zero_terminated(self) -> None:
        self.proto.fs.mkfile("/tmp/zf", 0, 0, 10, stat.S_IFREG | 0o644)
        node = self.proto.fs.getfile("/tmp/zf")
        node[fs.A_CONTENTS] = b"abcd\x00efgh\x00"
        self.assertEqual(self.run_cmd("cut -z -c1-2 /tmp/zf"), b"ab\x00ef\x00")

    def test_cut_errors_and_exit_codes(self) -> None:
        cases = [
            (
                "cut",
                b"cut: you must specify a list of bytes, characters, or fields\n"
                b"Try 'cut --help' for more information.\n",
            ),
            (
                "cut -b1 -c1",
                b"cut: only one type of list may be specified\n"
                b"Try 'cut --help' for more information.\n",
            ),
            (
                "cut -b0",
                b"cut: byte/character positions are numbered from 1\n"
                b"Try 'cut --help' for more information.\n",
            ),
            (
                "cut -f0",
                b"cut: fields are numbered from 1\n"
                b"Try 'cut --help' for more information.\n",
            ),
            (
                "cut -b-",
                b"cut: invalid range with no endpoint: -\n"
                b"Try 'cut --help' for more information.\n",
            ),
            (
                "cut -b3-1",
                b"cut: invalid decreasing range\n"
                b"Try 'cut --help' for more information.\n",
            ),
            (
                "cut -b abc",
                "cut: invalid byte/character position \u2018abc\u2019\n"
                "Try 'cut --help' for more information.\n".encode("utf-8"),
            ),
            (
                "cut -f abc",
                "cut: invalid field value \u2018abc\u2019\n"
                "Try 'cut --help' for more information.\n".encode("utf-8"),
            ),
            (
                "cut -b 1-2-3",
                b"cut: invalid byte or character range\n"
                b"Try 'cut --help' for more information.\n",
            ),
            (
                "cut -f 1-2-3",
                b"cut: invalid field range\n"
                b"Try 'cut --help' for more information.\n",
            ),
            (
                "cut -d ab -f1",
                b"cut: the delimiter must be a single character\n"
                b"Try 'cut --help' for more information.\n",
            ),
            (
                "cut -d : -b1",
                b"cut: an input delimiter may be specified only when operating on fields\n"
                b"Try 'cut --help' for more information.\n",
            ),
            (
                "cut -s -c1",
                b"cut: suppressing non-delimited lines makes sense\n"
                b"\tonly when operating on fields\n"
                b"Try 'cut --help' for more information.\n",
            ),
        ]
        for cmd, expected in cases:
            with self.subTest(cmd=cmd):
                out = self.run_cmd(f"{cmd}; echo rc=$?")
                self.assertEqual(out, expected + b"rc=1\n")


class LsAndFindTimestampsTests(_ShellBase):
    """GNU coreutils 8.32 ls timestamp styles, sorting, and find -ls."""

    def _make_file(self, path: str, ctime: float) -> None:
        self.proto.fs.mkfile(path, 0, 0, 0, stat.S_IFREG | 0o644)
        node = self.proto.fs.getfile(path)
        node[fs.A_CTIME] = ctime

    def test_ls_default_locale_recent_old_future(self) -> None:
        now = time.time()
        self.proto.fs.mkdir("/tmp/ts", 0, 0, 4096, stat.S_IFDIR | 0o755)
        self._make_file("/tmp/ts/old", 1578193445.0)  # 2020-01-05 03:04:05 UTC
        self._make_file("/tmp/ts/future", now + 86400 * 30)
        self._make_file("/tmp/ts/recent", now - 3600)

        out = self.run_cmd("ls -l /tmp/ts").decode("utf-8")
        self.assertIn(" Jan  5  2020 old\n", out)
        self.assertRegex(out, r" [A-Z][a-z]{2} [ \d]\d  \d{4} future\n")
        self.assertRegex(out, r" [A-Z][a-z]{2} [ \d]\d \d\d:\d\d recent\n")

    def test_ls_time_styles_and_full_time(self) -> None:
        self._make_file("/tmp/ts_one", 1578193445.0)  # 2020-01-05 03:04:05 UTC
        self.assertIn(
            b" 2020-01-05 03:04:05.000000000 +0000 /tmp/ts_one\n",
            self.run_cmd("ls --full-time /tmp/ts_one"),
        )
        self.assertIn(
            b" 2020-01-05 03:04:05.000000000 +0000 /tmp/ts_one\n",
            self.run_cmd("ls -l --time-style=full-iso /tmp/ts_one"),
        )
        self.assertIn(
            b" 2020-01-05 03:04 /tmp/ts_one\n",
            self.run_cmd("ls -l --time-style=long-iso /tmp/ts_one"),
        )
        self.assertIn(
            b" 2020-01-05  /tmp/ts_one\n",
            self.run_cmd("ls -l --time-style=iso /tmp/ts_one"),
        )
        self.assertIn(
            b" 2020/01/05 /tmp/ts_one\n",
            self.run_cmd("ls -l --time-style=+%Y/%m/%d /tmp/ts_one"),
        )
        bad = self.run_cmd("ls -l --time-style=bogus /tmp/ts_one; echo rc=$?")
        self.assertIn(
            "ls: invalid argument \u2018bogus\u2019 for \u2018time style\u2019\n".encode("utf-8"),
            bad,
        )
        self.assertTrue(bad.endswith(b"rc=2\n"))

    def test_ls_time_sorting(self) -> None:
        self.proto.fs.mkdir("/tmp/sortd", 0, 0, 4096, stat.S_IFDIR | 0o755)
        self._make_file("/tmp/sortd/a_old", 1000.0)
        self._make_file("/tmp/sortd/b_new", 3000.0)
        self._make_file("/tmp/sortd/c_mid", 2000.0)
        self.assertEqual(
            self.run_cmd("ls -1 -t /tmp/sortd"), b"b_new\nc_mid\na_old\n"
        )
        self.assertEqual(
            self.run_cmd("ls -1 -tr /tmp/sortd"), b"a_old\nc_mid\nb_new\n"
        )
        self.assertEqual(
            self.run_cmd("ls -1 -u /tmp/sortd"), b"b_new\nc_mid\na_old\n"
        )
        self.assertEqual(
            self.run_cmd("ls -1 -c /tmp/sortd"), b"b_new\nc_mid\na_old\n"
        )

    def test_find_ls_uses_six_month_rule(self) -> None:
        self._make_file("/tmp/old_find", 1578193445.0)
        out = self.run_cmd("find /tmp/old_find -ls").decode("utf-8")
        self.assertIn(" Jan  5  2020 /tmp/old_find\n", out)

    def test_find_ls_block_counts_follow_ext4(self) -> None:
        # GNU find -ls prints st_blocks/2: whole 4K blocks on ext4.
        out = self.run_cmd("find /etc/hostname /etc -maxdepth 0 -ls").decode("utf-8")
        lines = out.splitlines()
        self.assertEqual(lines[0].split()[1], "4")
        self.assertEqual(lines[1].split()[1], "4")
        out = self.run_cmd("find /proc/cpuinfo -ls").decode("utf-8")
        self.assertEqual(out.split()[1], "0")


class GetentAndPidofTests(_ShellBase):
    """Tests for real getent and pidof commands + stock_usage parity."""

    def test_getent_passwd_group_shadow(self) -> None:
        out = self.run_cmd("getent passwd root")
        self.assertTrue(out.startswith(b"root:x:0:0:"))
        self.assertEqual(self.run_cmd("getent passwd 0"), out)
        self.assertEqual(
            self.run_cmd("getent passwd nosuchuser_xyz; echo rc=$?"), b"rc=2\n"
        )
        self.assertTrue(self.run_cmd("getent group 0").startswith(b"root:x:0:"))

        # Unknown database -> exit 1 + exact glibc message
        unk = self.run_cmd("getent bogusdb; echo rc=$?")
        self.assertIn(b"Unknown database: bogusdb\n", unk)
        self.assertIn(b"Try `getent --help' or `getent --usage' for more information.\n", unk)
        self.assertTrue(unk.endswith(b"rc=1\n"))

        # Ethers enumeration -> exit 3
        eth = self.run_cmd("getent ethers; echo rc=$?")
        self.assertEqual(eth, b"Enumeration not supported on ethers\nrc=3\n")

        # Shadow as non-root: empty exit 0 for enum, empty exit 2 for key
        self.proto.cmdstack[-1].user["uid"] = 1000
        self.assertEqual(self.run_cmd("getent shadow; echo rc=$?"), b"rc=0\n")
        self.assertEqual(self.run_cmd("getent shadow root; echo rc=$?"), b"rc=2\n")

    def test_getent_hosts_services_protocols_no_dns(self) -> None:
        self.proto.fs.mkfile("/etc/hosts", 0, 0, 0, stat.S_IFREG | 0o644)
        self.proto.fs.getfile("/etc/hosts")[fs.A_CONTENTS] = (
            b"127.0.0.1 localhost\n10.24.0.10 node01.internal node01\n"
        )
        self.assertEqual(
            self.run_cmd("getent hosts localhost"),
            b"127.0.0.1       localhost\n",
        )
        self.assertEqual(
            self.run_cmd("getent ahostsv4 localhost"),
            b"127.0.0.1       STREAM localhost\n"
            b"127.0.0.1       DGRAM  \n"
            b"127.0.0.1       RAW    \n",
        )
        # Never does real DNS lookup:
        self.assertEqual(
            self.run_cmd("getent hosts example.com; echo rc=$?"), b"rc=2\n"
        )

        self.proto.fs.mkfile("/etc/services", 0, 0, 0, stat.S_IFREG | 0o644)
        self.proto.fs.getfile("/etc/services")[fs.A_CONTENTS] = b"ssh 22/tcp\n"
        self.assertEqual(
            self.run_cmd("getent services ssh"), b"ssh                   22/tcp\n"
        )
        self.assertEqual(
            self.run_cmd("getent services 22/tcp"), b"ssh                   22/tcp\n"
        )

        self.proto.fs.mkfile("/etc/protocols", 0, 0, 0, stat.S_IFREG | 0o644)
        self.proto.fs.getfile("/etc/protocols")[fs.A_CONTENTS] = b"tcp 6 TCP\n"
        self.assertEqual(
            self.run_cmd("getent protocols 6"), b"tcp                   6 TCP\n"
        )

    def test_getent_and_pidof_stock_usage_parity(self) -> None:
        self.assertIn(b"Usage: getent", self.run_cmd("getent --help"))
        self.assertIn(b"2.35-0ubuntu3.8", self.run_cmd("getent --version"))
        self.assertIn(b"pidof usage:", self.run_cmd("pidof -h"))
        self.assertEqual(self.run_cmd("pidof --help; echo rc=$?"), b"rc=1\n")
        self.assertEqual(self.run_cmd("pidof; echo rc=$?"), b"rc=1\n")

    def test_pidof_order_and_options(self) -> None:
        # Inject two synthetic jobs with known PIDs
        self.server.simulated_gpu_jobs = [
            {"pid": 5001, "ppid": 1, "user": "root", "cmd": "/usr/bin/sleep 99", "comm": "sleep", "started": time.time(), "tty": "?"},
            {"pid": 5002, "ppid": 1, "user": "root", "cmd": "/usr/bin/sleep 99", "comm": "sleep", "started": time.time(), "tty": "?"},
            {"pid": 5003, "ppid": 1, "user": "root", "cmd": "/usr/bin/python3 /opt/worker.py", "comm": "worker.py", "started": time.time(), "tty": "?"},
        ]
        # Descending PID order
        self.assertEqual(self.run_cmd("pidof sleep"), b"5002 5001\n")
        self.assertEqual(self.run_cmd("pidof -s sleep"), b"5002\n")
        self.assertEqual(self.run_cmd("pidof -q sleep; echo rc=$?"), b"rc=0\n")
        self.assertEqual(self.run_cmd("pidof -o 5002 sleep"), b"5001\n")
        self.assertEqual(self.run_cmd("pidof nosuchproc_xyz; echo rc=$?"), b"rc=1\n")
        # -x matches scripts; without -x only interpreter matches
        self.assertEqual(self.run_cmd("pidof worker.py; echo rc=$?"), b"rc=1\n")
        self.assertEqual(self.run_cmd("pidof -x worker.py"), b"5003\n")
        self.assertEqual(self.run_cmd("pidof python3"), b"5003\n")
        # -o %PPID omits the shell PID
        shell_pid = self.proto.cmdstack[-1].pid
        out_all = self.run_cmd("pidof bash").decode().split()
        out_omit = self.run_cmd("pidof -o %PPID bash").decode().split()
        self.assertIn(str(shell_pid), out_all)
        self.assertNotIn(str(shell_pid), out_omit)
        # -w includes kernel threads
        self.assertEqual(self.run_cmd("pidof kswapd0; echo rc=$?"), b"rc=1\n")
        self.assertRegex(self.run_cmd("pidof -w kswapd0"), rb"^\d+\n$")


class SwapConsistencyTests(unittest.TestCase):
    """Verify swap consistency across etc/fs.pickle, free, swapon, and swapoff."""

    def setUp(self) -> None:
        self.server = FakeServer()
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(self.server))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        with open("etc/fs.pickle", "rb") as f:
            self.proto.fs.fs = pickle.load(f)
            self.proto.fs._private_fs = True
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def run_cmd(self, cmd: str) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(cmd.encode("utf-8") + b"\n")
        out = self.tr.value()
        idx = out.rfind(b"root@unitTest:")
        if idx != -1 and out.endswith((b"# ", b"$ ")):
            return out[:idx]
        return out

    def test_swap_files_and_commands_agree(self) -> None:
        node = self.proto.fs.getfile("/swap.img")
        self.assertIsNotNone(node)
        self.assertEqual(node[fs.A_SIZE], 67108864 * 1024)
        self.assertEqual(stat.S_IMODE(node[fs.A_MODE]), 0o600)
        self.assertEqual(node[fs.A_UID], 0)

        self.assertIn(b"/swap.img", self.proto.fs.file_contents("/etc/fstab"))
        swaps = self.run_cmd("cat /proc/swaps")
        self.assertEqual(
            swaps,
            b"Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"
            b"/swap.img                               file\t\t67108864\t0\t\t-2\n",
        )
        self.assertEqual(
            self.run_cmd("swapon"),
            b"NAME      TYPE SIZE USED PRIO\n/swap.img file  64G   0B   -2\n",
        )
        self.assertEqual(self.run_cmd("swapon --show"), self.run_cmd("swapon"))
        self.assertEqual(self.run_cmd("swapon -s"), swaps)
        self.assertIn(b"Swap:       67108864", self.run_cmd("free"))

        # swapoff and swapon toggle both /proc/swaps and /proc/meminfo (free)
        self.assertEqual(self.run_cmd("swapoff /swap.img; echo rc=$?"), b"rc=0\n")
        self.assertEqual(self.run_cmd("swapon"), b"")
        self.assertIn(b"Swap:              0", self.run_cmd("free"))
        self.assertEqual(self.run_cmd("swapon /swap.img; echo rc=$?"), b"rc=0\n")
        self.assertIn(b"/swap.img file  64G   0B   -2\n", self.run_cmd("swapon"))
        self.assertIn(b"Swap:       67108864", self.run_cmd("free"))

    def test_swap_errors_and_stock_usage(self) -> None:
        self.assertIn(b"util-linux 2.37.2", self.run_cmd("swapon --version"))
        self.assertEqual(
            self.run_cmd("swapon /nonexistent_swap; echo rc=$?"),
            b"swapon: cannot open /nonexistent_swap: No such file or directory\nrc=255\n",
        )
        self.proto.cmdstack[-1].user["uid"] = 1000
        self.assertEqual(
            self.run_cmd("swapoff /swap.img; echo rc=$?"),
            b"swapoff: Not superuser.\nrc=16\n",
        )


class ChattrOperationNotPermittedTests(_ShellBase):
    """Verify chattr +i/+a targets produce real tool errors and never tracebacks."""

    def _make_immutable_file(self, path: str, content: bytes = b"orig\n") -> None:
        self.proto.fs.mkfile(path, 0, 0, len(content), stat.S_IFREG | 0o644)
        self.proto.fs.getfile(path)[fs.A_CONTENTS] = content
        self.proto.fs.set_attrs(path, add={"i"})

    def _make_immutable_dir(self, path: str) -> None:
        self.proto.fs.mkdir(path, 0, 0, 4096, stat.S_IFDIR | 0o755)
        self.proto.fs.set_attrs(path, add={"i"})

    def test_dd_immutable_target(self) -> None:
        self._make_immutable_file("/tmp/imm_dd")
        out = self.run_cmd("echo hi | dd of=/tmp/imm_dd; echo rc=$?")
        self.assertEqual(
            out,
            b"dd: failed to open '/tmp/imm_dd': Operation not permitted\nrc=1\n",
        )

    def test_mktemp_immutable_dir(self) -> None:
        self._make_immutable_dir("/tmp/imm_dir")
        out = self.run_cmd("mktemp /tmp/imm_dir/tmp.XXXXXX; echo rc=$?")
        self.assertEqual(
            out,
            "mktemp: failed to create file via template "
            "\u2018/tmp/imm_dir/tmp.XXXXXX\u2019: Operation not permitted\nrc=1\n".encode("utf-8"),
        )

    def test_crontab_immutable_spool(self) -> None:
        self.proto.fs.mkdir("/var/spool/cron", 0, 0, 4096, stat.S_IFDIR | 0o755)
        self.proto.fs.mkdir("/var/spool/cron/crontabs", 0, 0, 4096, stat.S_IFDIR | 0o1730)
        self._make_immutable_file("/var/spool/cron/crontabs/root", b"* * * * * /bin/true\n")
        out = self.run_cmd("crontab -r; echo rc=$?")
        self.assertEqual(out, b"crontabs/root: Operation not permitted\nrc=1\n")
        out2 = self.run_cmd("echo '* * * * * /bin/ls' | crontab -; echo rc=$?")
        self.assertEqual(out2, b"crontabs/root: Operation not permitted\nrc=1\n")

    def test_tar_and_unzip_immutable_target(self) -> None:
        self._make_immutable_file("/tmp/imm_arc")
        with tempfile.TemporaryDirectory() as td:
            sample = os.path.join(td, "imm_arc")
            with open(sample, "wb") as f:
                f.write(b"payload")
            tpath = os.path.join(td, "a.tar")
            with tarfile.open(tpath, "w") as tf:
                tf.add(sample, arcname="imm_arc")
            zpath = os.path.join(td, "a.zip")
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.write(sample, arcname="imm_arc")

            self.proto.fs.mkfile("/tmp/a.tar", 0, 0, os.path.getsize(tpath), stat.S_IFREG | 0o644)
            self.proto.fs.update_realfile(self.proto.fs.getfile("/tmp/a.tar"), tpath)
            self.proto.fs.mkfile("/tmp/a.zip", 0, 0, os.path.getsize(zpath), stat.S_IFREG | 0o644)
            self.proto.fs.update_realfile(self.proto.fs.getfile("/tmp/a.zip"), zpath)

            tout = self.run_cmd("cd /tmp && tar -xf a.tar; echo rc=$?")
            self.assertIn(b"tar: imm_arc: Cannot open: Operation not permitted\n", tout)
            self.assertIn(b"tar: Exiting with failure status due to previous errors\n", tout)
            self.assertTrue(tout.endswith(b"rc=2\n"))

            zout = self.run_cmd("cd /tmp && unzip a.zip; echo rc=$?")
            self.assertIn(b"error:  cannot delete old imm_arc\n", zout)
            self.assertIn(b"Operation not permitted\n", zout)
            self.assertTrue(zout.endswith(b"rc=50\n"))

    def test_git_gcc_gzip_immutable_targets(self) -> None:
        self._make_immutable_dir("/tmp/imm_git")
        gout = self.run_cmd("cd /tmp/imm_git && git init; echo rc=$?")
        self.assertIn(b"fatal: cannot mkdir /tmp/imm_git/.git: Operation not permitted\n", gout)
        self.assertTrue(gout.endswith(b"rc=128\n"))

        self._make_immutable_file("/tmp/imm_bin")
        from cowrie.commands.gcc import Command_gcc

        self.tr.clear()
        gcmd = Command_gcc(self.proto)
        gcmd.generate_file("/tmp/imm_bin")
        ccout = self.tr.value()
        self.assertIn(
            b"/usr/bin/ld: cannot open output file /tmp/imm_bin: Operation not permitted\n",
            ccout,
        )
        self.assertIn(b"collect2: error: ld returned 1 exit status\n", ccout)
        self.assertEqual(gcmd.exit_code, 1)

        self.proto.fs.mkfile("/tmp/plain", 0, 0, 5, stat.S_IFREG | 0o644)
        self.proto.fs.getfile("/tmp/plain")[fs.A_CONTENTS] = b"hello"
        self._make_immutable_file("/tmp/plain.gz")
        # -f: without it gzip stops at "already exists; not overwritten".
        gzout = self.run_cmd("gzip -f /tmp/plain; echo rc=$?")
        self.assertEqual(gzout, b"gzip: /tmp/plain.gz: Operation not permitted\nrc=1\n")

    def test_pwd_install_session_user_survives_immutable_home(self) -> None:
        self.proto.fs.set_attrs("/home", add={"i"})
        pwdmod.install_session_user(
            self.proto.fs,
            {
                "pw_name": "newu",
                "pw_passwd": "x",
                "pw_uid": 1099,
                "pw_gid": 1099,
                "pw_gecos": "",
                "pw_dir": "/home/newu",
                "pw_shell": "/bin/bash",
            },
        )
        self.assertFalse(self.proto.fs.exists("/home/newu"))

    def test_wget_immutable_target_reports_eperm_and_captures_download(self) -> None:
        self._make_immutable_file("/tmp/imm_dl", b"keep")
        events: list[str] = []
        orig_dispatch = self.proto.events.dispatch

        def _cap(eventid: str, *args, **kwargs):
            events.append(eventid)
            return orig_dispatch(eventid, *args, **kwargs)

        self.proto.events.dispatch = _cap

        from cowrie.commands.wget import Command_wget

        self.run_cmd("true")  # ensure proto.pp is initialized
        cmd = Command_wget(self.proto)
        self.proto.cmdstack.append(cmd)
        cmd.url = b"http://example.invalid/payload"
        cmd.outfile = "/tmp/imm_dl"
        cmd.quiet = False
        cmd.currentlength = 7
        cmd.totallength = 7
        cmd.speed = 1000.0
        cmd.artifact = Artifact("wget-test")
        cmd.artifact.write(b"payload")
        cmd.collectioncomplete(None)

        self.assertIn("cowrie.session.file_download", events)
        self.assertEqual(cmd.exit_code, 1)
        self.assertEqual(self.proto.fs.file_contents("/tmp/imm_dl"), b"keep")

    def test_protocol_call_command_safety_net(self) -> None:
        class _RaisingCmd(HoneyPotCommand):
            def start(self) -> None:
                raise fs.OperationNotPermitted("/tmp/protected")

        self.proto.commands["raise_eperm"] = _RaisingCmd
        out = self.run_cmd("raise_eperm; echo rc=$?")
        self.assertEqual(out, b"rc=1\n")
        # Session stays healthy afterwards
        self.assertEqual(self.run_cmd("echo alive"), b"alive\n")


class SwapStateIsPerSessionTests(unittest.TestCase):
    """swapoff in one session must not leak into the shared base tree."""

    def test_swapoff_does_not_leak_into_other_sessions(self) -> None:
        with open("etc/fs.pickle", "rb") as f:
            shared = pickle.load(f)
        sessions = []
        for _ in range(2):
            server = FakeServer()
            server.fs.fs = shared
            server.fs._private_fs = False
            proto = HoneyPotInteractiveProtocol(FakeAvatar(server))
            tr = FakeTransport("", "31337")
            proto.makeConnection(tr)
            sessions.append((proto, tr))
        try:
            first, second = sessions
            first[0].lineReceived(b"swapoff /swap.img\n")
            second[1].clear()
            second[0].lineReceived(b"cat /proc/swaps; free -m | tail -1\n")
            out = second[1].value()
            self.assertIn(b"/swap.img ", out)
            self.assertIn(b"Swap:          65536", out)
        finally:
            for proto, _tr in sessions:
                proto.connectionLost()
