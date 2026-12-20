# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""Focused regression tests for du, ls -s, /swap.img, tar /dev/null, lscpu,
txtcmds fallback/CRLF normalization, and fast filesystem cloning."""

from __future__ import annotations

import os
import re
import struct
import tempfile
import unittest
import uuid
from pathlib import Path

from cowrie.commands.lscpu import format_lscpu_from_cpuinfo
from cowrie.shell import fs, procfs
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.configoverride import override_option
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "
SWAP_SIZE_64G = 68719476736


class _SessionTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def run_line(self, line: bytes) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line + b"\n")
        out: bytes = self.tr.value()
        if out.endswith(PROMPT):
            out = out[: -len(PROMPT)]
        return out

    def _add_swap_file(self, size: int = SWAP_SIZE_64G) -> None:
        self.proto.fs.mkfile("/swap.img", 0, 0, size, 33152)


class DuCommandTests(_SessionTestCase):
    def test_du_file_and_human_readable(self) -> None:
        self.proto.fs.mkdir("/tmp/dutest", 0, 0, 4096, 16877)
        self.proto.fs.mkfile("/tmp/dutest/empty", 0, 0, 0, 33188)
        self.proto.fs.mkfile("/tmp/dutest/small", 0, 0, 5, 33188)
        self.proto.fs.mkfile("/tmp/dutest/big", 0, 0, 5000, 33188)

        self.assertEqual(self.run_line(b"du /tmp/dutest/empty"), b"0\t/tmp/dutest/empty\n")
        self.assertEqual(self.run_line(b"du -h /tmp/dutest/empty"), b"0\t/tmp/dutest/empty\n")
        self.assertEqual(self.run_line(b"du /tmp/dutest/small"), b"4\t/tmp/dutest/small\n")
        self.assertEqual(self.run_line(b"du -h /tmp/dutest/small"), b"4.0K\t/tmp/dutest/small\n")
        self.assertEqual(self.run_line(b"du /tmp/dutest/big"), b"8\t/tmp/dutest/big\n")
        self.assertEqual(self.run_line(b"du -h /tmp/dutest/big"), b"8.0K\t/tmp/dutest/big\n")

    def test_du_swap_img_64g(self) -> None:
        self._add_swap_file()
        self.assertEqual(self.run_line(b"du -h /swap.img"), b"64G\t/swap.img\n")
        self.assertEqual(self.run_line(b"du /swap.img"), b"67108864\t/swap.img\n")

    def test_du_dir_summarize_and_total(self) -> None:
        self.proto.fs.mkdir("/tmp/dutest", 0, 0, 4096, 16877)
        self.proto.fs.mkdir("/tmp/dutest/sub", 0, 0, 4096, 16877)
        self.proto.fs.mkfile("/tmp/dutest/f1", 0, 0, 5, 33188)
        self.proto.fs.mkfile("/tmp/dutest/sub/f2", 0, 0, 5000, 33188)

        # dir(4) + f1(4) + sub(4) + f2(8) = 20K
        self.assertEqual(self.run_line(b"du -sh /tmp/dutest"), b"20K\t/tmp/dutest\n")
        self.assertEqual(
            self.run_line(b"du /tmp/dutest"),
            b"12\t/tmp/dutest/sub\n20\t/tmp/dutest\n",
        )
        self.assertEqual(
            self.run_line(b"du -c /tmp/dutest/f1 /tmp/dutest/sub/f2"),
            b"4\t/tmp/dutest/f1\n8\t/tmp/dutest/sub/f2\n12\ttotal\n",
        )
        self.assertEqual(
            self.run_line(b"du -ch /tmp/dutest/f1 /tmp/dutest/sub/f2"),
            b"4.0K\t/tmp/dutest/f1\n8.0K\t/tmp/dutest/sub/f2\n12K\ttotal\n",
        )

    def test_du_option_errors_match_gnu(self) -> None:
        self.proto.fs.mkfile("/tmp/f", 0, 0, 15000, 33188)
        try_help = b"Try 'du --help' for more information.\n"
        cases = {
            b"du --bogus /tmp/f": b"du: unrecognized option '--bogus'\n" + try_help,
            b"du -q /tmp/f": b"du: invalid option -- 'q'\n" + try_help,
            b"du -X": b"du: option requires an argument -- 'X'\n" + try_help,
            b"du --all=3 /tmp/f": b"du: option '--all' doesn't allow an argument\n"
            + try_help,
            b"du --s /tmp/f": b"du: option '--s' is ambiguous; possibilities:"
            b" '--si' '--separate-dirs' '--summarize'\n" + try_help,
            b"du -sa /tmp/f": b"du: cannot both summarize and show all entries\n"
            + try_help,
            b"du -B x /tmp/f": b"du: invalid -B argument 'x'\n",
            b"du --block-size=x /tmp/f": b"du: invalid --block-size argument 'x'\n",
        }
        for line, expected in cases.items():
            with self.subTest(line=line):
                self.assertEqual(self.run_line(line), expected)

    def test_du_block_size_units(self) -> None:
        # Outputs captured from GNU coreutils 8.32 for a 15000-byte file.
        self.proto.fs.mkfile("/tmp/f", 0, 0, 15000, 33188)
        cases = {
            b"-BM": b"1M",
            b"-BK": b"16K",
            b"-B1": b"16384",
            b"-BKB": b"17kB",
            b"--block-size=1M": b"1",
            b"-B 2": b"8192",
        }
        for opt, size in cases.items():
            with self.subTest(opt=opt):
                self.assertEqual(self.run_line(b"du " + opt + b" /tmp/f"), size + b"\t/tmp/f\n")


    def test_du_virtual_fs_zero_and_missing_error(self) -> None:
        self.assertEqual(self.run_line(b"du /proc/uptime"), b"0\t/proc/uptime\n")
        self.assertEqual(self.run_line(b"du -h /proc/uptime"), b"0\t/proc/uptime\n")
        self.assertEqual(
            self.run_line(b"du /nonexistent; echo $?"),
            b"du: cannot access '/nonexistent': No such file or directory\n1\n",
        )


class LsBlocksTests(_SessionTestCase):
    def test_ls_s_and_ls_ls_directory_and_file(self) -> None:
        self.proto.fs.mkdir("/tmp/lstest", 0, 0, 4096, 16877)
        self.proto.fs.mkdir("/tmp/lstest/sub", 0, 0, 4096, 16877)
        self.proto.fs.mkfile("/tmp/lstest/empty", 0, 0, 0, 33188)
        self.proto.fs.mkfile("/tmp/lstest/f1", 0, 0, 5, 33188)

        # total = 0 (empty) + 4 (f1) + 4 (sub) = 8
        out_s = self.run_line(b"ls -1s /tmp/lstest")
        self.assertEqual(out_s, b"total 8\n0 empty\n4 f1\n4 sub\n")

        out_sh = self.run_line(b"ls -1sh /tmp/lstest")
        self.assertEqual(out_sh, b"total 8.0K\n   0 empty\n4.0K f1\n4.0K sub\n")

        out_ls = self.run_line(b"ls -ls /tmp/lstest").decode()
        lines = out_ls.splitlines()
        self.assertEqual(lines[0], "total 8")
        self.assertTrue(lines[1].startswith("0 -"))
        self.assertTrue(lines[2].startswith("4 -"))
        self.assertTrue(lines[3].startswith("4 d"))

        # Single file has no "total" header
        self.assertEqual(self.run_line(b"ls -s /tmp/lstest/f1"), b"4 /tmp/lstest/f1\n")
        self.assertEqual(self.run_line(b"ls -s /proc/uptime"), b"0 /proc/uptime\n")

        self._add_swap_file()
        self.assertEqual(self.run_line(b"ls -s /swap.img"), b"67108864 /swap.img\n")
        self.assertEqual(self.run_line(b"ls -sh /swap.img"), b"64G /swap.img\n")
        long_h = self.run_line(b"ls -lsh /swap.img")
        self.assertTrue(long_h.startswith(b"64G -rw"), long_h)
        self.assertIn(b" 64G ", long_h)
        self.assertNotIn(b"64.0G", long_h)


class SwapImgTests(_SessionTestCase):
    def test_file_and_header_for_swap_img(self) -> None:
        self._add_swap_file()
        raw = self.proto.fs.file_contents("/swap.img")
        # Capped at 64 KiB, never allocates 64 GiB
        self.assertEqual(len(raw), procfs.SWAP_READ_CAP)

        # Verify binary swapspace v1 header
        version, last_page, nr_bad = struct.unpack_from("<III", raw, 1024)
        self.assertEqual(version, 1)
        self.assertEqual(last_page, (SWAP_SIZE_64G // 4096) - 1)
        self.assertEqual(nr_bad, 0)
        self.assertEqual(raw[4086:4096], b"SWAPSPACE2")

        expected_uuid = uuid.UUID(bytes=raw[1036:1052])
        # Stable across reads for the same host
        raw2 = self.proto.fs.file_contents("/swap.img")
        self.assertEqual(raw[:4096], raw2[:4096])
        # Different host gets a different UUID
        other = procfs.build_swap_header(SWAP_SIZE_64G, "other-host")
        self.assertNotEqual(other[1036:1052], raw[1036:1052])

        # file /swap.img matches jammy's exact output format
        out = self.run_line(b"file /swap.img").decode()
        self.assertEqual(
            out,
            f"/swap.img: Linux swap file, 4k page size, little endian, "
            f"version 1, size 16777215 pages, 0 bad pages, no label, "
            f"UUID={expected_uuid}\n",
        )


class SwapMeminfoTests(_SessionTestCase):
    def test_swapon_swapoff_drive_meminfo_even_when_honeyfs_backed(self) -> None:
        # On the sensors /proc/meminfo is backed by honeyfs (A_REALFILE), which
        # used to hide the swap totals swapoff wrote into the node.
        original = self.proto.fs.file_contents("/proc/meminfo")
        with tempfile.TemporaryDirectory() as tmp:
            backing = Path(tmp) / "meminfo"
            backing.write_bytes(original)
            node = self.proto.fs._cow_path("/proc/meminfo")
            assert node is not None
            node[fs.A_REALFILE] = str(backing)
            self._add_swap_file()

            self.run_line(b"swapon /swap.img")
            meminfo = self.proto.fs.file_contents("/proc/meminfo")
            self.assertIn(b"\nSwapTotal:      67108864 kB\n", meminfo)

            self.run_line(b"swapoff -a")
            meminfo = self.proto.fs.file_contents("/proc/meminfo")
            self.assertIn(b"\nSwapTotal:             0 kB\n", meminfo)
            self.assertIn(b"\nSwapFree:              0 kB\n", meminfo)
            swap_row = next(
                row for row in self.run_line(b"free").splitlines() if row.startswith(b"Swap:")
            )
            self.assertEqual(swap_row.split(), [b"Swap:", b"0", b"0", b"0"])


class TarDevNullTests(_SessionTestCase):
    def test_tar_xf_and_tf_dev_null(self) -> None:
        expected = (
            b"tar: This does not look like a tar archive\n"
            b"tar: Exiting with failure status due to previous errors\n"
            b"2\n"
        )
        self.assertEqual(self.run_line(b"tar -xf /dev/null; echo $?"), expected)
        self.assertEqual(self.run_line(b"tar -tf /dev/null; echo $?"), expected)

    def test_tar_xzf_dev_null(self) -> None:
        expected = (
            b"\ngzip: stdin: unexpected end of file\n"
            b"tar: Child returned status 1\n"
            b"tar: Error is not recoverable: exiting now\n"
            b"2\n"
        )
        self.assertEqual(self.run_line(b"tar -xzf /dev/null; echo $?"), expected)


class LscpuProductionAgreementTests(unittest.TestCase):
    def test_lscpu_agrees_with_production_h100_cpuinfo(self) -> None:
        cpuinfo_path = Path("honeyfs/proc/cpuinfo")
        if not cpuinfo_path.is_file():
            self.skipTest("honeyfs/proc/cpuinfo not present")
        raw = cpuinfo_path.read_bytes()
        text = format_lscpu_from_cpuinfo(raw)
        fields = {}
        for line in text.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                fields[k.strip()] = v.strip()
        first = raw.decode().replace("\r\n", "\n").split("\n\n")[0]
        ci = {}
        for line in first.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                ci[k.strip()] = v.strip()
        n_procs = len(re.findall(r"^processor\s*:", raw.decode(), re.M))
        self.assertEqual(fields["Model name"], ci["model name"])
        self.assertEqual(fields["Vendor ID"], ci["vendor_id"])
        self.assertEqual(fields["CPU family"], ci["cpu family"])
        self.assertEqual(fields["Model"], ci["model"])
        self.assertEqual(fields["Stepping"], ci["stepping"])
        self.assertEqual(fields["BogoMIPS"], ci["bogomips"])
        self.assertEqual(fields["Flags"], ci["flags"])
        self.assertEqual(fields["Address sizes"], ci["address sizes"])
        self.assertEqual(int(fields["CPU(s)"]), n_procs)
        self.assertEqual(fields["Socket(s)"], "2")
        self.assertEqual(fields["Core(s) per socket"], "56")
        self.assertEqual(fields["Thread(s) per core"], "2")


    def test_cache_sizes_round_like_util_linux(self) -> None:
        from cowrie.commands.lscpu import _format_cache_size

        self.assertEqual(_format_cache_size(48 * 112, 112), "5.3 MiB (112 instances)")
        self.assertEqual(_format_cache_size(2048 * 112, 112), "224 MiB (112 instances)")
        self.assertEqual(_format_cache_size(1075, 1), "1 MiB (1 instance)")
        self.assertEqual(_format_cache_size(512, 1), "512 KiB (1 instance)")


class TxtcmdsFallbackAndCrlfTests(_SessionTestCase):
    def test_crlf_is_stripped_from_txtcmd_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bin" / "df"
            p.parent.mkdir(parents=True)
            p.write_bytes(b"line1\r\nline2\r\n")
            override_option(self, "honeypot", "txtcmds_path", tmp)
            self.assertEqual(self.run_line(b"df"), b"line1\nline2\n")

    def test_missing_operator_txtcmd_falls_back_without_crlf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            override_option(self, "honeypot", "txtcmds_path", tmp)
            out = self.run_line(b"df")
            self.assertIn(b"Filesystem", out)
            self.assertNotIn(b"\r", out)


class FastCloneTests(unittest.TestCase):
    def test_clone_isolates_tree_and_preserves_file_attrs(self) -> None:
        override_option(self, "honeypot", "contents_path", "")
        hfs = fs.HoneyPotFilesystem("linux-x64-lsb", "/root")
        base_root = hfs.fs
        self.assertFalse(hfs._private_fs)

        # Simulate pre-existing file_attrs before private copy
        target = hfs.getfile("/etc/passwd")
        assert target is not None
        hfs.file_attrs[id(target)] = (target, {"e", "i"})

        hfs._ensure_private_fs()
        self.assertTrue(hfs._private_fs)
        self.assertIsNot(hfs.fs, base_root)

        cloned_target = hfs.getfile("/etc/passwd")
        assert cloned_target is not None
        self.assertIsNot(cloned_target, target)
        self.assertTrue(hfs.is_immutable("/etc/passwd"))

        # Mutating the private copy leaves the shared base tree untouched
        hfs.mkfile("/tmp/only_in_private", 0, 0, 10, 33188)
        tmp_base = next(c for c in base_root[fs.A_CONTENTS] if c[fs.A_NAME] == "tmp")
        self.assertNotIn(
            "only_in_private", [c[fs.A_NAME] for c in tmp_base[fs.A_CONTENTS]]
        )


if __name__ == "__main__":
    unittest.main()
