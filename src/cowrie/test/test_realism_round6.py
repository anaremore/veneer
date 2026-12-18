# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""Focused regression tests for round 6 realism fixes: /proc/$$, $PPID and ps
tree consistency, redirected /proc/self/* for external commands, NUMA
Mems_allowed consistency, wc -c on /swap.img, and the bash enable builtin."""

from __future__ import annotations

import os
import re
import unittest

from cowrie.shell import fs, procfs
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.configoverride import override_option
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "
SWAP_SIZE_64G = 68719476736

# Captured from Ubuntu 22.04 bash 5.1.16(1)-release (`enable`).
EXPECTED_BUILTINS_5_1 = [
    ".", ":", "[", "alias", "bg", "bind", "break", "builtin", "caller", "cd",
    "command", "compgen", "complete", "compopt", "continue", "declare", "dirs",
    "disown", "echo", "enable", "eval", "exec", "exit", "export", "false",
    "fc", "fg", "getopts", "hash", "help", "history", "jobs", "kill", "let",
    "local", "logout", "mapfile", "popd", "printf", "pushd", "pwd", "read",
    "readarray", "readonly", "return", "set", "shift", "shopt", "source",
    "suspend", "test", "times", "trap", "true", "type", "typeset", "ulimit",
    "umask", "unalias", "unset", "wait",
]  # fmt: skip

EXPECTED_SPECIAL_BUILTINS_5_1 = [
    ".", ":", "break", "continue", "eval", "exec", "exit", "export",
    "readonly", "return", "set", "shift", "source", "times", "trap", "unset",
]  # fmt: skip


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


class ProcShellPidTests(_SessionTestCase):
    def test_proc_shell_pid_directory_and_exe_symlink(self) -> None:
        pid = self.run_line(b"echo $$").strip().decode()
        self.assertTrue(pid.isdigit(), pid)

        entries = set(self.run_line(b"ls /proc/$$").decode().split())
        for name in ("exe", "stat", "status", "cmdline", "comm", "cwd", "root", "fd"):
            self.assertIn(name, entries)

        exe_line = self.run_line(b"ls -l /proc/$$/exe").decode().strip()
        self.assertRegex(
            exe_line,
            rf"^lrwxrwxrwx 1 root root 0 .+ /proc/{re.escape(pid)}/exe -> /usr/bin/bash$",
        )

    def test_proc_shell_pid_files_match_shell_and_work_in_pipelines(self) -> None:
        pid = self.run_line(b"echo $$").strip().decode()
        ppid = self.run_line(b"echo $PPID").strip().decode()
        self.assertTrue(ppid.isdigit(), ppid)

        # The shell is asleep while cat reads its stat (as on a real system).
        stat_prefix = self.run_line(b"cat /proc/$$/stat | cut -d' ' -f1-4").decode().strip()
        self.assertEqual(stat_prefix, f"{pid} (bash) S {ppid}")
        self.assertIn(b"State:\tS (sleeping)\n", self.run_line(b"cat /proc/$$/status"))

        status_lines = self.run_line(b"cat /proc/$$/status").decode().splitlines()
        status = dict(line.split(":", 1) for line in status_lines)
        self.assertEqual(status["Name"], "\tbash")
        self.assertEqual(status["Pid"], f"\t{pid}")
        self.assertEqual(status["PPid"], f"\t{ppid}")

        self.assertEqual(self.run_line(b"cat /proc/$$/cmdline"), b"-bash\0")
        self.assertEqual(self.run_line(b"cat /proc/$$/comm"), b"bash\n")

        # Agrees with /proc/self when read by a shell builtin.
        builtin_stat = (
            self.run_line(b'read -r a b c d _ < /proc/self/stat; echo "$a $b $c $d"')
            .decode()
            .strip()
        )
        # A builtin runs in the shell itself, which is then running.
        self.assertEqual(builtin_stat, f"{pid} (bash) R {ppid}")

    def test_proc_shell_pid_is_per_session(self) -> None:
        pid1 = self.run_line(b"echo $$").strip().decode()
        other = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        other_tr = FakeTransport("", "31338")
        other.makeConnection(other_tr)
        self.addCleanup(other.connectionLost)
        other_tr.clear()
        other.lineReceived(b"echo $$\n")
        pid2 = other_tr.value().removesuffix(PROMPT).strip().decode()

        self.assertNotEqual(pid1, pid2)
        self.assertTrue(self.proto.fs.isdir(f"/proc/{pid1}"))
        self.assertFalse(self.proto.fs.isdir(f"/proc/{pid2}"))
        self.assertTrue(other.fs.isdir(f"/proc/{pid2}"))
        self.assertFalse(other.fs.isdir(f"/proc/{pid1}"))


class PpidAndPsTreeTests(_SessionTestCase):
    def test_ppid_is_stable_unexported_and_matches_ps_tree(self) -> None:
        pid = self.run_line(b"echo $$").strip().decode()
        ppid1 = self.run_line(b"echo $PPID").strip().decode()
        ppid2 = self.run_line(b"echo $PPID").strip().decode()
        self.assertTrue(ppid1.isdigit(), ppid1)
        self.assertEqual(ppid1, ppid2)
        self.assertNotEqual(ppid1, pid)

        # Not exported by default in bash.
        env_out = self.run_line(b"env").decode().splitlines()
        self.assertFalse(any(line.startswith("PPID=") for line in env_out))

        # Subshell keeps parent's $PPID; bash -c gets outer shell's $$.
        self.assertEqual(self.run_line(b"(echo $PPID)").strip().decode(), ppid1)
        self.assertEqual(self.run_line(b"bash -c 'echo $PPID'").strip().decode(), pid)

        # ps -ef (including inside a pipeline) agrees with $$ and $PPID.
        ps_out = self.run_line(b"ps -ef | grep -E 'sshd|bash'").decode()
        self.assertRegex(
            ps_out,
            rf"\b{re.escape(ppid1)}\s+\d+\s+.*sshd:\s+root@pts/0",
        )
        self.assertRegex(
            ps_out,
            rf"\b{re.escape(pid)}\s+{re.escape(ppid1)}\s+.*-bash",
        )


class RedirectedProcSelfTests(_SessionTestCase):
    def test_redirected_cmdline_describes_external_command(self) -> None:
        self.assertEqual(self.run_line(b"cat < /proc/self/cmdline"), b"cat\0")
        self.assertEqual(
            self.run_line(b"tr '\\0' ' ' < /proc/self/cmdline"),
            b"tr \\0   ",
        )

    def test_redirected_status_describes_external_command(self) -> None:
        shell_pid = self.run_line(b"echo $$").strip().decode()
        status_lines = self.run_line(b"cat < /proc/self/status").decode().splitlines()
        status = dict(line.split(":", 1) for line in status_lines)
        self.assertEqual(status["Name"], "\tcat")
        self.assertNotEqual(status["Pid"].strip(), shell_pid)
        self.assertEqual(status["PPid"].strip(), shell_pid)

    def test_builtin_still_reads_shell_status_and_comm(self) -> None:
        out = self.run_line(
            b"while IFS=: read -r k v; do "
            b'[ "$k" = Name ] && echo "$v"; done < /proc/self/status'
        )
        self.assertEqual(out, b"\tbash\n")
        self.assertEqual(
            self.run_line(b'read -r c < /proc/self/comm; echo "$c"'),
            b"bash\n",
        )


class NumaMemsAllowedTests(_SessionTestCase):
    def test_mems_allowed_agrees_with_cpuinfo_and_lscpu(self) -> None:
        cpuinfo = self.proto.fs.file_contents("/proc/cpuinfo").decode()
        phys_ids = {int(m) for m in re.findall(r"^physical id\s*:\s*(\d+)", cpuinfo, re.M)}
        expected_nodes = max(1, len(phys_ids))
        expected_mask = procfs.mems_mask(expected_nodes)
        expected_list = "0" if expected_nodes == 1 else f"0-{expected_nodes - 1}"

        status_lines = self.run_line(b"cat /proc/self/status").decode().splitlines()
        status = dict(line.split(":", 1) for line in status_lines)
        self.assertEqual(status["Mems_allowed"], f"\t{expected_mask}")
        self.assertEqual(status["Mems_allowed_list"], f"\t{expected_list}")

        # CONFIG_NODES_SHIFT=10 -> 32 comma-separated 8-hex-digit groups.
        groups = status["Mems_allowed"].strip().split(",")
        self.assertEqual(len(groups), 32)
        self.assertTrue(all(len(g) == 8 for g in groups))

        # Agrees with dynamic lscpu's NUMA node(s) count.
        override_option(self, "honeypot", "txtcmds_path", "")
        lscpu_out = self.run_line(b"lscpu").decode()
        m_nodes = re.search(r"NUMA node\(s\):\s+(\d+)", lscpu_out)
        assert m_nodes is not None, lscpu_out
        self.assertEqual(int(m_nodes.group(1)), expected_nodes)

    def test_two_socket_cpuinfo_yields_two_numa_nodes(self) -> None:
        two_socket = (
            b"processor\t: 0\nphysical id\t: 0\n\n"
            b"processor\t: 1\nphysical id\t: 1\n"
        )
        self.proto.fs.generated_files["/proc/cpuinfo"] = lambda: two_socket
        status_lines = self.run_line(b"cat /proc/self/status").decode().splitlines()
        status = dict(line.split(":", 1) for line in status_lines)
        expected_mask = ",".join(["00000000"] * 31 + ["00000003"])
        self.assertEqual(status["Mems_allowed"], f"\t{expected_mask}")
        self.assertEqual(status["Mems_allowed_list"], "\t0-1")


class WcSwapImageTests(_SessionTestCase):
    def test_wc_c_uses_file_size_for_swap_img_and_redirect(self) -> None:
        self.proto.fs.mkfile("/swap.img", 0, 0, SWAP_SIZE_64G, 33152)
        self.assertEqual(
            self.run_line(b"wc -c /swap.img"),
            f"{SWAP_SIZE_64G} /swap.img\n".encode(),
        )
        self.assertEqual(
            self.run_line(b"wc -c < /swap.img"),
            f"{SWAP_SIZE_64G}\n".encode(),
        )

    def test_wc_c_still_counts_virtual_zero_size_proc_files(self) -> None:
        uptime_bytes = self.proto.fs.file_contents("/proc/uptime")
        node = self.proto.fs.getfile("/proc/uptime")
        assert node is not None
        self.assertEqual(node[fs.A_SIZE], 0)
        out = self.run_line(b"wc -c /proc/uptime").decode().strip()
        count_str, path = out.split()
        self.assertEqual(path, "/proc/uptime")
        self.assertAlmostEqual(int(count_str), len(uptime_bytes), delta=2)


class EnableBuiltinTests(_SessionTestCase):
    def test_type_enable_and_full_listing(self) -> None:
        self.assertEqual(self.run_line(b"type enable"), b"enable is a shell builtin\n")
        expected = "".join(f"enable {name}\n" for name in EXPECTED_BUILTINS_5_1).encode()
        self.assertEqual(self.run_line(b"enable"), expected)
        self.assertEqual(self.run_line(b"enable -a"), expected)
        self.assertEqual(self.run_line(b"enable -p"), expected)

        expected_special = "".join(
            f"enable {name}\n" for name in EXPECTED_SPECIAL_BUILTINS_5_1
        ).encode()
        self.assertEqual(self.run_line(b"enable -s"), expected_special)

    def test_enable_disable_toggle_for_session(self) -> None:
        self.assertEqual(self.run_line(b"enable -n"), b"")
        self.assertEqual(self.run_line(b"enable -n echo"), b"")
        self.assertEqual(self.run_line(b"enable -n"), b"enable -n echo\n")
        self.assertIn(b"enable -n echo\n", self.run_line(b"enable -a"))
        self.assertNotIn(b"enable echo\n", self.run_line(b"enable"))
        self.assertNotEqual(self.run_line(b"type echo"), b"echo is a shell builtin\n")

        self.assertEqual(self.run_line(b"enable echo"), b"")
        self.assertEqual(self.run_line(b"enable -n"), b"")
        self.assertEqual(self.run_line(b"type echo"), b"echo is a shell builtin\n")

    def test_enable_errors_and_help(self) -> None:
        self.assertEqual(
            self.run_line(b"enable nonexistent; echo rc=$?"),
            b"-bash: enable: nonexistent: not a shell builtin\nrc=1\n",
        )
        self.assertEqual(
            self.run_line(b"enable -z; echo rc=$?"),
            b"-bash: enable: -z: invalid option\n"
            b"enable: usage: enable [-a] [-dnps] [-f filename] [name ...]\n"
            b"rc=2\n",
        )
        help_out = self.run_line(b"enable --help; echo rc=$?")
        self.assertIn(b"Enable and disable shell builtins.", help_out)
        self.assertTrue(help_out.endswith(b"rc=2\n"))


if __name__ == "__main__":
    unittest.main()
