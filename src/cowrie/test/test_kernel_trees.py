# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: /proc/sys, /proc/self's login files, the dates on /proc and /sys, the
# ABOUTME: per-host load pattern and the persona rename must read like one real host.

from __future__ import annotations

import importlib.util
import os
import re
import stat
import tempfile
import time
import unittest
from pathlib import Path

from cowrie.core.config import CowrieConfig
from cowrie.shell import devices, jobs
from cowrie.shell import fs as fsmod
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "
UUID = re.compile(rb"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\n$")


def add_proc_file(proto: HoneyPotInteractiveProtocol, path: str) -> None:
    """Add an empty /proc file, as scripts/build_h100_fs.py does; the bundled
    test pickle has the directories but not the files."""
    filesystem = proto.fs
    filesystem._ensure_private_fs()
    parent = "/"
    for part in [p for p in path.split("/") if p][:-1]:
        here = parent.rstrip("/") + "/" + part
        if not filesystem.exists(here):
            filesystem.get_path(parent).append(
                [part, fsmod.T_DIR, 0, 0, 0, stat.S_IFDIR | 0o555, 0, [], None, None]
            )
        parent = here
    filesystem.get_path(parent).append(
        [path.rsplit("/", 1)[1], fsmod.T_FILE, 0, 0, 0, stat.S_IFREG | 0o644, 0, b"", None, None]
    )


class ProcSysTests(unittest.TestCase):
    """Probes compare /proc/sys/kernel/hostname with `hostname`, osrelease
    with `uname -r`, and read the login's cgroup and session."""

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        for path in (
            "/proc/sys/kernel/hostname",
            "/proc/sys/kernel/osrelease",
            "/proc/sys/kernel/random/uuid",
            "/proc/sys/kernel/random/boot_id",
        ):
            add_proc_file(self.proto, path)

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def run_line(self, line: bytes) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line)
        out: bytes = self.tr.value()
        prompt = b"root@" + self.proto.hostname.encode() + b":~# "
        return out[: -len(prompt)] if out.endswith(prompt) else out

    def test_kernel_hostname_matches_hostname(self) -> None:
        self.assertEqual(
            self.run_line(b"cat /proc/sys/kernel/hostname\n"), self.run_line(b"hostname\n")
        )

    def test_kernel_hostname_follows_a_rename(self) -> None:
        self.run_line(b"hostname gpu-node-7\n")
        self.assertEqual(self.run_line(b"cat /proc/sys/kernel/hostname\n"), b"gpu-node-7\n")

    def test_osrelease_matches_uname(self) -> None:
        self.assertEqual(
            self.run_line(b"cat /proc/sys/kernel/osrelease\n"), self.run_line(b"uname -r\n")
        )

    def test_random_uuid_is_new_on_every_read(self) -> None:
        first = self.run_line(b"cat /proc/sys/kernel/random/uuid\n")
        second = self.run_line(b"cat /proc/sys/kernel/random/uuid\n")
        self.assertRegex(first, UUID)
        self.assertRegex(second, UUID)
        self.assertNotEqual(first, second)

    def test_boot_id_is_fixed(self) -> None:
        first = self.run_line(b"cat /proc/sys/kernel/random/boot_id\n")
        self.assertRegex(first, UUID)
        self.assertEqual(first, self.run_line(b"cat /proc/sys/kernel/random/boot_id\n"))

    def test_self_cgroup_is_the_login_session_scope(self) -> None:
        cgroup = self.run_line(b"cat /proc/self/cgroup\n")
        match = re.fullmatch(rb"0::/user\.slice/user-0\.slice/session-(\d+)\.scope\n", cgroup)
        assert match is not None, cgroup
        # loginuid and sessionid have no trailing newline.
        self.assertEqual(self.run_line(b"cat /proc/self/sessionid\n"), match.group(1))
        self.assertEqual(self.run_line(b"cat /proc/self/loginuid\n"), b"0")


class KernelTreeDateTests(unittest.TestCase):
    """/proc and /sys carry the emulated boot time, not the dates of the
    machine the filesystem was captured on."""

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.proto.makeConnection(FakeTransport("", "31337"))
        self.proto.fs._ensure_private_fs()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def dates(self, top: str) -> list[int]:
        out = []
        stack = [self.proto.fs.getfile(top, follow_symlinks=False)]
        while stack:
            node = stack.pop()
            out.append(int(node[fsmod.A_CTIME]))
            if node[fsmod.A_TYPE] == fsmod.T_DIR:
                stack.extend(node[fsmod.A_CONTENTS])
        return out

    def test_proc_and_sys_are_dated_from_boot(self) -> None:
        boot = time.time() - 40 * 86400
        devices.stamp_kernel_trees(self.proto.fs, boot)
        for top in ("/proc", "/sys"):
            dates = self.dates(top)
            self.assertGreaterEqual(min(dates), int(boot), top)
            self.assertLess(max(dates), int(boot) + 60, top)

    def test_no_start_time_keeps_the_stored_dates(self) -> None:
        before = self.dates("/sys")
        devices.stamp_kernel_trees(self.proto.fs, 1000.0)
        self.assertEqual(self.dates("/sys"), before)


class HostLoadTests(unittest.TestCase):
    """Honeypots that share a clock must not report the same load."""

    def tearDown(self) -> None:
        jobs._host_shape.cache_clear()

    def figures(self, hostname: str, now: float) -> tuple[float, float, float]:
        CowrieConfig.set("honeypot", "hostname", hostname)
        self.addCleanup(CowrieConfig.remove_option, "honeypot", "hostname")
        jobs._host_shape.cache_clear()
        return jobs.load_average(None, now)

    def test_hosts_differ_at_the_same_moment(self) -> None:
        now = time.time()
        self.assertNotEqual(self.figures("ml-infer-03", now), self.figures("h100-eu-02", now))

    def test_a_host_keeps_its_own_pattern(self) -> None:
        now = time.time()
        self.assertEqual(self.figures("dgx-h100-01", now), self.figures("dgx-h100-01", now))

    def test_load_stays_that_of_a_busy_inference_server(self) -> None:
        for name in ("dgx-h100-01", "ml-infer-03", "h100-eu-02", "x"):
            one, five, fifteen = self.figures(name, time.time())
            for value in (one, five, fifteen):
                self.assertGreater(value, 1.0, name)
                self.assertLess(value, 8.0, name)


class BlockDeviceTests(unittest.TestCase):
    def test_every_block_device_has_its_dev_node(self) -> None:
        for name, major, minor, blocks, parent in devices.block_devices():
            self.assertEqual(devices.device_number(f"/dev/{name}"), (major, minor), name)
            self.assertGreater(blocks, 0, name)
            if parent is not None:
                self.assertTrue(name.startswith(parent + "p"), name)


class ApplyPersonaTests(unittest.TestCase):
    """scripts/apply_persona.py gives honeyfs the node's admin account."""

    def setUp(self) -> None:
        script = Path(__file__).resolve().parents[3] / "scripts" / "apply_persona.py"
        spec = importlib.util.spec_from_file_location("apply_persona", script)
        assert spec is not None and spec.loader is not None
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.honeyfs = Path(self.tmp.name) / "honeyfs"
        (self.honeyfs / "etc").mkdir(parents=True)
        (self.honeyfs / "home" / "mladmin" / ".ssh").mkdir(parents=True)
        (self.honeyfs / "etc" / "passwd").write_bytes(
            b"root:x:0:0:root:/root:/bin/bash\n"
            b"mladmin:x:1000:1000:AI Cluster Admin,,,:/home/mladmin:/bin/bash\n"
            b"mladmin2:x:1001:1001::/home/mladmin2:/bin/bash\n"
        )
        (self.honeyfs / "home" / "mladmin" / ".ssh" / "config").write_bytes(b"Host a\n    User mladmin\n")
        (self.honeyfs / "home" / "mladmin" / "blob").write_bytes(b"mladmin\x00")

    def test_renames_account_home_and_mentions(self) -> None:
        self.module.apply(self.honeyfs, "gpuops")
        passwd = (self.honeyfs / "etc" / "passwd").read_bytes()
        self.assertIn(b"gpuops:x:1000:1000:AI Cluster Admin,,,:/home/gpuops:/bin/bash\n", passwd)
        # Only the whole name: a different account that starts with it stays.
        self.assertIn(b"mladmin2:x:1001", passwd)
        self.assertFalse((self.honeyfs / "home" / "mladmin").exists())
        self.assertEqual(
            (self.honeyfs / "home" / "gpuops" / ".ssh" / "config").read_bytes(),
            b"Host a\n    User gpuops\n",
        )
        # Binary files are left alone.
        self.assertEqual((self.honeyfs / "home" / "gpuops" / "blob").read_bytes(), b"mladmin\x00")

    def test_running_again_changes_nothing(self) -> None:
        self.module.apply(self.honeyfs, "gpuops")
        self.assertEqual(self.module.apply(self.honeyfs, "gpuops"), (0, False))

    def test_default_persona_changes_nothing(self) -> None:
        self.assertEqual(self.module.apply(self.honeyfs, "mladmin"), (0, False))
        self.assertTrue((self.honeyfs / "home" / "mladmin").is_dir())


class GlobExpansionTests(unittest.TestCase):
    """Unquoted wildcards expand against the emulated filesystem while quoted
    or unmatched patterns remain literal."""

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.proto.fs._ensure_private_fs()
        for path in ("/tmp/a1.tmp", "/tmp/a2.tmp", "/tmp/.fz.99"):
            self.proto.fs.mkfile(path, 0, 0, 1, stat.S_IFREG | 0o644)

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def run_line(self, line: bytes) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line)
        out: bytes = self.tr.value()
        prompt = b"root@" + self.proto.hostname.encode() + b":~# "
        return out[: -len(prompt)] if out.endswith(prompt) else out

    def test_unquoted_glob_expands(self) -> None:
        self.assertEqual(self.run_line(b"echo /tmp/a*.tmp\n"), b"/tmp/a1.tmp /tmp/a2.tmp\n")
        self.assertTrue(self.run_line(b"cd /tmp; echo a*.tmp\n").startswith(b"a1.tmp a2.tmp\n"))

    def test_quoted_and_escaped_glob_stay_literal(self) -> None:
        self.assertEqual(self.run_line(b'echo "/tmp/a*.tmp"\n'), b"/tmp/a*.tmp\n")
        self.assertEqual(self.run_line(b"echo '/tmp/a*.tmp'\n"), b"/tmp/a*.tmp\n")
        self.assertEqual(self.run_line(rb"echo /tmp/a\*.tmp" + b"\n"), b"/tmp/a*.tmp\n")

    def test_unmatched_glob_stays_literal(self) -> None:
        self.assertEqual(self.run_line(b"echo /tmp/nosuch*\n"), b"/tmp/nosuch*\n")

    def test_dotfile_rule(self) -> None:
        self.assertEqual(self.run_line(b"echo /tmp/*\n"), b"/tmp/a1.tmp /tmp/a2.tmp\n")
        self.assertEqual(self.run_line(b"echo /tmp/.fz*\n"), b"/tmp/.fz.99\n")

    def test_for_loop_and_rm_with_glob(self) -> None:
        out = self.run_line(b'for f in /tmp/a*.tmp; do echo "F:$f"; done\n')
        self.assertEqual(out, b"F:/tmp/a1.tmp\nF:/tmp/a2.tmp\n")
        self.run_line(b"rm -f /tmp/a*.tmp\n")
        self.assertEqual(self.run_line(b"echo /tmp/a*.tmp\n"), b"/tmp/a*.tmp\n")


class HostMeminfoTests(unittest.TestCase):
    """Large-memory H100 hosts report distinct per-host memory figures."""

    def test_hosts_differ_in_meminfo(self) -> None:
        from cowrie.shell import procfs

        template = (
            b"MemTotal:       2113929216 kB\n"
            b"MemFree:        1384120320 kB\n"
            b"MemAvailable:   1691143168 kB\n"
            b"Buffers:           5242880 kB\n"
            b"Cached:          314572800 kB\n"
        )
        outputs = []
        for name in ("dgx-h100-01", "h100-eu-02", "ml-infer-03"):
            proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
            proto.makeConnection(FakeTransport("", "31337"))
            proto.hostname = name
            proto.fs._ensure_private_fs()
            node = proto.fs.getfile("/proc/meminfo")
            assert node is not None
            node[fsmod.A_REALFILE] = None
            node[fsmod.A_CONTENTS] = template
            outputs.append(procfs.meminfo(proto))
            proto.connectionLost()
        self.assertEqual(len(set(outputs)), 3)


if __name__ == "__main__":
    unittest.main()
