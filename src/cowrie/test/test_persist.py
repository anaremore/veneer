# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Shared instance state (files, planted keys, passwords, jobs) is saved
# ABOUTME: as a JSON diff and restored after a restart, and bad snapshots are ignored.

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from twisted.conch.ssh import keys

from cowrie.core import auth
from cowrie.core.checkers import _is_authorized_key_for_ip
from cowrie.shell import fs as fsmod
from cowrie.shell import persist, realm
from cowrie.test.configoverride import override_option

KEY = "192.0.2.0/24"
CLIENT = "192.0.2.41"


class PersistInstanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        downloads = os.path.join(self.tmp, "downloads")
        os.makedirs(downloads)
        override_option(self, "honeypot", "share_instance_by_ip", "true")
        override_option(self, "honeypot", "share_instance_scope", "subnet24")
        override_option(self, "honeypot", "persist_instances", "true")
        override_option(self, "honeypot", "state_path", self.tmp)
        override_option(self, "honeypot", "download_path", downloads)
        self.downloads = downloads
        auth.clear_ip_passwords()
        self.addCleanup(auth.clear_ip_passwords)
        self.addCleanup(setattr, realm, "_ACTIVE_REALM", realm._ACTIVE_REALM)

    def _first_life(self) -> tuple[keys.Key, bytes]:
        """Build up an attacker's instance and save it, as at shutdown."""
        first = realm.HoneyPotRealm()
        serv = first._lookup(KEY, create=True)
        assert serv is not None
        serv.initFileSystem("/root")
        fs = serv.fs
        assert fs is not None
        pub = keys.Key(Ed25519PrivateKey.generate().public_key())
        line = pub.toString("OPENSSH") + b" ops\n"
        for d in ("/root/.ssh", "/etc/systemd", "/etc/systemd/system"):
            if not fs.exists(d):
                fs.mkdir(d, 0, 0, 4096, 0o40755)
        fs.mkfile("/root/.ssh/authorized_keys", 0, 0, len(line), 0o100600)
        fs.getfile("/root/.ssh/authorized_keys")[fsmod.A_CONTENTS] = line  # type: ignore[index]
        fs.mkdir("/raid", 0, 0, 4096, 0o40755)
        fs.mkdir("/raid/.sysmon", 0, 0, 4096, 0o40700)
        fs.mkfile("/raid/.sysmon/llama-server", 0, 0, 5_000_000, 0o100755)
        fs.getfile("/raid/.sysmon/llama-server")[fsmod.A_CONTENTS] = []  # type: ignore[index]
        unit = b"[Service]\nExecStart=/usr/local/lib/sysmon/kvd-run\n"
        fs.mkfile("/etc/systemd/system/kvd.service", 0, 0, len(unit), 0o100644)
        fs.getfile("/etc/systemd/system/kvd.service")[fsmod.A_CONTENTS] = unit  # type: ignore[index]
        fs._cow_dir_children("/etc/systemd/system").append(
            ["kvd.link", fsmod.T_LINK, 0, 0, 0, 0o120777, 0.0, None,
             "/etc/systemd/system/kvd.service", None]
        )
        fs.chmod("/etc/hostname", 0o600)
        fs.set_attrs("/etc/hostname", add={"i"})
        fs.remove("/etc/motd")
        auth.set_ip_password(CLIENT, b"root", b"n3wpass")
        serv.last_pid = 54321
        serv.simulated_gpu_jobs.append(
            {"pid": 54000, "argv": ["./xmrig"], "session": 1234, "expires": None}
        )
        self.assertTrue(persist.save(serv, KEY))
        return pub, unit

    def test_instance_comes_back_after_a_restart(self) -> None:
        pub, unit = self._first_life()
        auth.clear_ip_passwords()
        realm.HoneyPotRealm()  # the restarted honeypot

        # The attacker's planted key works before any session exists.
        self.assertTrue(_is_authorized_key_for_ip("192.0.2.200", b"root", pub))
        serv = realm.get_server_for_ip(CLIENT)
        assert serv is not None and serv.fs is not None
        fs = serv.fs
        self.assertEqual(fs.file_contents("/etc/systemd/system/kvd.service"), unit)
        self.assertEqual(fs.readlink("/etc/systemd/system/kvd.link"), "/etc/systemd/system/kvd.service")
        self.assertTrue(fs.isdir("/raid/.sysmon"))
        self.assertEqual(fs.getfile("/raid/.sysmon")[fsmod.A_MODE], 0o40700)  # type: ignore[index]
        elf = fs.file_contents("/raid/.sysmon/llama-server")
        self.assertEqual((len(elf), elf[:4]), (5_000_000, b"\x7fELF"))
        self.assertEqual(fs.getfile("/etc/hostname")[fsmod.A_MODE] & 0o777, 0o600)  # type: ignore[index]
        self.assertTrue(fs.is_immutable("/etc/hostname"))
        self.assertFalse(fs.exists("/etc/motd"))
        self.assertTrue(fs.exists("/etc/passwd"))  # untouched base files remain
        self.assertEqual(auth._IP_PASSWORDS[(KEY, b"root")], b"n3wpass")
        self.assertEqual(serv.last_pid, 54321)
        self.assertEqual(serv.simulated_gpu_jobs[0]["session"], None)

    def test_in_memory_bytes_are_stored_by_hash(self) -> None:
        _, unit = self._first_life()
        stored = os.path.join(persist._download_dir(), hashlib.sha256(unit).hexdigest())
        with open(stored, "rb") as f:
            self.assertEqual(f.read(), unit)

    def test_snapshot_holds_only_the_changes(self) -> None:
        self._first_life()
        with open(persist.snapshot_path(KEY), encoding="utf-8") as f:
            state = json.load(f)
        paths = {e["path"] for e in state["fs"]}
        self.assertIn("/etc/motd", paths)
        self.assertNotIn("/etc/passwd", paths)
        self.assertLess(len(state["fs"]), 20)
        self.assertNotIn(b"[Service]".decode(), json.dumps(state))

    def test_unchanged_instance_writes_nothing(self) -> None:
        first = realm.HoneyPotRealm()
        serv = first._lookup(KEY, create=True)
        assert serv is not None
        serv.initFileSystem("/root")
        serv.fs.file_contents("/etc/passwd")  # type: ignore[union-attr]
        self.assertFalse(persist.save(serv, KEY))
        self.assertFalse(os.path.exists(persist.snapshot_path(KEY)))

    def test_tampered_snapshot_is_ignored(self) -> None:
        self._first_life()
        path = persist.snapshot_path(KEY)
        with open(path, encoding="utf-8") as f:
            state = json.load(f)
        for bad in ("/etc/../../escape", "relative/path", "/proc/1/environ"):
            state["fs"][0]["path"] = bad
            with open(path, "w", encoding="utf-8") as f:
                json.dump(state, f)
            self.assertIsNone(persist.load(KEY), bad)
        with open(path, "w", encoding="utf-8") as f:
            f.write("{not json")
        self.assertIsNone(persist.load(KEY))
        realm.HoneyPotRealm()
        self.assertIsNone(realm.get_server_for_ip(CLIENT))

    def test_expired_snapshots_are_pruned(self) -> None:
        self._first_life()
        path = persist.snapshot_path(KEY)
        old = os.stat(path).st_mtime - 31 * 86400
        os.utime(path, (old, old))
        persist.prune()
        self.assertFalse(os.path.exists(path))

    def test_disabled_by_default(self) -> None:
        override_option(self, "honeypot", "persist_instances", "false")
        self.assertFalse(persist.enabled())
