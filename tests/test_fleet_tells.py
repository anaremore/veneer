"""Per-sensor values that used to be identical across the whole fleet."""

from __future__ import annotations

import hashlib
from typing import Any
from unittest import mock

import pytest

pytest.importorskip("twisted")


def test_no_preauth_banner_unless_sshd_config_asks(monkeypatch: pytest.MonkeyPatch) -> None:
    """2026-12-31 review: every sensor sent /etc/issue.net before auth, which
    stock OpenSSH (Banner none) never does."""
    from cowrie.ssh import userauth

    configs = {
        "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n": None,
        "#Banner /etc/issue.net\nBanner none\n": None,
        "Banner /etc/issue.net  # legal\nBanner /etc/other\n": "/etc/issue.net",
    }
    for text, want in configs.items():
        monkeypatch.setattr(userauth, "read_honeyfs_bytes", lambda _p, t=text: t.encode())
        assert userauth.HoneyPotSSHUserAuthServer._configured_banner() == want

    monkeypatch.setattr(userauth, "read_honeyfs_bytes", lambda _p: b"PermitRootLogin yes\n")
    server: Any = object.__new__(userauth.HoneyPotSSHUserAuthServer)
    server.bannerSent = False
    server.transport = mock.Mock()
    server.sendBanner()
    server.transport.sendPacket.assert_not_called()


def test_synthesized_elf_bytes_differ_per_sensor(monkeypatch: pytest.MonkeyPatch) -> None:
    """2026-12-31 review: synthesized binaries hashed the same on every sensor,
    so one sha256sum of nvidia-smi matched the repo's output everywhere."""
    from cowrie.shell import elfsynth

    hashes = set()
    for seed in ("a" * 32, "b" * 32):
        monkeypatch.setattr(elfsynth, "_sensor_seed", lambda s=seed: s)
        elfsynth._cache.clear()
        monkeypatch.setattr(elfsynth, "_cache_size", 0)
        image = elfsynth.synthesize("/usr/bin/nvidia-smi", 914832, "linux-x64-lsb")
        assert image is not None and image[:4] == b"\x7fELF"
        hashes.add(hashlib.sha256(image).hexdigest())
    elfsynth._cache.clear()
    monkeypatch.setattr(elfsynth, "_cache_size", 0)
    assert len(hashes) == 2


def test_boot_id_changes_with_a_reboot(monkeypatch: pytest.MonkeyPatch) -> None:
    """A reboot inside an instance is a new boot: boot_id must not survive it."""
    from cowrie.core import node_profile
    from cowrie.shell import instance_state, procfs

    monkeypatch.setattr(node_profile, "veneer_profile", lambda: {"seed": "c" * 32})
    proto: Any = object()
    state: dict[str, Any] = {}
    monkeypatch.setattr(instance_state, "of", lambda _p: state)
    first = procfs.boot_id(proto)
    assert procfs.boot_id(proto) == first
    state["boot_time"] = 1_800_000_000.5
    second = procfs.boot_id(proto)
    state["boot_time"] = 1_800_090_000.5
    third = procfs.boot_id(proto)
    assert len({first, second, third}) == 3
