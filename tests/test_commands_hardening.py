# SPDX-License-Identifier: BSD-3-Clause

"""Regression tests for command resource bounds (ReDoS, huge widths, number
and decompression bombs) and the command behaviour fixes made alongside them.
Skipped when the interpreter running pytest has no Twisted."""

from __future__ import annotations

import gzip
import io
import os
import tarfile
import tempfile
import time
from pathlib import Path

import pytest

pytest.importorskip("twisted.internet")

REPO_ROOT = Path(__file__).resolve().parent.parent
os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = str(REPO_ROOT / "src/cowrie/data/fs.pickle")

from cowrie.shell import fs  # noqa: E402
from cowrie.shell.protocol import HoneyPotInteractiveProtocol  # noqa: E402
from cowrie.test.fake_server import FakeAvatar, FakeServer  # noqa: E402
from cowrie.test.fake_transport import FakeTransport  # noqa: E402

class Session:
    def __init__(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()
        # The prompt is persona-dependent; learn it from a no-op command.
        self.proto.lineReceived(b"true\n")
        self.prompt = self.tr.value()

    def run(self, line: bytes, budget: float = 5.0) -> bytes:
        self.tr.clear()
        start = time.monotonic()
        self.proto.lineReceived(line + b"\n")
        assert time.monotonic() - start < budget, f"{line!r} was too slow"
        out: bytes = self.tr.value()
        return out.removesuffix(self.prompt)

    def put_file(self, path: str, data: bytes) -> None:
        self.proto.fs.mkfile(path, 0, 0, len(data), 33188)
        node = self.proto.fs.getfile(path)
        node[fs.A_CONTENTS] = data
        node[fs.A_SIZE] = len(data)


@pytest.fixture
def sh():
    s = Session()
    yield s
    s.proto.connectionLost()


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        # Catastrophic-backtracking regexes are refused, not run.
        (rb"find /etc -regex '\(.\|.\)*x'", b"Regular expression too big"),
        (rb"find /etc -regex '\(a*\)*b'", b"Regular expression too big"),
        (b"seq 1e4000 1e4000", b"invalid floating point argument"),
        (b"seq 1e800000", b"invalid floating point argument"),
        # The print() evaluator refuses oversized results and %-formatting.
        (b"python3 -c 'print(9**9**9)'", b""),
        (b"python3 -c 'print(\"a\"*10**9)'", b""),
        (b"python3 -c 'print((2**4000)*(2**4000))'", b""),
        (b"python3 -c 'print(\"%s\" % 1)'", b""),
    ],
)
def test_bounded_inputs_finish_quickly_and_small(sh, line, expected) -> None:
    out = sh.run(line)
    assert len(out) < 4096
    if expected:
        assert expected in out
    else:
        assert out == b""


@pytest.mark.parametrize(
    "line",
    [
        b"find /etc/hostname -printf '%999999999p'",
        b"stat -c '%999999999n' /etc/hostname",
    ],
)
def test_field_widths_are_capped(sh, line) -> None:
    out = sh.run(line)
    assert len(out) <= 4096 + 2
    assert b"/etc/hostname" in out


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        (b"find /etc -regex '/etc/hostnam.'", b"/etc/hostname\n"),
        (b"python3 -c 'print(2**10, \"ab\"*3, 7 % 3)'", b"1024 ababab 1\n"),
        (b"seq 2 2 6", b"2\n4\n6\n"),
        (b"printf 'a\\nb\\n' | xargs -I{} echo x{}y", b"xay\nxby\n"),
        (b"printf 'one\\n' | xargs -I % echo [%]", b"[one]\n"),
        (b"env -i FOO=1", b"FOO=1\n"),
        (b"env -u PATH | grep -c ^PATH=", b"0\n"),
        (b"dirname /usr/bin/", b"/usr\n"),
        (b"dirname /usr//", b"/\n"),
        (b"dirname foo", b".\n"),
        (b"readlink --canonicalize --no-newline /etc/../etc/hostname", b"/etc/hostname"),
        (b"printf 'a\\rb\\nc\\n' | tac", b"c\na\rb\n"),
        (b"swapon /tmp; echo rc=$?", b"swapon: /tmp: read swap header failed\nrc=255\n"),
        (b"pkill -INT zzznomatch; echo rc=$?", b"rc=1\n"),
        (b"pkill -SIGSTOP zzznomatch; echo rc=$?", b"rc=1\n"),
    ],
)
def test_command_outputs(sh, line, expected) -> None:
    assert sh.run(line) == expected


def test_gzip_bomb_is_refused(sh) -> None:
    sh.put_file("/tmp/bomb.gz", gzip.compress(b"\0" * (17 * 1024 * 1024), 1))
    out = sh.run(b"zcat /tmp/bomb.gz | wc -c")
    assert b"17825792" not in out
    assert b"not in gzip format" in out


def test_tar_bomb_is_refused(sh) -> None:
    good = io.BytesIO()
    with tarfile.open(fileobj=good, mode="w") as t:
        info = tarfile.TarInfo("ok.txt")
        payload = b"hello\n"
        info.size = len(payload)
        t.addfile(info, io.BytesIO(payload))
    sh.put_file("/tmp/good.tar.gz", gzip.compress(good.getvalue(), 1))
    ok_out = sh.run(b"tar tvzf /tmp/good.tar.gz; echo rc=$?")
    assert b"ok.txt" in ok_out
    assert b"rc=0" in ok_out

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        info = tarfile.TarInfo("big")
        info.size = 65 * 1024 * 1024
        t.addfile(info, io.BytesIO(b"\0" * info.size))
    sh.put_file("/tmp/bomb.tar.gz", gzip.compress(buf.getvalue(), 1))
    out = sh.run(b"tar tzf /tmp/bomb.tar.gz; echo rc=$?")
    assert b"Error is not recoverable" in out
    assert b"rc=2" in out
    assert b"big\n" not in out


def test_ln_respects_node_cap(sh) -> None:
    sh.proto.fs.newcount = 10001
    out = sh.run(b"ln -s /etc/hostname /tmp/l; echo rc=$?")
    assert b"No space left on device" in out
    assert b"rc=1" in out


def test_gzip_flags_and_gunzip_writes_file(sh) -> None:
    sh.put_file("/tmp/x.gz", gzip.compress(b"hello\n"))
    for flags in (b"-dc", b"-cd", b"-d -c"):
        assert sh.run(b"gzip " + flags + b" /tmp/x.gz") == b"hello\n", flags
    assert sh.run(b"zcat /tmp/x.gz") == b"hello\n"
    assert sh.run(b"gunzip /tmp/x.gz") == b""
    assert sh.proto.fs.file_contents("/tmp/x") == b"hello\n"
    assert not sh.proto.fs.exists("/tmp/x.gz")


def test_dd_writes_output_file(sh) -> None:
    sh.run(b"echo hi | dd of=/tmp/ddout")
    assert sh.proto.fs.file_contents("/tmp/ddout") == b"hi\n"


def test_top_n_is_iterations_not_rows(sh) -> None:
    out = sh.run(b"top -b -n 1")
    rows = out.split(b"COMMAND\n", 1)[1].splitlines()
    assert len(rows) > 1
