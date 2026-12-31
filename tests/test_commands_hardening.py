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
        # The interpreter refuses oversized results: huge ints stop quietly,
        # huge strings fail as an exhausted CPython would, and %-formatting
        # with a giant width is refused while ordinary formatting works.
        (b"python3 -c 'print(9**9**9)'", b""),
        (b"python3 -c 'print(\"a\"*10**9)'", b"MemoryError"),
        (b"python3 -c 'print((2**4000)*(2**4000))'", b""),
        (b"python3 -c 'print(\"%999999999s\" % 1)'", b""),
        (b"python3 -c 'print(\"%s\" % 1)'", b"1\n"),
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


# --- commands that ran unbounded work on the reactor -------------------------


@pytest.mark.parametrize(
    ("script", "message"),
    [
        (":a;ba", b"execution step limit"),
        ("G;D", b"execution step limit"),
        (":a;s/$/x/;ba", b"execution step limit"),
        # Double the pattern or hold space each pass, so the size cap ends them.
        ("h;:a;G;h;ba", b"too large"),
        (":a;H;x;ba", b"too large"),
    ],
)
def test_sed_loops_and_buffers_are_bounded(sh, script, message) -> None:
    out = sh.run(f"echo x | sed '{script}'".encode())
    assert message in out
    assert len(out) < 4096


def test_sed_still_runs_ordinary_scripts(sh) -> None:
    assert sh.run(b"printf 'a\\nb\\nc\\n' | sed -n '2p'") == b"b\n"
    assert sh.run(b"printf 'a\\nb\\n' | sed ':a;N;$!ba;s/\\n/,/g'") == b"a,b\n"
    # Many input lines do not count against the per-line step budget.
    sh.put_file("/tmp/many", b"x\n" * 60000)
    assert sh.run(b"sed -n '$=' /tmp/many", budget=30) == b"60000\n"


def test_seq_format_width_is_capped(sh) -> None:
    out = sh.run(b"seq -f '%999999999f' 1 100000")
    assert b"invalid format string" in out
    assert len(out) < 4096
    assert b"invalid format string" in sh.run(b"seq -f '%.999999999f' 1 3")
    # Only one float conversion, and nothing else, is a format.
    assert b"invalid format string" in sh.run(b"seq -f '%d' 1 3")
    assert b"invalid format string" in sh.run(b"seq -f '%f%f' 1 3")
    assert sh.run(b"seq -f 'n=%05.1f%%' 1 2") == b"n=001.0%\nn=002.0%\n"


def test_seq_total_output_is_capped(sh) -> None:
    out = sh.run(b"seq -f '%1024f' 1 100000")
    assert 0 < len(out) <= 4 * 1024 * 1024 + 2


def test_pgrep_regex_cannot_backtrack_forever(sh, monkeypatch) -> None:
    from cowrie.commands import ps

    rows = [
        {
            "pid": 9000 + i,
            "user": "root",
            "uid": 0,
            "comm": "bash",
            "args": "bash -c " + "a" * 60 + "!",
        }
        for i in range(8)
    ]
    monkeypatch.setattr(ps, "process_table", lambda _cmd: rows)
    for flags in (b"-f", b"-fx"):
        out = sh.run(b"pgrep " + flags + b" '(a+)+$'", budget=3.0)
        # The matching time is used up, so the command sees no (more) matches.
        assert out == b""
    assert sh.run(b"pgrep -f 'bash -c a+!'") != b""
    assert b"invalid regular expression" in sh.run(b"pgrep -f '('")


def test_cp_recursive_refuses_to_copy_a_directory_into_itself(sh) -> None:
    sh.run(b"mkdir -p /tmp/t/a")
    out = sh.run(b"cp -r /tmp/t /tmp/t/a; echo rc=$?")
    assert b"into itself" in out
    assert b"rc=1" in out
    assert not sh.proto.fs.exists("/tmp/t/a/t")
    out = sh.run(b"cp -r /tmp/t /tmp/t; echo rc=$?")
    assert b"rc=1" in out
    assert sh.run(b"cp -r /tmp/t /tmp/t2; echo rc=$?") == b"rc=0\n"
    assert sh.proto.fs.exists("/tmp/t2/a")


def test_cp_recursive_counts_copied_nodes_against_the_cap(sh) -> None:
    count_before = sh.proto.fs.newcount
    sh.run(b"mkdir -p /tmp/s/a /tmp/s/b; cp -r /tmp/s /tmp/s2")
    # The three directories of the copy are charged to the session.
    assert sh.proto.fs.newcount - count_before >= 3 + 3
    sh.proto.fs.newcount = 9999
    out = sh.run(b"cp -r /etc /tmp/etc2; echo rc=$?")
    assert b"No space left on device" in out
    assert b"rc=1" in out
    assert not sh.proto.fs.exists("/tmp/etc2")


def test_cp_missing_source_does_not_crash(sh) -> None:
    out = sh.run(b"cp -r /nonexistent/deep /tmp/zz; echo rc=$?")
    assert b"No such file or directory" in out
    assert b"rc=1" in out


def test_nested_find_exec_shares_one_budget(sh) -> None:
    from cowrie.commands.find import MAX_EXEC_INVOCATIONS

    runs: list[int] = []
    from cowrie.commands import find as find_mod

    original = find_mod.Command_find._run_subcommand

    def counting(self, argv, exec_cwd):
        try:
            return original(self, argv, exec_cwd)
        finally:
            runs.append(1)

    find_mod.Command_find._run_subcommand = counting
    try:
        out = sh.run(
            rb"""find /etc -exec bash -c 'find /etc -exec bash -c "find /etc -exec echo x \;" \;' \;""",
            budget=20,
        )
    finally:
        find_mod.Command_find._run_subcommand = original
    # Unshared, the three levels would run ~2000**3 commands.
    assert len(runs) <= 2 * MAX_EXEC_INVOCATIONS + 100
    assert len(out) < 2_000_000
    assert sh.proto._find_exec_depth == 0
    # A later top-level find gets a fresh budget.
    assert b"/etc/hostname" in sh.run(b"find /etc/hostname -exec echo {} \\;")


def test_find_exec_stops_at_the_nesting_limit(sh) -> None:
    sh.proto._find_exec_depth = 4
    assert sh.run(b"find /etc/hostname -exec echo hi \\;") == b""
    sh.proto._find_exec_depth = 0
    assert sh.run(b"find /etc/hostname -exec echo hi \\;") == b"hi\n"


def test_du_follows_symlink_cycles_once(sh) -> None:
    sh.run(b"mkdir -p /tmp/d/sub; ln -s /tmp/d /tmp/d/sub/loop; ln -s /tmp/d/sub /tmp/d/up")
    for flags in (b"-L", b"-sL", b"-aL"):
        out = sh.run(b"du " + flags + b" /tmp/d; echo rc=$?", budget=5)
        assert b"/tmp/d" in out
        assert b"rc=0" in out
        assert b"Traceback" not in out


def test_chown_recursive_does_not_follow_symlinks(sh) -> None:
    sh.run(b"mkdir -p /tmp/c/sub; ln -s /tmp/c /tmp/c/sub/loop; touch /tmp/c/sub/f")
    assert sh.run(b"chown -R root /tmp/c; echo rc=$?", budget=5) == b"rc=0\n"


def test_locate_walks_without_following_symlinks(sh) -> None:
    sh.run(b"mkdir -p /tmp/l/sub; touch /tmp/l/sub/needle_file; ln -s /tmp/l /tmp/l/sub/loop")
    out = sh.run(b"locate needle_file", budget=5)
    assert out.splitlines() == [b"/tmp/l/sub/needle_file"]


def test_scp_source_frames_are_bounded_and_skip_directory_links(sh) -> None:
    from cowrie.commands import scp

    cmd = scp.Command_scp.__new__(scp.Command_scp)
    cmd.fs = sh.proto.fs
    cmd.cwd = "/"
    cmd.protocol = sh.proto
    sh.run(b"mkdir -p /tmp/p/sub; ln -s /tmp/p /tmp/p/sub/loop; touch /tmp/p/sub/f")
    cmd._source_frames = scp.deque()
    cmd._source_had_error = False
    cmd._build_source_frames(["/tmp/p"], True)
    frames = b"".join(cmd._source_frames)
    assert b"loop" not in frames
    assert frames.count(b"\nD") + frames.startswith(b"D") == 2
    assert not cmd._source_had_error

    # A deep chain stops at the depth limit instead of exhausting the stack.
    deep = "/tmp/deep"
    for _ in range(scp._MAX_SOURCE_DEPTH + 10):
        deep += "/d"
    sh.run(b"mkdir -p " + deep.encode())
    cmd._source_frames = scp.deque()
    cmd._source_had_error = False
    cmd._build_source_frames(["/tmp/deep"], True)
    assert cmd._source_had_error


def test_pinned_ftp_client_data_channel_uses_control_peer(monkeypatch) -> None:
    from types import SimpleNamespace

    from cowrie.commands import ftpget

    calls: list[tuple] = []
    monkeypatch.setattr(
        ftpget.reactor, "connectTCP", lambda *a, **k: calls.append((a, k)) or "conn"
    )
    client = ftpget.PinnedFTPClient()
    client.transport = SimpleNamespace(getPeer=lambda: SimpleNamespace(host="203.0.113.7"))
    # Whatever host a 227 reply names, the data channel goes to the control peer.
    assert client.connectFactory("169.254.169.254", 8080, object()) == "conn"
    (host, port, _factory), kwargs = calls[0]
    assert (host, port) == ("203.0.113.7", 8080)
    assert kwargs["bindAddress"][1] == 0
    with pytest.raises(ValueError):
        client.connectFactory("203.0.113.7", 0, object())
    with pytest.raises(ValueError):
        client.connectFactory("203.0.113.7", 70000, object())


def test_ftpget_rejects_bad_port_and_line_breaks(sh) -> None:
    assert b"bad port" in sh.run(b"ftpget -P 70000 198.51.100.1 f; echo rc=$?")
    assert b"bad port" in sh.run(b"ftpget -P 0 198.51.100.1 f")
    out = sh.run(b"ftpget -u $'a\\r\\nDELE x' 198.51.100.1 f; echo rc=$?")
    assert b"rc=1" in out


def test_wget_ftp_rejects_line_breaks_in_credentials_and_path() -> None:
    from unittest import mock
    from urllib.parse import urlparse

    from cowrie.commands.wget import Command_wget

    for url in (
        "ftp://us%0d%0aDELE%20x:pw@198.51.100.1/f",
        "ftp://user:p%0aw@198.51.100.1/f",
        "ftp://198.51.100.1/dir/f%0d%0aQUIT",
    ):
        cmd = Command_wget.__new__(Command_wget)
        cmd.host = "198.51.100.1"
        cmd.port = 21
        cmd.errorWrite = mock.Mock()
        cmd.exit = mock.Mock()
        with mock.patch("cowrie.commands.wget.ClientCreator") as creator:
            assert cmd.ftpDownload(urlparse(url)) is None
        creator.assert_not_called()
        cmd.exit.assert_called_once_with(1)


def test_wget_ftp_connects_to_the_resolved_address() -> None:
    from unittest import mock
    from urllib.parse import urlparse

    from cowrie.commands.wget import Command_wget, PinnedFTPClient

    cmd = Command_wget.__new__(Command_wget)
    cmd.host = "files.example.test"
    cmd.resolved_host = "198.51.100.9"
    cmd.port = 21
    with mock.patch("cowrie.commands.wget.ClientCreator") as creator:
        cmd.ftpDownload(urlparse("ftp://files.example.test/dir/f"))
    assert creator.call_args.args[1] is PinnedFTPClient
    assert creator.return_value.connectTCP.call_args.args[0] == "198.51.100.9"


def test_download_limit_has_a_finite_default() -> None:
    from cowrie.commands import ftpget, wget

    assert ftpget.configured_limit_size() > 0
    assert wget.Command_wget.limit_size > 0


def test_elf_emulation_disabled_in_profile_skips_emulator(sh, monkeypatch) -> None:
    import stat
    import struct
    from unittest import mock

    from cowrie.core import node_profile
    from cowrie.shell import elfemu

    # Minimal static x86_64 ELF header with one PT_LOAD segment.
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        2,
        62,
        1,
        0x400078,
        64,
        0,
        0,
        64,
        56,
        1,
        0,
        0,
        0,
    )
    phdr = struct.pack("<IIQQQQQQ", 1, 7, 0, 0x400000, 0x400000, 128, 128, 0x1000)
    raw_elf = ehdr + phdr + b"\x90" * 8
    sh.proto.user.server.simulated_gpu_jobs = []
    sh.proto.fs.mkfile("/tmp/probe", 0, 0, len(raw_elf), stat.S_IFREG | 0o755)
    node = sh.proto.fs.getfile("/tmp/probe")
    node[fs.A_CONTENTS] = raw_elf
    node[fs.A_SIZE] = len(raw_elf)

    monkeypatch.setattr(
        node_profile,
        "veneer_profile",
        lambda: {"services": {"elf_emulation": False}},
    )
    with mock.patch.object(elfemu, "emulate_via_socket") as spy_emu:
        out = sh.run(b"/tmp/probe; echo rc=$?")
    spy_emu.assert_not_called()
    assert b"rc=0" in out


@pytest.mark.parametrize(
    ("cpu_dict", "expected_vendor", "expected_is_amd", "expected_brand_sub"),
    [
        (
            {"vendor": "AuthenticAMD", "model": "AMD EPYC 9654 96-Core Processor"},
            b"AuthenticAMD",
            True,
            b"AMD EPYC 9654",
        ),
        (
            {"vendor": "AMD", "model": "AMD Ryzen Threadripper PRO 7985WX 64-Cores"},
            b"AuthenticAMD",
            True,
            b"Threadripper PRO 7985WX",
        ),
        (
            {"vendor": "GenuineIntel", "model": "Intel(R) Xeon(R) Platinum 8480+"},
            b"GenuineIntel",
            False,
            b"Xeon(R) Platinum 8480+",
        ),
    ],
)
def test_elfemu_cpuid_honors_persona_cpu_identity(
    cpu_dict, expected_vendor, expected_is_amd, expected_brand_sub
) -> None:
    from cowrie.shell import elfemu
    from veneer.hostmodel import cpu_identity

    prof = elfemu._resolve_cpuid_profile(cpu=cpu_dict)
    ident = cpu_identity(cpu_dict)
    assert prof.vendor == expected_vendor
    assert prof.is_amd is expected_is_amd
    assert expected_brand_sub in prof.brand
    assert prof.max_basic_leaf == ident.cpuid_level
    assert prof.signature_eax == elfemu._encode_cpuid_eax(
        ident.family, ident.model, ident.stepping
    )

    # Also resolves identically from /proc/cpuinfo when invoked via daemon vfiles.
    cpuinfo = (
        f"vendor_id\t: {cpu_dict['vendor']}\n"
        f"model name\t: {cpu_dict['model']}\n"
    ).encode("ascii")
    from_vfiles = elfemu._resolve_cpuid_profile(vfiles={"/proc/cpuinfo": cpuinfo})
    assert from_vfiles == prof


def test_spine_cow_shell_commands_isolate_sessions() -> None:
    s1 = Session()
    s2 = Session()
    try:
        assert s1.run(b"mkdir -p /tmp/iso/sub && echo ok | dd of=/tmp/iso/sub/f; chmod 600 /tmp/iso/sub/f; echo rc=$?")
        assert s1.proto.fs.exists("/tmp/iso/sub/f")
        assert not s2.proto.fs.exists("/tmp/iso")
        assert s1.proto.fs.getfile("/usr", follow_symlinks=False) is s2.proto.fs.getfile("/usr", follow_symlinks=False)
        assert isinstance(s1.proto.fs.getfile("/usr", follow_symlinks=False), tuple)
        assert s1.run(b"rm /tmp/iso/sub/f && rmdir /tmp/iso/sub /tmp/iso; echo rc=$?") == b"rc=0\n"
        assert not s1.proto.fs.exists("/tmp/iso")
    finally:
        s1.proto.connectionLost()
        s2.proto.connectionLost()
