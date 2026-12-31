# SPDX-License-Identifier: BSD-3-Clause

"""Tests for Unicorn static ELF emulation, CPUID spoofing, syscall logging,
and foreign-arch Exec format error handling."""

from __future__ import annotations

import os
import stat
import struct
import unittest

from cowrie.shell import elfemu
from cowrie.shell import fs as fsmod
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"


def _threads_inline():
    """Run deferToThread work inline: unit tests have no running reactor."""
    from unittest.mock import patch

    from twisted.internet import defer, threads

    return patch.object(
        threads, "deferToThread", side_effect=lambda f, *a, **kw: defer.maybeDeferred(f, *a, **kw)
    )
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"


def _make_elf64(code: bytes, data: bytes = b"", base: int = 0x400000) -> bytes:
    """Build a minimal valid static x86_64 ELF executable."""
    ehdr_sz = 64
    phdr_sz = 56
    code_off = ehdr_sz + phdr_sz
    entry = base + code_off
    payload = code + data
    total = code_off + len(payload)
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        2,  # ET_EXEC
        62,  # EM_X86_64
        1,
        entry,
        ehdr_sz,
        0,
        0,
        ehdr_sz,
        phdr_sz,
        1,
        0,
        0,
        0,
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,  # PT_LOAD
        7,  # PF_R|PF_W|PF_X
        0,
        base,
        base,
        total,
        total,
        0x1000,
    )
    return ehdr + phdr + payload


def _make_elf32(code: bytes, data: bytes = b"", base: int = 0x08048000, machine: int = 3) -> bytes:
    """Build a minimal valid static 32-bit ELF executable."""
    ehdr_sz = 52
    phdr_sz = 32
    code_off = ehdr_sz + phdr_sz
    entry = base + code_off
    payload = code + data
    total = code_off + len(payload)
    ehdr = struct.pack(
        "<16sHHIIIIIHHHHHH",
        b"\x7fELF\x01\x01\x01" + b"\x00" * 9,
        2,  # ET_EXEC
        machine,
        1,
        entry,
        ehdr_sz,
        0,
        0,
        ehdr_sz,
        phdr_sz,
        1,
        0,
        0,
        0,
    )
    phdr = struct.pack(
        "<IIIIIIII",
        1,  # PT_LOAD
        0,
        base,
        base,
        total,
        total,
        7,
        0x1000,
    )
    return ehdr + phdr + payload


class ElfEmuTests(unittest.TestCase):
    def test_static_x86_64_hello_world(self) -> None:
        msg = b"Hello, world!\n"
        base = 0x400000
        # mov eax,1; mov edi,1; lea rsi,[rip+msg]; mov edx,len; syscall; mov eax,60; mov edi,0; syscall
        # Place msg right after the 31-byte code block
        code = (
            b"\xb8\x01\x00\x00\x00"  # mov eax, 1 (write)
            b"\xbf\x01\x00\x00\x00"  # mov edi, 1 (stdout)
            b"\x48\x8d\x35\x13\x00\x00\x00"  # lea rsi, [rip + 19]
            + struct.pack("<BI", 0xBA, len(msg))  # mov edx, len
            + b"\x0f\x05"  # syscall
            b"\xb8\x3c\x00\x00\x00"  # mov eax, 60 (exit)
            b"\xbf\x00\x00\x00\x00"  # mov edi, 0
            b"\x0f\x05"  # syscall
        )
        elf = _make_elf64(code, msg, base=base)
        res = elfemu.emulate_elf(elf)
        self.assertEqual(res.status, "ok", res.error)
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(res.stdout, msg)

    def test_static_x86_32_hello_world(self) -> None:
        msg = b"Hello, world!\n"
        base = 0x08048000
        code_len = 31
        msg_addr = base + 52 + 32 + code_len
        code = (
            b"\xb8\x04\x00\x00\x00"  # mov eax, 4 (write)
            b"\xbb\x01\x00\x00\x00"  # mov ebx, 1
            + struct.pack("<BI", 0xB9, msg_addr)  # mov ecx, msg_addr
            + struct.pack("<BI", 0xBA, len(msg))  # mov edx, len
            + b"\xcd\x80"  # int 0x80
            b"\xb8\x01\x00\x00\x00"  # mov eax, 1 (exit)
            b"\x31\xdb"  # xor ebx, ebx
            b"\xcd\x80"  # int 0x80
        )
        assert len(code) == code_len
        elf = _make_elf32(code, msg, base=base)
        res = elfemu.emulate_elf(elf)
        self.assertEqual(res.status, "ok", res.error)
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(res.stdout, msg)

    def test_cpuid_spoofs_genuine_intel(self) -> None:
        # xor eax,eax; cpuid; sub rsp,16; mov [rsp],ebx; mov [rsp+4],edx; mov [rsp+8],ecx;
        # write(1, rsp, 12); exit(0)
        code = (
            b"\x31\xc0"  # xor eax, eax
            b"\x0f\xa2"  # cpuid
            b"\x48\x83\xec\x10"  # sub rsp, 16
            b"\x89\x1c\x24"  # mov [rsp], ebx
            b"\x89\x54\x24\x04"  # mov [rsp+4], edx
            b"\x89\x4c\x24\x08"  # mov [rsp+8], ecx
            b"\xb8\x01\x00\x00\x00"  # mov eax, 1 (write)
            b"\xbf\x01\x00\x00\x00"  # mov edi, 1
            b"\x48\x89\xe6"  # mov rsi, rsp
            b"\xba\x0c\x00\x00\x00"  # mov edx, 12
            b"\x0f\x05"  # syscall
            b"\xb8\x3c\x00\x00\x00"  # mov eax, 60 (exit)
            b"\x31\xff"  # xor edi, edi
            b"\x0f\x05"  # syscall
        )
        res = elfemu.emulate_elf(_make_elf64(code))
        self.assertEqual(res.status, "ok", res.error)
        self.assertEqual(res.stdout, b"GenuineIntel")

    def test_connect_is_logged_and_blocked(self) -> None:
        # sockaddr_in for 1.2.3.4:4444 (0x115c)
        sa = struct.pack("<HH4s8s", 2, 0x5C11, bytes([1, 2, 3, 4]), b"\x00" * 8)
        base = 0x400000
        code_len = 50
        sa_addr = base + 64 + 56 + code_len
        code = (
            b"\xb8\x29\x00\x00\x00"  # mov eax, 41 (socket)
            b"\xbf\x02\x00\x00\x00"  # mov edi, 2 (AF_INET)
            b"\xbe\x01\x00\x00\x00"  # mov esi, 1 (SOCK_STREAM)
            b"\x31\xd2"  # xor edx, edx
            b"\x0f\x05"  # syscall
            b"\x48\x89\xc7"  # mov rdi, rax (fd)
            b"\xb8\x2a\x00\x00\x00"  # mov eax, 42 (connect)
            + struct.pack("<BQ", 0xBE, sa_addr)[:5]  # mov esi, sa_addr
            + b"\xba\x10\x00\x00\x00"  # mov edx, 16
            b"\x0f\x05"  # syscall
            b"\xf7\xd8"  # neg eax (-> ENETUNREACH = 101)
            b"\x89\xc7"  # mov edi, eax
            b"\xb8\x3c\x00\x00\x00"  # mov eax, 60 (exit)
            b"\x0f\x05"  # syscall
        )
        assert len(code) == code_len
        res = elfemu.emulate_elf(_make_elf64(code, sa, base=base))
        self.assertEqual(res.status, "ok", res.error)
        self.assertEqual(res.connects, ["1.2.3.4:4444"])
        self.assertEqual(res.exit_code, 101)  # ENETUNREACH

    def test_infinite_loop_hits_limit(self) -> None:
        res = elfemu.emulate_elf(_make_elf64(b"\xeb\xfe"), max_insns=1000)
        self.assertEqual(res.status, "timeout")

    def test_foreign_arm_elf_gets_exec_format_error(self) -> None:
        arm_elf = _make_elf32(b"\x00\x00\x00\x00", machine=40)  # EM_ARM
        self.assertEqual(elfemu.classify_elf(arm_elf).action, "exec_format_error")

        proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        tr = FakeTransport("", "31337")
        proto.makeConnection(tr)
        proto.fs._ensure_private_fs()
        proto.fs.mkfile("/tmp/arm_probe", 0, 0, len(arm_elf), stat.S_IFREG | 0o755)
        node = proto.fs.getfile("/tmp/arm_probe")
        assert node is not None
        node[fsmod.A_CONTENTS] = arm_elf
        tr.clear()
        proto.lineReceived(b"/tmp/arm_probe; echo RC=$?\n")
        out = tr.value()
        proto.connectionLost()
        self.assertIn(b"Exec format error", out)
        self.assertIn(b"RC=126", out)

    def test_exec_protocol_runs_uploaded_hello_world(self) -> None:
        """Regression test: HoneyPotExecProtocol has no .cwd; Command_scriptcmd
        must pass self.cwd to elfemu.emulate_via_socket."""
        from unittest.mock import patch
        from cowrie.shell.protocol import HoneyPotExecProtocol

        msg = b"Hello, world!\n"
        code = (
            b"\xb8\x01\x00\x00\x00"
            b"\xbf\x01\x00\x00\x00"
            b"\x48\x8d\x35\x13\x00\x00\x00"
            + struct.pack("<BI", 0xBA, len(msg))
            + b"\x0f\x05"
            b"\xb8\x3c\x00\x00\x00"
            b"\xbf\x00\x00\x00\x00"
            b"\x0f\x05"
        )
        elf = _make_elf64(code, msg)

        def fake_via_socket(raw: bytes, **kw: object) -> elfemu.EmuResult:
            return elfemu.emulate_elf(
                raw,
                argv=list(kw["argv"]),  # type: ignore[arg-type]
                hostname=str(kw["hostname"]),
                cwd=str(kw["cwd"]),
            )

        avatar = FakeAvatar(FakeServer())
        proto = HoneyPotExecProtocol(avatar, b"LC_ALL=C /tmp/probe")
        proto.fs._ensure_private_fs()
        proto.fs.mkfile("/tmp/probe", 0, 0, len(elf), stat.S_IFREG | 0o755)
        node = proto.fs.getfile("/tmp/probe")
        assert node is not None
        node[fsmod.A_CONTENTS] = elf
        tr = FakeTransport("", "31337")
        with patch.object(elfemu, "emulate_via_socket", side_effect=fake_via_socket), _threads_inline():
            proto.makeConnection(tr)
        out = tr.value()
        proto.connectionLost()
        self.assertEqual(out, msg)

    def test_x86_64_fork_returns_child_pid(self) -> None:
        base = 0x400000
        code_len = 55
        data_addr = base + 64 + 56 + code_len
        parent_addr = data_addr
        fail_addr = data_addr + 7
        code = (
            b"\xb8\x39\x00\x00\x00"  # mov eax, 57 (fork)
            b"\x0f\x05"  # syscall
            b"\x48\x85\xc0"  # test rax, rax
            b"\x7e\x0c"  # jle +12 (fail)
            + struct.pack("<BI", 0xBE, parent_addr)  # mov esi, parent_addr
            + b"\xba\x07\x00\x00\x00"  # mov edx, 7
            b"\xeb\x0a"  # jmp +10
            + struct.pack("<BI", 0xBE, fail_addr)  # mov esi, fail_addr
            + b"\xba\x05\x00\x00\x00"  # mov edx, 5
            b"\xb8\x01\x00\x00\x00"  # mov eax, 1 (write)
            b"\xbf\x01\x00\x00\x00"  # mov edi, 1
            b"\x0f\x05"  # syscall
            b"\xb8\x3c\x00\x00\x00"  # mov eax, 60 (exit)
            b"\x31\xff"  # xor edi, edi
            b"\x0f\x05"  # syscall
        )
        assert len(code) == code_len
        res = elfemu.emulate_elf(_make_elf64(code, b"parent\nfail\n", base=base))
        self.assertEqual(res.status, "ok", res.error)
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(res.stdout, b"parent\n")
        self.assertEqual(res.forks, 1)

    def test_x86_32_fork_returns_child_pid(self) -> None:
        base = 0x08048000
        code_len = 54
        data_addr = base + 52 + 32 + code_len
        parent_addr = data_addr
        fail_addr = data_addr + 7
        code = (
            b"\xb8\x02\x00\x00\x00"  # mov eax, 2 (fork)
            b"\xcd\x80"  # int 0x80
            b"\x85\xc0"  # test eax, eax
            b"\x7e\x0c"  # jle +12 (fail)
            + struct.pack("<BI", 0xB9, parent_addr)  # mov ecx, parent_addr
            + b"\xba\x07\x00\x00\x00"  # mov edx, 7
            b"\xeb\x0a"  # jmp +10
            + struct.pack("<BI", 0xB9, fail_addr)  # mov ecx, fail_addr
            + b"\xba\x05\x00\x00\x00"  # mov edx, 5
            b"\xb8\x04\x00\x00\x00"  # mov eax, 4 (write)
            b"\xbb\x01\x00\x00\x00"  # mov ebx, 1
            b"\xcd\x80"  # int 0x80
            b"\xb8\x01\x00\x00\x00"  # mov eax, 1 (exit)
            b"\x31\xdb"  # xor ebx, ebx
            b"\xcd\x80"  # int 0x80
        )
        assert len(code) == code_len
        res = elfemu.emulate_elf(_make_elf32(code, b"parent\nfail\n", base=base))
        self.assertEqual(res.status, "ok", res.error)
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(res.stdout, b"parent\n")
        self.assertEqual(res.forks, 1)

    def test_x86_64_wait4_reaps_child_then_echild(self) -> None:
        code = (
            b"\xb8\x39\x00\x00\x00"  # mov eax, 57 (fork)
            b"\x0f\x05"  # syscall
            b"\x48\x83\xec\x10"  # sub rsp, 16
            b"\xc7\x04\x24\x78\x56\x34\x12"  # mov dword [rsp], 0x12345678
            b"\xb8\x3d\x00\x00\x00"  # mov eax, 61 (wait4)
            b"\x48\xc7\xc7\xff\xff\xff\xff"  # mov rdi, -1
            b"\x48\x89\xe6"  # mov rsi, rsp
            b"\x31\xd2"  # xor edx, edx
            b"\x4d\x31\xd2"  # xor r10, r10
            b"\x0f\x05"  # syscall
            b"\x89\x44\x24\x04"  # mov [rsp+4], eax
            b"\xb8\x01\x00\x00\x00"  # mov eax, 1 (write)
            b"\xbf\x01\x00\x00\x00"  # mov edi, 1
            b"\x48\x89\xe6"  # mov rsi, rsp
            b"\xba\x08\x00\x00\x00"  # mov edx, 8
            b"\x0f\x05"  # syscall
            b"\xb8\x3d\x00\x00\x00"  # mov eax, 61 (wait4 again -> -ECHILD)
            b"\x48\xc7\xc7\xff\xff\xff\xff"  # mov rdi, -1
            b"\x31\xf6"  # xor esi, esi
            b"\x31\xd2"  # xor edx, edx
            b"\x4d\x31\xd2"  # xor r10, r10
            b"\x0f\x05"  # syscall
            b"\xf7\xd8"  # neg eax (-> ECHILD = 10)
            b"\x89\xc7"  # mov edi, eax
            b"\xb8\x3c\x00\x00\x00"  # mov eax, 60 (exit)
            b"\x0f\x05"  # syscall
        )
        res = elfemu.emulate_elf(_make_elf64(code), pid=5000)
        self.assertEqual(res.status, "ok", res.error)
        self.assertEqual(res.exit_code, 10)  # ECHILD
        status_val, reaped_pid = struct.unpack("<ii", res.stdout)
        self.assertEqual(status_val, 0)
        self.assertEqual(reaped_pid, 5001)

    def test_x86_64_clone_thread_returns_enosys(self) -> None:
        code = (
            b"\xb8\x38\x00\x00\x00"  # mov eax, 56 (clone)
            b"\xbf\x00\x00\x01\x00"  # mov edi, 0x10000 (CLONE_THREAD)
            b"\x31\xf6"  # xor esi, esi
            b"\x31\xd2"  # xor edx, edx
            b"\x0f\x05"  # syscall
            b"\xf7\xd8"  # neg eax (-> ENOSYS = 38)
            b"\x89\xc7"  # mov edi, eax
            b"\xb8\x3c\x00\x00\x00"  # mov eax, 60 (exit)
            b"\x0f\x05"  # syscall
        )
        res = elfemu.emulate_elf(_make_elf64(code))
        self.assertEqual(res.status, "ok", res.error)
        self.assertEqual(res.exit_code, 38)  # ENOSYS
        self.assertEqual(res.forks, 0)

    def test_x86_64_getdents64_lists_proc(self) -> None:
        base = 0x400000
        code_len = 69
        path_addr = base + 64 + 56 + code_len
        code = (
            b"\xb8\x02\x00\x00\x00"  # mov eax, 2 (open)
            + struct.pack("<BI", 0xBF, path_addr)  # mov edi, path_addr
            + b"\x31\xf6"  # xor esi, esi
            b"\x0f\x05"  # syscall
            b"\x49\x89\xc4"  # mov r12, rax
            b"\x48\x81\xec\x00\x10\x00\x00"  # sub rsp, 4096
            b"\xb8\xd9\x00\x00\x00"  # mov eax, 217 (getdents64)
            b"\x4c\x89\xe7"  # mov rdi, r12
            b"\x48\x89\xe6"  # mov rsi, rsp
            b"\xba\x00\x10\x00\x00"  # mov edx, 4096
            b"\x0f\x05"  # syscall
            b"\x48\x89\xc2"  # mov rdx, rax
            b"\xb8\x01\x00\x00\x00"  # mov eax, 1 (write)
            b"\xbf\x01\x00\x00\x00"  # mov edi, 1
            b"\x48\x89\xe6"  # mov rsi, rsp
            b"\x0f\x05"  # syscall
            b"\xb8\x3c\x00\x00\x00"  # mov eax, 60 (exit)
            b"\x31\xff"  # xor edi, edi
            b"\x0f\x05"  # syscall
        )
        assert len(code) == code_len
        procs = [
            {"pid": 1, "ppid": 0, "uid": 0, "comm": "systemd", "args": "/sbin/init", "state": "S"},
            {"pid": 999, "ppid": 1, "uid": 0, "comm": "sshd", "args": "/usr/sbin/sshd -D", "state": "S"},
        ]
        res = elfemu.emulate_elf(_make_elf64(code, b"/proc\x00", base=base), pid=4217, procs=procs)
        self.assertEqual(res.status, "ok", res.error)
        self.assertEqual(res.exit_code, 0)

        entries: dict[str, int] = {}
        off = 0
        raw = res.stdout
        while off < len(raw):
            _ino, _doff, reclen, dtype = struct.unpack_from("<QqHB", raw, off)
            self.assertGreater(reclen, 19)
            self.assertEqual(reclen % 8, 0)
            name_slice = raw[off + 19 : off + reclen]
            name = name_slice.split(b"\x00", 1)[0].decode("ascii")
            entries[name] = dtype
            off += reclen
        self.assertEqual(entries.get("."), 4)  # DT_DIR
        self.assertEqual(entries.get(".."), 4)
        self.assertEqual(entries.get("1"), 4)
        self.assertEqual(entries.get("999"), 4)
        self.assertEqual(entries.get("4217"), 4)
        self.assertEqual(entries.get("self"), 10)  # DT_LNK
        self.assertEqual(entries.get("cpuinfo"), 8)  # DT_REG

    def test_x86_64_legacy_getdents_lists_proc(self) -> None:
        base = 0x400000
        code_len = 69
        path_addr = base + 64 + 56 + code_len
        code = (
            b"\xb8\x02\x00\x00\x00"  # mov eax, 2 (open)
            + struct.pack("<BI", 0xBF, path_addr)
            + b"\x31\xf6"
            b"\x0f\x05"
            b"\x49\x89\xc4"
            b"\x48\x81\xec\x00\x10\x00\x00"
            b"\xb8\x4e\x00\x00\x00"  # mov eax, 78 (getdents)
            b"\x4c\x89\xe7"
            b"\x48\x89\xe6"
            b"\xba\x00\x10\x00\x00"
            b"\x0f\x05"
            b"\x48\x89\xc2"
            b"\xb8\x01\x00\x00\x00"
            b"\xbf\x01\x00\x00\x00"
            b"\x48\x89\xe6"
            b"\x0f\x05"
            b"\xb8\x3c\x00\x00\x00"
            b"\x31\xff"
            b"\x0f\x05"
        )
        assert len(code) == code_len
        procs = [{"pid": 777, "ppid": 1, "uid": 0, "comm": "worker", "args": "/usr/bin/worker", "state": "S"}]
        res = elfemu.emulate_elf(_make_elf64(code, b"/proc\x00", base=base), pid=4217, procs=procs)
        self.assertEqual(res.status, "ok", res.error)
        entries: dict[str, int] = {}
        off = 0
        raw = res.stdout
        while off < len(raw):
            _ino, _doff, reclen = struct.unpack_from("<QQH", raw, off)
            self.assertGreater(reclen, 18)
            self.assertEqual(reclen % 8, 0)
            dtype = raw[off + reclen - 1]
            name = raw[off + 18 : off + reclen - 1].split(b"\x00", 1)[0].decode("ascii")
            entries[name] = dtype
            off += reclen
        self.assertEqual(entries.get("777"), 4)
        self.assertEqual(entries.get("self"), 10)

    def test_x86_64_open_read_proc_pid_stat(self) -> None:
        base = 0x400000
        code_len = 63
        path_addr = base + 64 + 56 + code_len
        code = (
            b"\xb8\x02\x00\x00\x00"  # mov eax, 2 (open)
            + struct.pack("<BI", 0xBF, path_addr)
            + b"\x31\xf6"  # xor esi, esi
            b"\x0f\x05"  # syscall
            b"\x48\x89\xc7"  # mov rdi, rax
            b"\x48\x81\xec\x00\x04\x00\x00"  # sub rsp, 1024
            b"\x31\xc0"  # xor eax, eax (read)
            b"\x48\x89\xe6"  # mov rsi, rsp
            b"\xba\x00\x04\x00\x00"  # mov edx, 1024
            b"\x0f\x05"  # syscall
            b"\x48\x89\xc2"  # mov rdx, rax
            b"\xb8\x01\x00\x00\x00"  # mov eax, 1 (write)
            b"\xbf\x01\x00\x00\x00"  # mov edi, 1
            b"\x48\x89\xe6"  # mov rsi, rsp
            b"\x0f\x05"  # syscall
            b"\xb8\x3c\x00\x00\x00"  # mov eax, 60 (exit)
            b"\x31\xff"  # xor edi, edi
            b"\x0f\x05"  # syscall
        )
        assert len(code) == code_len
        procs = [{"pid": 1234, "ppid": 1, "uid": 0, "comm": "miner", "args": "/tmp/miner", "state": "R"}]
        res = elfemu.emulate_elf(_make_elf64(code, b"/proc/1234/stat\x00", base=base), procs=procs)
        self.assertEqual(res.status, "ok", res.error)
        parts = res.stdout.decode("ascii").strip().split()
        self.assertEqual(len(parts), 52)
        self.assertEqual(parts[0], "1234")
        self.assertEqual(parts[1], "(miner)")
        self.assertEqual(parts[2], "R")
        self.assertEqual(parts[3], "1")

    def test_x86_64_kill_esrch_recorded_and_self_kill(self) -> None:
        def _kill_elf(target_pid: int, sig: int) -> bytes:
            code = (
                b"\xb8\x3e\x00\x00\x00"  # mov eax, 62 (kill)
                + struct.pack("<BI", 0xBF, target_pid & 0xFFFFFFFF)
                + struct.pack("<BI", 0xBE, sig & 0xFFFFFFFF)
                + b"\x0f\x05"  # syscall
                b"\xf7\xd8"  # neg eax
                b"\x89\xc7"  # mov edi, eax
                b"\xb8\x3c\x00\x00\x00"  # mov eax, 60 (exit)
                b"\x0f\x05"  # syscall
            )
            return _make_elf64(code)

        procs = [{"pid": 888, "ppid": 1, "uid": 0, "comm": "sshd", "args": "/usr/sbin/sshd", "state": "S"}]

        # Unknown PID -> ESRCH (3)
        res_esrch = elfemu.emulate_elf(_kill_elf(99999, 9), pid=4217, procs=procs)
        self.assertEqual(res_esrch.status, "ok", res_esrch.error)
        self.assertEqual(res_esrch.exit_code, 3)
        self.assertEqual(res_esrch.kills, [])

        # Known PID -> returns 0 and recorded in kills
        res_ok = elfemu.emulate_elf(_kill_elf(888, 9), pid=4217, procs=procs)
        self.assertEqual(res_ok.status, "ok", res_ok.error)
        self.assertEqual(res_ok.exit_code, 0)
        self.assertEqual(res_ok.kills, [(888, 9)])

        # Self-kill -> ends emulation with exit code 128 + sig
        res_self = elfemu.emulate_elf(_kill_elf(4217, 9), pid=4217, procs=procs)
        self.assertEqual(res_self.status, "ok", res_self.error)
        self.assertEqual(res_self.exit_code, 137)

    def test_protocol_recorded_kill_removes_pid_from_process_table(self) -> None:
        from unittest.mock import patch
        from cowrie.commands import ps as psmod
        from cowrie.shell.protocol import HoneyPotExecProtocol

        server = FakeServer()
        server.process = [
            {
                "USER": "root",
                "PID": "1",
                "CPU": "0.0",
                "MEM": "0.1",
                "VSZ": "10000",
                "RSS": "2000",
                "TTY": "?",
                "STAT": "Ss",
                "START": "Nov02",
                "TIME": "0:01",
                "COMMAND": "/sbin/init",
            },
            {
                "USER": "root",
                "PID": "7777",
                "CPU": "0.0",
                "MEM": "0.1",
                "VSZ": "10000",
                "RSS": "2000",
                "TTY": "?",
                "STAT": "S",
                "START": "Nov02",
                "TIME": "0:01",
                "COMMAND": "/usr/bin/target-daemon",
            },
        ]
        # ELF that calls kill(7777, 9) and exits 0
        code = (
            b"\xb8\x3e\x00\x00\x00"  # mov eax, 62 (kill)
            + struct.pack("<BI", 0xBF, 7777)
            + b"\xbe\x09\x00\x00\x00"  # mov esi, 9
            b"\x0f\x05"  # syscall
            b"\xb8\x3c\x00\x00\x00"  # mov eax, 60 (exit)
            b"\x31\xff"  # xor edi, edi
            b"\x0f\x05"  # syscall
        )
        elf = _make_elf64(code)

        def fake_via_socket(raw: bytes, **kw: object) -> elfemu.EmuResult:
            return elfemu.emulate_elf(
                raw,
                argv=list(kw["argv"]),  # type: ignore[arg-type]
                hostname=str(kw["hostname"]),
                cwd=str(kw["cwd"]),
                uid=int(kw["uid"]),  # type: ignore[arg-type]
                gid=int(kw["gid"]),  # type: ignore[arg-type]
                pid=int(kw["pid"]),  # type: ignore[arg-type]
                procs=kw.get("procs"),  # type: ignore[arg-type]
            )

        # The target is listed before the kill, so the check below means something.
        proto0 = HoneyPotInteractiveProtocol(FakeAvatar(server))
        tr0 = FakeTransport("", "31337")
        proto0.makeConnection(tr0)
        tr0.clear()
        proto0.lineReceived(b"ps -ef\n")
        before = tr0.value()
        proto0.connectionLost()
        self.assertIn(b"target-daemon", before)

        avatar = FakeAvatar(server)
        proto = HoneyPotExecProtocol(avatar, b"/tmp/killer")
        proto.fs._ensure_private_fs()
        proto.fs.mkfile("/tmp/killer", 0, 0, len(elf), stat.S_IFREG | 0o755)
        node = proto.fs.getfile("/tmp/killer")
        assert node is not None
        node[fsmod.A_CONTENTS] = elf
        tr = FakeTransport("", "31337")
        with patch.object(elfemu, "emulate_via_socket", side_effect=fake_via_socket), _threads_inline():
            proto.makeConnection(tr)
        proto.connectionLost()

        # Verify 7777 is now absent from process_table in a subsequent session
        proto2 = HoneyPotInteractiveProtocol(FakeAvatar(server))
        tr2 = FakeTransport("", "31337")
        proto2.makeConnection(tr2)
        tr2.clear()
        proto2.lineReceived(b"ps -ef\n")
        ps_out = tr2.value()
        proto2.connectionLost()
        self.assertIn(b"/sbin/init", ps_out)
        self.assertNotIn(b"target-daemon", ps_out)
        self.assertIn(7777, getattr(server, "killed_pids", set()))

    def test_elf_emulated_event_reaches_output_sink_with_session(self) -> None:
        """cowrie.elf.emulated must flow through the session event pipeline
        so output plugins (e.g. cowrie.json) receive it with session context."""
        import json
        from unittest.mock import patch
        from cowrie.core import eventids
        from cowrie.core.events import EventDispatcher, EventLog
        from cowrie.shell.protocol import HoneyPotExecProtocol

        self.assertIn("cowrie.elf.emulated", eventids.ALL)

        received: list[dict[str, object]] = []

        class _Sink:
            def write(self, event: dict[str, object]) -> None:
                received.append(event)

        msg = b"ok\n"
        code = (
            b"\xb8\x01\x00\x00\x00"
            b"\xbf\x01\x00\x00\x00"
            b"\x48\x8d\x35\x13\x00\x00\x00"
            + struct.pack("<BI", 0xBA, len(msg))
            + b"\x0f\x05"
            b"\xb8\x3c\x00\x00\x00"
            b"\xbf\x00\x00\x00\x00"
            b"\x0f\x05"
        )
        elf = _make_elf64(code, msg)

        def fake_via_socket(raw: bytes, **kw: object) -> elfemu.EmuResult:
            return elfemu.emulate_elf(
                raw,
                argv=list(kw["argv"]),  # type: ignore[arg-type]
                hostname=str(kw["hostname"]),
                cwd=str(kw["cwd"]),
            )

        dispatcher = EventDispatcher([_Sink()])
        avatar = FakeAvatar(FakeServer())
        proto = HoneyPotInteractiveProtocol(avatar)
        tr = FakeTransport("", "31337")
        proto.makeConnection(tr)
        proto.events = EventLog(
            dispatcher, session="sess-elf-1", src_ip="198.51.100.10"
        )
        proto.fs._ensure_private_fs()
        proto.fs.mkfile("/tmp/evprobe", 0, 0, len(elf), stat.S_IFREG | 0o755)
        node = proto.fs.getfile("/tmp/evprobe")
        assert node is not None
        node[fsmod.A_CONTENTS] = elf
        with patch.object(elfemu, "emulate_via_socket", side_effect=fake_via_socket), _threads_inline():
            proto.lineReceived(b"/tmp/evprobe\n")
        proto.connectionLost()

        elf_events = [e for e in received if e.get("eventid") == "cowrie.elf.emulated"]
        self.assertEqual(len(elf_events), 1)
        ev = elf_events[0]
        self.assertEqual(ev["session"], "sess-elf-1")
        self.assertEqual(ev["src_ip"], "198.51.100.10")
        self.assertEqual(ev["status"], "ok")
        self.assertEqual(ev["exit_code"], 0)
        # Must be cleanly JSON-serialisable for cowrie.json
        json.dumps(ev)

    def test_elf_skipped_event_names_the_reason(self) -> None:
        """An ELF the emulator will not run is logged with why, so `veneer
        audit` can rank what fell through (dynamic, too large, Go runtime)."""
        from unittest.mock import patch
        from cowrie.core.events import EventDispatcher, EventLog

        received: list[dict[str, object]] = []

        class _Sink:
            def write(self, event: dict[str, object]) -> None:
                received.append(event)

        elf = _make_elf64(b"\xb8\x3c\x00\x00\x00\x31\xff\x0f\x05", b"")
        proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        proto.makeConnection(FakeTransport("", "31337"))
        proto.events = EventLog(EventDispatcher([_Sink()]), session="sess-elf-2", src_ip="198.51.100.11")
        proto.fs._ensure_private_fs()
        proto.fs.mkfile("/tmp/skipme", 0, 0, len(elf), stat.S_IFREG | 0o755)
        node = proto.fs.getfile("/tmp/skipme")
        assert node is not None
        node[fsmod.A_CONTENTS] = elf
        skip = elfemu.ElfClassification("background", "x86_64", "dynamic_elf")
        with patch.object(elfemu, "classify_elf", return_value=skip), _threads_inline():
            proto.lineReceived(b"/tmp/skipme &\n")
        proto.connectionLost()

        skipped = [e for e in received if e.get("eventid") == "cowrie.elf.skipped"]
        self.assertEqual(len(skipped), 1)
        self.assertEqual(skipped[0]["reason"], "dynamic_elf")
        self.assertEqual(skipped[0]["size"], len(elf))
        self.assertEqual(skipped[0]["session"], "sess-elf-2")

    def test_elf_not_emulated_is_read_for_indicators_and_runs_as_what_it_is(self) -> None:
        """A miner the emulator skips still names its pool, wallet and
        family in plain bytes: they are logged, and the job it becomes is a
        GPU miner on GPUs that exist and are free, even with no flags."""
        from unittest.mock import patch
        from cowrie.core.events import EventDispatcher, EventLog
        from cowrie.commands import nvidia_smi
        from cowrie.shell import gpuproc

        received: list[dict[str, object]] = []

        class _Sink:
            def write(self, event: dict[str, object]) -> None:
                received.append(event)

        wallet = b"0x" + b"ab" * 20
        data = (
            b"\0T-Rex/0.26.8\0stratum+ssl://pool.miner.test:5555\0" + wallet
            + b"\0kawpow\0libcuda.so.1\0"
        )
        elf = _make_elf64(b"\xb8\x3c\x00\x00\x00\x31\xff\x0f\x05", data)
        server = FakeServer()
        server.simulated_gpu_jobs = []
        proto = HoneyPotInteractiveProtocol(FakeAvatar(server))
        proto.makeConnection(FakeTransport("", "31337"))
        proto.events = EventLog(EventDispatcher([_Sink()]), session="sess-elf-3", src_ip="198.51.100.12")
        proto.fs._ensure_private_fs()
        proto.fs.mkfile("/tmp/kworker", 0, 0, len(elf), stat.S_IFREG | 0o755)
        node = proto.fs.getfile("/tmp/kworker")
        assert node is not None
        node[fsmod.A_CONTENTS] = elf
        skip = elfemu.ElfClassification("background", "x86_64", "dynamic_elf")
        gpus = [{"index": i, "util_gpu": 0} for i in range(4)]
        with patch.object(elfemu, "classify_elf", return_value=skip), \
                patch.object(nvidia_smi, "_base_gpus", return_value=gpus), \
                patch.object(gpuproc, "busy_gpus", return_value={0, 1}), _threads_inline():
            proto.lineReceived(b"/tmp/kworker &\n")
        proto.connectionLost()

        analyzed = [e for e in received if e.get("eventid") == "cowrie.elf.analyzed"]
        self.assertEqual(len(analyzed), 1)
        self.assertEqual(analyzed[0]["pools"], ["stratum+ssl://pool.miner.test:5555"])
        self.assertEqual(analyzed[0]["wallets"], ["eth:" + wallet.decode()])
        self.assertEqual(analyzed[0]["families"], ["T-Rex/0.26.8"])
        self.assertEqual(analyzed[0]["kind"], "gpu-miner")
        self.assertEqual(analyzed[0]["session"], "sess-elf-3")
        job = server.simulated_gpu_jobs[-1]
        self.assertEqual(job["kind"], "gpu-miner")
        self.assertEqual(job["gpus"], [2, 3])



_EXIT_WITH_EAX = b"\x89\xc7" b"\xb8\x3c\x00\x00\x00" b"\x0f\x05"  # mov edi,eax; exit(edi)
_EXIT_IF_RAX_EQ = (  # sete dil; movzx edi,dil; exit(edi)
    b"\x40\x0f\x94\xc7" b"\x40\x0f\xb6\xff" b"\xb8\x3c\x00\x00\x00" b"\x0f\x05"
)


class ElfEmuHardeningTests(unittest.TestCase):
    """Guest-controlled sizes, pointers and offsets must never crash or
    exhaust the emulator: they fail the way Linux fails them."""

    def test_huge_pt_load_memsz_is_rejected_before_mapping(self) -> None:
        elf = bytearray(_make_elf64(b"\xf4"))
        struct.pack_into("<Q", elf, 64 + 40, 1 << 40)  # p_memsz = 1 TiB
        res = elfemu.emulate_elf(bytes(elf))
        self.assertEqual(res.status, "error")
        self.assertTrue(res.error.startswith("load_failed"), res.error)

    def test_oversized_argv_is_rejected(self) -> None:
        res = elfemu.emulate_elf(_make_elf64(b"\xf4"), argv=["x" * (elfemu.MAX_ARGENV_BYTES + 1)])
        self.assertEqual(res.error, "load_failed:argv_envp_too_large")

    def test_mmap_beyond_guest_budget_returns_enomem(self) -> None:
        mmap_16m = (
            b"\xb8\x09\x00\x00\x00"  # mov eax, 9 (mmap)
            b"\x31\xff"  # xor edi, edi
            b"\xbe\x00\x00\x00\x01"  # mov esi, 16 MiB
            b"\x0f\x05"
        )
        res = elfemu.emulate_elf(_make_elf64(mmap_16m * 2 + _EXIT_WITH_EAX))
        self.assertEqual(res.status, "ok", res.error)
        self.assertEqual(res.exit_code, (-12) & 0xFF)  # second mmap: -ENOMEM

    def test_mmap_hint_overlapping_a_mapping_is_relocated(self) -> None:
        code = (
            b"\xb8\x09\x00\x00\x00"  # mov eax, 9 (mmap)
            b"\xbf\x00\x00\x40\x00"  # mov edi, 0x400000 (the ELF image)
            b"\xbe\x00\x10\x00\x00"  # mov esi, 0x1000
            b"\x0f\x05"
            b"\x48\x3d\x00\x00\x40\x00"  # cmp rax, 0x400000
            + _EXIT_IF_RAX_EQ
        )
        res = elfemu.emulate_elf(_make_elf64(code))
        self.assertEqual(res.status, "ok", res.error)
        self.assertEqual(res.exit_code, 0)

    def test_bad_syscall_pointer_returns_efault(self) -> None:
        code = (
            b"\xb8\x3f\x00\x00\x00"  # mov eax, 63 (uname)
            b"\xbf\x10\x00\x00\x00"  # mov edi, 0x10 (unmapped)
            b"\x0f\x05" + _EXIT_WITH_EAX
        )
        res = elfemu.emulate_elf(_make_elf64(code))
        self.assertEqual(res.status, "ok", res.error)
        self.assertEqual(res.exit_code, (-14) & 0xFF)

    def test_lseek_offset_is_signed(self) -> None:
        code = (
            b"\xb8\x02\x00\x00\x00"  # mov eax, 2 (open)
            b"\x48\x8d\x3d\x2c\x00\x00\x00"  # lea rdi, [rip+44] -> path
            b"\x31\xf6"  # xor esi, esi
            b"\x0f\x05"
            b"\x89\xc7"  # mov edi, eax (fd)
            b"\x48\xc7\xc6\xfe\xff\xff\xff"  # mov rsi, -2
            b"\xba\x02\x00\x00\x00"  # mov edx, 2 (SEEK_END)
            b"\xb8\x08\x00\x00\x00"  # mov eax, 8 (lseek)
            b"\x0f\x05"
            b"\x48\x83\xf8\x04"  # cmp rax, 4
            + _EXIT_IF_RAX_EQ
        )
        res = elfemu.emulate_elf(_make_elf64(code, b"/tmp/f\x00"), vfiles={"/tmp/f": b"abcdef"})
        self.assertEqual(res.status, "ok", res.error)
        self.assertEqual(res.exit_code, 1)

    def test_sockaddr_uses_linux_af_inet6(self) -> None:
        raw = struct.pack("<H", 10) + struct.pack("!H", 443) + bytes(4) + bytes(15) + b"\x01"
        self.assertEqual(elfemu._parse_sockaddr(raw), "[::1]:443")

    def test_daemon_answers_busy_when_queue_full(self) -> None:
        import importlib.util
        import json
        import socket
        from pathlib import Path

        path = Path(__file__).resolve().parents[3] / "scripts" / "elf_emu_daemon.py"
        spec = importlib.util.spec_from_file_location("elf_emu_daemon", path)
        assert spec is not None and spec.loader is not None
        daemon = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(daemon)

        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        self.addCleanup(listener.close)
        sup = daemon.Supervisor(listener)
        self.addCleanup(sup.close)

        # Fill the wait queue to capacity with dummy connections.
        for _ in range(daemon.QUEUE_MAX):
            a, b = socket.socketpair()
            self.addCleanup(a.close)
            self.addCleanup(b.close)
            sup.queue.append(daemon._Conn(b))

        client, server = socket.socketpair()
        self.addCleanup(client.close)
        self.addCleanup(server.close)
        conn = daemon._Conn(server)
        conn.payload = b"{}"
        sup._enqueue(conn)

        client.settimeout(1.0)
        reply = elfemu.EmuResult.from_dict(json.loads(client.recv(65536)))
        self.assertEqual(reply.status, "busy")

    def test_protocol_emulation_runs_off_the_reactor_thread(self) -> None:
        from unittest.mock import patch

        from twisted.internet import defer, threads

        from cowrie.shell.protocol import HoneyPotInteractiveProtocol

        msg = b"late\n"
        code = (
            b"\xb8\x01\x00\x00\x00\xbf\x01\x00\x00\x00"
            b"\x48\x8d\x35\x13\x00\x00\x00"
            + struct.pack("<BI", 0xBA, len(msg))
            + b"\x0f\x05\xb8\x3c\x00\x00\x00\xbf\x00\x00\x00\x00\x0f\x05"
        )
        elf = _make_elf64(code, msg)
        proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        tr = FakeTransport("", "31337")
        proto.makeConnection(tr)
        self.addCleanup(proto.connectionLost)
        proto.fs._ensure_private_fs()
        proto.fs.mkfile("/tmp/slow", 0, 0, len(elf), stat.S_IFREG | 0o755)
        node = proto.fs.getfile("/tmp/slow")
        assert node is not None
        node[fsmod.A_CONTENTS] = elf
        tr.clear()

        pending: list[tuple[defer.Deferred[elfemu.EmuResult], bytes]] = []

        def fake_defer(func: object, raw: bytes, **kw: object) -> defer.Deferred[elfemu.EmuResult]:
            d: defer.Deferred[elfemu.EmuResult] = defer.Deferred()
            pending.append((d, raw))
            return d

        with patch.object(threads, "deferToThread", side_effect=fake_defer):
            proto.lineReceived(b"/tmp/slow\n")
        # The command is waiting on the daemon; the prompt has not come back.
        self.assertEqual(len(pending), 1)
        self.assertNotIn(b"# ", tr.value())
        d, raw = pending[0]
        d.callback(elfemu.emulate_elf(raw))
        self.assertTrue(tr.value().startswith(msg), tr.value())
        self.assertTrue(tr.value().endswith(b"# "), tr.value())

    def test_open_fds_and_fork_caps_return_emfile_and_eagain(self) -> None:
        # Loop opening sockets MAX_OPEN_FDS + 2 times; final syscall returns -EMFILE (-24).
        count = elfemu.MAX_OPEN_FDS + 2
        sock_body = (
            b"\xb8\x29\x00\x00\x00"  # mov eax, 41 (socket)
            b"\xbf\x02\x00\x00\x00"  # mov edi, 2
            b"\xbe\x01\x00\x00\x00"  # mov esi, 1
            b"\x31\xd2"  # xor edx, edx
            b"\x0f\x05"  # syscall
            b"\x41\xff\xcc"  # dec r12d
        )
        sock_loop = (
            b"\x41\xbc" + struct.pack("<I", count)  # mov r12d, count
            + sock_body
            + struct.pack("<Bb", 0x75, -(len(sock_body) + 2))  # jnz sock_body
            + b"\xf7\xd8"  # neg eax
            + _EXIT_WITH_EAX
        )
        res_fd = elfemu.emulate_elf(_make_elf64(sock_loop))
        self.assertEqual(res_fd.status, "ok", res_fd.error)
        self.assertEqual(res_fd.exit_code, 24)  # EMFILE

        # Loop forking MAX_FAKE_CHILDREN + 2 times; final syscall returns -EAGAIN (-11).
        fcount = elfemu.MAX_FAKE_CHILDREN + 2
        fork_body = (
            b"\xb8\x39\x00\x00\x00"  # mov eax, 57 (fork)
            b"\x0f\x05"  # syscall
            b"\x41\xff\xcc"  # dec r12d
        )
        fork_loop = (
            b"\x41\xbc" + struct.pack("<I", fcount)  # mov r12d, fcount
            + fork_body
            + struct.pack("<Bb", 0x75, -(len(fork_body) + 2))  # jnz fork_body
            + b"\xf7\xd8"  # neg eax
            + _EXIT_WITH_EAX
        )
        res_fork = elfemu.emulate_elf(_make_elf64(fork_loop))
        self.assertEqual(res_fork.status, "ok", res_fork.error)
        self.assertEqual(res_fork.exit_code, 11)  # EAGAIN
        self.assertEqual(res_fork.forks, elfemu.MAX_FAKE_CHILDREN)

    def test_connects_log_is_capped(self) -> None:
        sa = struct.pack("<HH4s8s", 2, 0x5C11, bytes([1, 2, 3, 4]), b"\x00" * 8)
        base = 0x400000
        count = elfemu.MAX_CONNECTS_LOG + 10
        init_code = b"\x41\xbc" + struct.pack("<I", count)  # mov r12d, count
        exit_code = (
            b"\xb8\x3c\x00\x00\x00"  # mov eax, 60 (exit)
            b"\x31\xff"  # xor edi, edi
            b"\x0f\x05"  # syscall
        )
        # loop_body length: 5 + 5 + 5 + 5 + 2 + 3 = 25, plus 2-byte jnz = 27
        code_len = len(init_code) + 27 + len(exit_code)
        sa_addr = base + 64 + 56 + code_len
        loop_body = (
            b"\xb8\x2a\x00\x00\x00"  # mov eax, 42 (connect)
            b"\xbf\x03\x00\x00\x00"  # mov edi, 3
            + struct.pack("<BI", 0xBE, sa_addr)  # mov esi, sa_addr
            + b"\xba\x10\x00\x00\x00"  # mov edx, 16
            b"\x0f\x05"  # syscall
            b"\x41\xff\xcc"  # dec r12d
        )
        code = (
            init_code
            + loop_body
            + struct.pack("<Bb", 0x75, -(len(loop_body) + 2))
            + exit_code
        )
        assert len(code) == code_len
        res = elfemu.emulate_elf(_make_elf64(code, sa, base=base))
        self.assertEqual(res.status, "ok", res.error)
        self.assertEqual(len(res.connects), elfemu.MAX_CONNECTS_LOG)


if __name__ == "__main__":
    unittest.main()
