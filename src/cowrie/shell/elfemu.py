# SPDX-License-Identifier: BSD-3-Clause

"""Safe software CPU emulation for small statically linked x86/x86_64 ELFs.

Nothing ever executes on the host CPU or touches the network:
  - ``classify_elf()`` inspects ELF headers to distinguish static x86/x86_64
    probes (eligible for emulation), foreign architectures (``Exec format
    error``), and dynamic/large/Go/Rust binaries (handled as background jobs).
  - ``emulate_elf()`` steps instructions in Unicorn with a spoofed Intel Xeon
    CPUID, answers Linux syscalls from the provided virtual filesystem snapshot
    and node persona, logs network ``connect``/``sendto`` targets while
    returning ``-ENETUNREACH``, and enforces strict instruction/time/output
    budgets.
  - ``emulate_via_socket()`` talks to the isolated ``cowrie-elf-emu`` daemon
    over a Unix domain socket so Cowrie never runs Unicorn in-process.
"""

from __future__ import annotations

import base64
import contextlib
import errno
import hashlib
import json
import os
import posixpath
import socket
import struct
import time
from dataclasses import dataclass, field
from typing import Any

EM_386 = 3
EM_X86_64 = 62
PT_LOAD = 1
PT_INTERP = 3
ET_EXEC = 2
ET_DYN = 3

MAX_EMU_ELF_SIZE = 2 * 1024 * 1024  # 2 MiB
MAX_STDOUT_BYTES = 65536
DEFAULT_MAX_INSNS = 5_000_000
DEFAULT_TIMEOUT_US = 2_000_000  # 2.0 s
DEFAULT_SOCKET_PATH = "/run/cowrie-elf-emu/emu.sock"
# Cumulative cap on guest pages mapped by PT_LOAD, stack, brk and mmap, so a
# crafted p_memsz or allocation loop cannot exhaust the 192M daemon.
MAX_GUEST_MEM_BYTES = 32 * 1024 * 1024
# Cap on argv/envp string bytes copied onto the initial guest stack.
MAX_ARGENV_BYTES = 64 * 1024
# Hard caps on per-emulation syscall state to bound memory in the daemon.
MAX_OPEN_FDS = 256
MAX_CONNECTS_LOG = 32
MAX_KILLS_LOG = 32
MAX_FAKE_CHILDREN = 256

# Linux address-family numbers (host socket.* constants differ on non-Linux).
_LINUX_AF_INET = 2
_LINUX_AF_INET6 = 10

# Explicit Linux errno values (independent of host OS)
_EPERM = 1
_ENOENT = 2
_ESRCH = 3
_EBADF = 9
_ECHILD = 10
_EAGAIN = 11
_ENOMEM = 12
_EFAULT = 14
_ENOTDIR = 20
_EISDIR = 21
_EINVAL = 22
_EMFILE = 24
_ENOTTY = 25
_ERANGE = 34
_ENOSYS = 38
_ENETUNREACH = 101

_CLONE_THREAD = 0x00010000
_CLONE_PARENT_SETTID = 0x00100000

_DT_DIR = 4
_DT_REG = 8
_DT_LNK = 10

_HEAVY_RUNTIME_MARKERS = (b"Go build", b"go.buildid", b"rustc", b"/rustc/")


class _GuestMemError(Exception):
    """A mapping request exceeds the guest memory budget or address space."""


@dataclass
class ElfClassification:
    action: str  # "emulate", "exec_format_error", "background"
    arch: str  # "x86_64", "x86", "foreign", "unknown"
    reason: str = ""


def classify_elf(raw: bytes, max_size: int = MAX_EMU_ELF_SIZE) -> ElfClassification:
    """Inspect ELF headers without executing anything."""
    if len(raw) < 64 or raw[:4] != b"\x7fELF":
        return ElfClassification("background", "unknown", "not_elf")
    ei_class = raw[4]  # 1=ELF32, 2=ELF64
    ei_data = raw[5]  # 1=LSB, 2=MSB
    if ei_class not in (1, 2) or ei_data != 1:
        return ElfClassification("exec_format_error", "foreign", "non_le_or_bad_class")

    e_type, e_machine = struct.unpack("<HH", raw[16:20])
    if e_machine not in (EM_386, EM_X86_64):
        return ElfClassification("exec_format_error", "foreign", f"machine_{e_machine}")

    arch = "x86_64" if (ei_class == 2 and e_machine == EM_X86_64) else "x86"
    if (ei_class == 2) != (e_machine == EM_X86_64):
        return ElfClassification("exec_format_error", "foreign", "class_machine_mismatch")

    if len(raw) > max_size:
        return ElfClassification("background", arch, "too_large")

    # Parse program headers to reject dynamically linked ELFs (PT_INTERP)
    if ei_class == 2:
        (e_phoff,) = struct.unpack("<Q", raw[32:40])
        e_phentsize, e_phnum = struct.unpack("<HH", raw[54:58])
    else:
        (e_phoff,) = struct.unpack("<I", raw[28:32])
        e_phentsize, e_phnum = struct.unpack("<HH", raw[42:46])

    has_load = False
    for i in range(min(e_phnum, 64)):
        off = e_phoff + i * e_phentsize
        if off + 4 > len(raw):
            break
        (p_type,) = struct.unpack("<I", raw[off : off + 4])
        if p_type == PT_INTERP:
            return ElfClassification("background", arch, "dynamic_elf")
        if p_type == PT_LOAD:
            has_load = True

    if not has_load:
        return ElfClassification("background", arch, "no_pt_load")

    # Skip heavy Go/Rust multi-threaded runtimes in v1
    for marker in _HEAVY_RUNTIME_MARKERS:
        if marker in raw:
            return ElfClassification("background", arch, "heavy_runtime")

    return ElfClassification("emulate", arch, "static_x86")


@dataclass
class EmuResult:
    status: str  # "ok", "timeout", "busy", "error", "unsupported"
    exit_code: int = 0
    stdout: bytes = b""
    stderr: bytes = b""
    syscalls: list[str] = field(default_factory=list)
    connects: list[str] = field(default_factory=list)
    forks: int = 0
    kills: list[tuple[int, int]] = field(default_factory=list)
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "exit_code": self.exit_code,
            "stdout_b64": base64.b64encode(self.stdout).decode("ascii"),
            "stderr_b64": base64.b64encode(self.stderr).decode("ascii"),
            "syscalls": self.syscalls[:128],
            "connects": self.connects[:32],
            "forks": self.forks,
            "kills": [[p, s] for p, s in self.kills[:32]],
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> EmuResult:
        raw_kills = d.get("kills") or []
        kills = [
            (int(item[0]), int(item[1]))
            for item in raw_kills
            if isinstance(item, (list, tuple)) and len(item) >= 2
        ]
        return cls(
            status=str(d.get("status", "error")),
            exit_code=int(d.get("exit_code", 0)),
            stdout=base64.b64decode(d.get("stdout_b64", "") or ""),
            stderr=base64.b64decode(d.get("stderr_b64", "") or ""),
            syscalls=list(d.get("syscalls") or []),
            connects=list(d.get("connects") or []),
            forks=int(d.get("forks", 0)),
            kills=kills,
            error=str(d.get("error", "")),
        )


def _align_down(addr: int, page: int = 0x1000) -> int:
    return addr & ~(page - 1)


def _align_up(addr: int, page: int = 0x1000) -> int:
    return (addr + page - 1) & ~(page - 1)


def word_sz_for(is_64: bool) -> int:
    return 8 if is_64 else 4


def _read_cstr(mu: Any, addr: int, limit: int = 4096) -> str:
    if addr == 0:
        return ""
    out = bytearray()
    while len(out) < limit:
        try:
            chunk = bytes(mu.mem_read(addr + len(out), min(64, limit - len(out))))
        except Exception:
            break
        nul = chunk.find(b"\x00")
        if nul != -1:
            out.extend(chunk[:nul])
            break
        out.extend(chunk)
    return out.decode("utf-8", errors="replace")


def _parse_sockaddr(raw: bytes) -> str:
    if len(raw) < 2:
        return ""
    (family,) = struct.unpack("<H", raw[:2])
    if family == _LINUX_AF_INET and len(raw) >= 8:
        (port,) = struct.unpack("!H", raw[2:4])
        ip = socket.inet_ntop(socket.AF_INET, raw[4:8])
        return f"{ip}:{port}"
    if family == _LINUX_AF_INET6 and len(raw) >= 24:
        (port,) = struct.unpack("!H", raw[2:4])
        ip = socket.inet_ntop(socket.AF_INET6, raw[8:24])
        return f"[{ip}]:{port}"
    return f"af={family}"


def _build_stat_x86_64(size: int, is_dir: bool = False) -> bytes:
    # Linux x86_64 struct stat (144 bytes)
    mode = (0o040755 if is_dir else 0o100644)
    now = int(time.time())
    return struct.pack(
        "<QQQIIIIQQQQQQQQQQQQ",
        2049,  # st_dev
        12345,  # st_ino
        1,  # st_nlink
        mode,  # st_mode
        0,  # st_uid
        0,  # st_gid
        0,  # __pad0
        0,  # st_rdev
        size,  # st_size
        4096,  # st_blksize
        (size + 511) // 512,  # st_blocks
        now, 0,  # atime
        now, 0,  # mtime
        now, 0,  # ctime
        0, 0,  # reserved
    )[:144].ljust(144, b"\x00")


def _build_stat64_x86(size: int, is_dir: bool = False) -> bytes:
    # Minimal 96-byte Linux i386 struct stat64
    mode = (0o040755 if is_dir else 0o100644)
    buf = bytearray(96)
    struct.pack_into("<Q", buf, 0, 2049)  # st_dev
    struct.pack_into("<I", buf, 16, mode)  # st_mode
    struct.pack_into("<I", buf, 20, 1)  # st_nlink
    struct.pack_into("<Q", buf, 44, size)  # st_size
    struct.pack_into("<I", buf, 52, 4096)  # st_blksize
    return bytes(buf)


@dataclass(frozen=True)
class _CpuidProfile:
    vendor: bytes  # 12-byte ASCII vendor string (GenuineIntel / AuthenticAMD)
    brand: bytes  # 48-byte NUL-padded ASCII brand string
    max_basic_leaf: int
    signature_eax: int
    feature_edx: int
    is_amd: bool


_DEFAULT_CPUID = _CpuidProfile(
    vendor=b"GenuineIntel",
    brand=b"Intel(R) Xeon(R) Platinum 8480+".ljust(48, b"\x00"),
    max_basic_leaf=0x20,
    signature_eax=0x000806F8,  # Sapphire Rapids Xeon
    feature_edx=0xBFEBFBFF,
    is_amd=False,
)


def _encode_cpuid_eax(family: int, model: int, stepping: int) -> int:
    """Encode x86 CPUID leaf 1 EAX (family, model, stepping)."""
    base_fam = 0xF if family >= 0xF else (family & 0xF)
    ext_fam = (family - 0xF) & 0xFF if family >= 0xF else 0
    base_mod = model & 0xF
    ext_mod = ((model >> 4) & 0xF) if (family == 6 or family >= 0xF) else 0
    return (
        (ext_fam << 20)
        | (ext_mod << 16)
        | (base_fam << 8)
        | (base_mod << 4)
        | (stepping & 0xF)
    )


def _cpu_from_cpuinfo(cpuinfo: bytes) -> dict[str, Any] | None:
    """Extract vendor and model name from /proc/cpuinfo bytes if present."""
    vendor = ""
    model = ""
    for raw_line in cpuinfo.splitlines():
        if b":" not in raw_line:
            continue
        k, v = raw_line.split(b":", 1)
        key = k.strip().lower()
        val = v.strip().decode("ascii", "replace")
        if key == b"vendor_id" and not vendor:
            vendor = val
        elif key == b"model name" and not model:
            model = val
        if vendor and model:
            break
    if vendor or model:
        return {"vendor": vendor, "model": model}
    return None


def _resolve_cpuid_profile(
    cpu: dict[str, Any] | None = None,
    vfiles: dict[str, bytes] | None = None,
) -> _CpuidProfile:
    """Build CPUID leaves matching the persona's CpuIdentity (Intel or AMD)."""
    cpu_dict = dict(cpu) if cpu else None
    if not cpu_dict and vfiles and vfiles.get("/proc/cpuinfo"):
        cpu_dict = _cpu_from_cpuinfo(vfiles["/proc/cpuinfo"])
    if not cpu_dict:
        try:
            from cowrie.core.node_profile import veneer_profile

            prof_cpu = veneer_profile().get("hardware", {}).get("cpu")
            if isinstance(prof_cpu, dict) and prof_cpu:
                cpu_dict = dict(prof_cpu)
        except Exception:
            pass
    if not cpu_dict:
        return _DEFAULT_CPUID

    vendor_raw = str(cpu_dict.get("vendor") or "")
    model_raw = str(cpu_dict.get("model") or "")
    amd = "AMD" in vendor_raw.upper() or (
        not vendor_raw and any(tok in model_raw.upper() for tok in ("EPYC", "THREADRIPPER", "RYZEN", "AMD"))
    )
    vendor_bytes = b"AuthenticAMD" if amd else b"GenuineIntel"
    if not model_raw:
        model_raw = (
            "AMD EPYC 9654 96-Core Processor"
            if amd
            else "Intel(R) Xeon(R) Platinum 8480+"
        )
    brand_bytes = model_raw.encode("ascii", "replace")[:48].ljust(48, b"\x00")

    family, model_id, stepping, cpuid_level = (
        (25, 1, 1, 16) if amd else (6, 143, 8, 32)
    )
    try:
        from veneer.hostmodel import cpu_identity

        ident = cpu_identity({"vendor": vendor_raw or ("AMD" if amd else "Intel"), "model": model_raw})
        family = int(ident.family)
        model_id = int(ident.model)
        stepping = int(ident.stepping)
        cpuid_level = int(ident.cpuid_level)
    except Exception:
        pass

    return _CpuidProfile(
        vendor=vendor_bytes,
        brand=brand_bytes,
        max_basic_leaf=cpuid_level,
        signature_eax=_encode_cpuid_eax(family, model_id, stepping),
        feature_edx=0x178BFBFF if amd else 0xBFEBFBFF,
        is_amd=amd,
    )


def _spoof_cpuid(
    mu: Any, is_64: bool, profile: _CpuidProfile = _DEFAULT_CPUID
) -> None:
    from unicorn.x86_const import (
        UC_X86_REG_EAX,
        UC_X86_REG_EBX,
        UC_X86_REG_ECX,
        UC_X86_REG_EDX,
    )

    leaf = mu.reg_read(UC_X86_REG_EAX) & 0xFFFFFFFF
    if leaf == 0:
        eax = profile.max_basic_leaf
        ebx, edx, ecx = struct.unpack("<III", profile.vendor)
    elif leaf == 1:
        eax = profile.signature_eax
        ebx = 0x00400800
        ecx = 0x7FFAFBBF & ~(1 << 31)  # Clear hypervisor bit (bit 31)
        edx = profile.feature_edx
    elif leaf == 0x80000000:
        eax = 0x80000004
        if profile.is_amd:
            ebx, edx, ecx = struct.unpack("<III", profile.vendor)
        else:
            ebx = ecx = edx = 0
    elif leaf in (0x80000002, 0x80000003, 0x80000004):
        idx = (leaf - 0x80000002) * 16
        eax, ebx, ecx, edx = struct.unpack("<IIII", profile.brand[idx : idx + 16])
    else:
        eax = ebx = ecx = edx = 0

    mu.reg_write(UC_X86_REG_EAX, eax)
    mu.reg_write(UC_X86_REG_EBX, ebx)
    mu.reg_write(UC_X86_REG_ECX, ecx)
    mu.reg_write(UC_X86_REG_EDX, edx)


def _synth_proc_stat(p: dict[str, Any]) -> bytes:
    """Synthesize a 52-field /proc/<pid>/stat line."""
    p_pid = int(p["pid"])
    p_ppid = int(p.get("ppid", 1))
    p_comm = str(p.get("comm", ""))[:15]
    p_state = (str(p.get("state", "S")) or "S")[0]
    args = str(p.get("args", ""))
    is_kthread = args.startswith("[") and args.endswith("]")
    fields = [
        p_pid,
        f"({p_comm})",
        p_state,
        p_ppid,
        p_pid,
        p_pid,
        0,
        -1,
        4194304,
        250,
        0,
        0,
        0,
        1,
        0,
        0,
        0,
        20,
        0,
        1,
        0,
        100,
        0 if is_kthread else 8388608,
        0 if is_kthread else 1024,
        18446744073709551615,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        17,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ]
    return (" ".join(str(f) for f in fields) + "\n").encode("utf-8", "replace")


def _synth_proc_cmdline(p: dict[str, Any]) -> bytes:
    args = str(p.get("args", ""))
    if not args or (args.startswith("[") and args.endswith("]")):
        return b""
    return b"\x00".join(tok.encode("utf-8", "replace") for tok in args.split()) + b"\x00"


def _synth_proc_comm(p: dict[str, Any]) -> bytes:
    return (str(p.get("comm", ""))[:15] + "\n").encode("utf-8", "replace")


def _synth_proc_status(p: dict[str, Any]) -> bytes:
    p_pid = int(p["pid"])
    p_ppid = int(p.get("ppid", 1))
    p_uid = int(p.get("uid", 0))
    p_comm = str(p.get("comm", ""))[:15]
    st = (str(p.get("state", "S")) or "S")[0]
    st_desc = {
        "R": "R (running)",
        "S": "S (sleeping)",
        "I": "I (idle)",
        "Z": "Z (zombie)",
        "T": "T (stopped)",
    }.get(st, f"{st} (sleeping)")
    return (
        f"Name:\t{p_comm}\n"
        f"State:\t{st_desc}\n"
        f"Tgid:\t{p_pid}\n"
        f"Pid:\t{p_pid}\n"
        f"PPid:\t{p_ppid}\n"
        f"Uid:\t{p_uid}\t{p_uid}\t{p_uid}\t{p_uid}\n"
        f"Gid:\t{p_uid}\t{p_uid}\t{p_uid}\t{p_uid}\n"
    ).encode("utf-8", "replace")


def emulate_elf(
    raw: bytes,
    *,
    argv: list[str] | None = None,
    envp: list[str] | None = None,
    hostname: str = "dgx-h100-01",
    cwd: str = "/root",
    uid: int = 0,
    gid: int = 0,
    pid: int = 4217,
    vfiles: dict[str, bytes] | None = None,
    procs: list[dict[str, Any]] | None = None,
    cpu: dict[str, Any] | None = None,
    max_insns: int = DEFAULT_MAX_INSNS,
    timeout_us: int = DEFAULT_TIMEOUT_US,
) -> EmuResult:
    """Emulate a statically linked x86 or x86_64 ELF in Unicorn."""
    cls = classify_elf(raw)
    if cls.action != "emulate":
        return EmuResult("unsupported", error=cls.reason)

    try:
        from unicorn import (
            UC_ARCH_X86,
            UC_HOOK_INSN,
            UC_HOOK_INTR,
            UC_MODE_32,
            UC_MODE_64,
            UC_PROT_ALL,
            Uc,
            UcError,
        )
        from unicorn.x86_const import (
            UC_X86_INS_CPUID,
            UC_X86_INS_SYSCALL,
            UC_X86_REG_EAX,
            UC_X86_REG_EBX,
            UC_X86_REG_ECX,
            UC_X86_REG_EDI,
            UC_X86_REG_EDX,
            UC_X86_REG_ESI,
            UC_X86_REG_ESP,
            UC_X86_REG_FS_BASE,
            UC_X86_REG_R8,
            UC_X86_REG_R9,
            UC_X86_REG_R10,
            UC_X86_REG_RAX,
            UC_X86_REG_RDI,
            UC_X86_REG_RDX,
            UC_X86_REG_RSI,
            UC_X86_REG_RSP,
        )
    except ImportError as exc:
        return EmuResult("error", error=f"unicorn_missing:{exc}")

    is_64 = cls.arch == "x86_64"
    argv_list = [a.encode("utf-8", "surrogateescape") for a in (argv or ["./prog"])]
    envp_list = [
        e.encode("utf-8", "surrogateescape")
        for e in (envp or ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", f"HOME={cwd}"])
    ]
    argenv_bytes = sum(len(s) + 1 + word_sz_for(is_64) for s in (*argv_list, *envp_list))
    if argenv_bytes > MAX_ARGENV_BYTES:
        return EmuResult("error", error="load_failed:argv_envp_too_large")

    mu = Uc(UC_ARCH_X86, UC_MODE_64 if is_64 else UC_MODE_32)

    # Parse ELF header + load PT_LOAD segments
    (e_type,) = struct.unpack("<H", raw[16:18])
    if is_64:
        e_entry, e_phoff = struct.unpack("<QQ", raw[24:40])
        e_phentsize, e_phnum = struct.unpack("<HH", raw[54:58])
        load_bias = 0x555555554000 if e_type == ET_DYN else 0
        addr_limit = 1 << 47
        stack_top = 0x7FFFFFFFE000
        stack_size = 0x100000
        mmap_cursor = [0x7F0000000000]
    else:
        e_entry, e_phoff = struct.unpack("<II", raw[24:32])
        e_phentsize, e_phnum = struct.unpack("<HH", raw[42:46])
        load_bias = 0x08048000 if e_type == ET_DYN else 0
        addr_limit = 1 << 32
        stack_top = 0xBFFFE000
        stack_size = 0x100000
        mmap_cursor = [0xB7000000]

    mapped_pages: set[int] = set()

    def _range_pages(addr: int, size: int) -> tuple[int, int]:
        start = _align_down(addr)
        end = _align_up(addr + max(1, size))
        if addr < 0 or size < 0 or end > addr_limit or end - start > MAX_GUEST_MEM_BYTES:
            raise _GuestMemError(f"bad_range:0x{addr:x}+0x{size:x}")
        return start, end

    def range_is_free(addr: int, size: int) -> bool:
        try:
            start, end = _range_pages(addr, size)
        except _GuestMemError:
            return False
        return all(p not in mapped_pages for p in range(start, end, 0x1000))

    def ensure_mapped(uc: Any, addr: int, size: int) -> None:
        """Map [addr, addr+size) or raise _GuestMemError before touching Unicorn."""
        start, end = _range_pages(addr, size)
        new_pages = sum(1 for p in range(start, end, 0x1000) if p not in mapped_pages)
        if (len(mapped_pages) + new_pages) * 0x1000 > MAX_GUEST_MEM_BYTES:
            raise _GuestMemError("guest_mem_budget")
        cur = start
        while cur < end:
            if cur not in mapped_pages:
                # Coalesce contiguous unmapped pages
                run_end = cur + 0x1000
                while run_end < end and run_end not in mapped_pages:
                    run_end += 0x1000
                uc.mem_map(cur, run_end - cur, UC_PROT_ALL)
                for p in range(cur, run_end, 0x1000):
                    mapped_pages.add(p)
                cur = run_end
            else:
                cur += 0x1000

    max_vaddr = 0
    try:
        for i in range(min(e_phnum, 64)):
            off = e_phoff + i * e_phentsize
            if is_64:
                if off + 56 > len(raw):
                    break
                p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = (
                    struct.unpack("<IIQQQQQQ", raw[off : off + 56])
                )
            else:
                if off + 32 > len(raw):
                    break
                p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_flags, _p_align = (
                    struct.unpack("<IIIIIIII", raw[off : off + 32])
                )
            if p_type != PT_LOAD or p_memsz == 0:
                continue
            vaddr = p_vaddr + load_bias
            ensure_mapped(mu, vaddr, p_memsz)
            if p_filesz > 0 and p_offset < len(raw):
                seg = raw[p_offset : p_offset + min(p_filesz, p_memsz)]
                mu.mem_write(vaddr, seg)
            max_vaddr = max(max_vaddr, vaddr + p_memsz)

        brk_cur = [_align_up(max(max_vaddr, 0x600000))]
        ensure_mapped(mu, brk_cur[0], 0x20000)

        # Map stack and build initial Linux argv/envp/auxv layout
        ensure_mapped(mu, stack_top - stack_size, stack_size)

        sp = stack_top - 0x200
        rand_addr = sp
        mu.mem_write(rand_addr, hashlib.sha256(raw[:256]).digest()[:16])

        def push_bytes(b: bytes) -> int:
            nonlocal sp
            sp -= len(b)
            mu.mem_write(sp, b)
            return sp

        argv_ptrs = [push_bytes(a + b"\x00") for a in argv_list]
        envp_ptrs = [push_bytes(e + b"\x00") for e in envp_list]

        word_fmt = "<Q" if is_64 else "<I"
        word_sz = word_sz_for(is_64)
        sp &= ~0xF

        auxv = [
            (6, 0x1000),  # AT_PAGESZ
            (11, uid),  # AT_UID
            (12, uid),  # AT_EUID
            (13, gid),  # AT_GID
            (14, gid),  # AT_EGID
            (23, 0),  # AT_SECURE
            (25, rand_addr),  # AT_RANDOM
            (0, 0),  # AT_NULL
        ]
        words: list[int] = [len(argv_ptrs), *argv_ptrs, 0, *envp_ptrs, 0]
        for k, v in auxv:
            words.extend((k, v))
        if (len(words) * word_sz) % 16 != 0:
            sp -= word_sz
        sp -= len(words) * word_sz
        mu.mem_write(sp, b"".join(struct.pack(word_fmt, w) for w in words))
    except (UcError, _GuestMemError, struct.error) as exc:
        if hasattr(mu, "close"):
            mu.close()
        return EmuResult("error", error=f"load_failed:{exc}")

    if is_64:
        mu.reg_write(UC_X86_REG_RSP, sp)
    else:
        mu.reg_write(UC_X86_REG_ESP, sp)

    # Virtual file table & state
    files_map: dict[str, bytes] = {
        "/dev/null": b"",
        "/dev/zero": b"\x00" * 4096,
        "/dev/urandom": hashlib.sha512(b"h100-emu-rng").digest() * 64,
        "/dev/random": hashlib.sha512(b"h100-emu-rng").digest() * 64,
        "/etc/hostname": (hostname + "\n").encode(),
        "/proc/sys/kernel/hostname": (hostname + "\n").encode(),
        "/proc/self/comm": (posixpath.basename((argv or ["prog"])[0])[:15] + "\n").encode(),
    }
    if vfiles:
        files_map.update(vfiles)

    # Process table for lazy /proc synthesis and kill()
    proc_map: dict[int, dict[str, Any]] = {}
    for entry in procs or []:
        try:
            ep = int(entry["pid"])
            proc_map[ep] = entry
        except (KeyError, TypeError, ValueError):
            continue
    if pid not in proc_map:
        self_argv0 = (argv or ["./prog"])[0]
        proc_map[pid] = {
            "pid": pid,
            "ppid": max(1, pid - 1),
            "uid": uid,
            "comm": posixpath.basename(self_argv0)[:15],
            "args": " ".join(argv or ["./prog"]),
            "state": "R",
        }

    # fd -> (path, data, offset, dir_entries)
    open_fds: dict[int, tuple[str, bytes, int, list[tuple[str, int]] | None]] = {}
    next_fd = [3]
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    syscalls_log: list[str] = []
    connects_log: list[str] = []
    kills_log: list[tuple[int, int]] = []
    next_child_pid = [pid + 1]
    fake_children: list[int] = []
    fork_count = [0]
    exited = [False]
    exit_code = [0]

    def log_sc(entry: str) -> None:
        if len(syscalls_log) < 128:
            syscalls_log.append(entry)

    def _norm_path(path_str: str) -> str:
        return (
            posixpath.normpath(posixpath.join(cwd, path_str))
            if not path_str.startswith("/")
            else posixpath.normpath(path_str)
        )

    def _proc_dir_entries(norm: str) -> list[tuple[str, int]] | None:
        if norm == "/proc":
            entries: list[tuple[str, int]] = [(".", _DT_DIR), ("..", _DT_DIR)]
            for p_id in sorted(proc_map):
                entries.append((str(p_id), _DT_DIR))
            entries.append(("self", _DT_LNK))
            for std in ("cpuinfo", "meminfo", "uptime", "version", "stat"):
                entries.append((std, _DT_REG))
            return entries
        if norm == "/proc/self":
            norm = f"/proc/{pid}"
        if norm.startswith("/proc/"):
            rest = norm[6:]
            if "/" not in rest and rest.isdigit():
                p_id = int(rest)
                if p_id in proc_map:
                    return [
                        (".", _DT_DIR),
                        ("..", _DT_DIR),
                        ("stat", _DT_REG),
                        ("cmdline", _DT_REG),
                        ("comm", _DT_REG),
                        ("status", _DT_REG),
                        ("exe", _DT_LNK),
                    ]
        return None

    def _resolve_file_data(norm: str) -> bytes | None:
        if norm in files_map:
            return files_map[norm]
        target = f"/proc/{pid}/" + norm[11:] if norm.startswith("/proc/self/") else norm
        if target.startswith("/proc/"):
            parts = target[6:].split("/")
            if len(parts) == 2 and parts[0].isdigit():
                p_id = int(parts[0])
                proc = proc_map.get(p_id)
                if proc is None:
                    return None
                leaf = parts[1]
                if leaf == "stat":
                    return _synth_proc_stat(proc)
                if leaf == "cmdline":
                    return _synth_proc_cmdline(proc)
                if leaf == "comm":
                    return _synth_proc_comm(proc)
                if leaf == "status":
                    return _synth_proc_status(proc)
        return None

    def handle_open(path_str: str) -> int:
        norm = _norm_path(path_str)
        log_sc(f"open:{norm}")
        if len(open_fds) >= MAX_OPEN_FDS:
            return -_EMFILE
        dir_entries = _proc_dir_entries(norm)
        if dir_entries is not None:
            fd = next_fd[0]
            next_fd[0] += 1
            open_fds[fd] = (norm, b"", 0, dir_entries)
            return fd
        data = _resolve_file_data(norm)
        if data is not None:
            fd = next_fd[0]
            next_fd[0] += 1
            open_fds[fd] = (norm, data, 0, None)
            return fd
        return -_ENOENT

    def handle_stat_path(uc: Any, path_str: str, buf_addr: int, is_64_stat: bool) -> int:
        norm = _norm_path(path_str)
        dir_entries = _proc_dir_entries(norm)
        if dir_entries is not None:
            st = _build_stat_x86_64(0, is_dir=True) if is_64_stat else _build_stat64_x86(0, is_dir=True)
            uc.mem_write(buf_addr, st)
            return 0
        data = _resolve_file_data(norm)
        if data is not None:
            st = _build_stat_x86_64(len(data)) if is_64_stat else _build_stat64_x86(len(data))
            uc.mem_write(buf_addr, st)
            return 0
        return -_ENOENT

    def handle_access(path_str: str) -> int:
        norm = _norm_path(path_str)
        if _proc_dir_entries(norm) is not None or _resolve_file_data(norm) is not None:
            return 0
        return -_ENOENT

    def handle_readlink(uc: Any, path_str: str, buf_addr: int, bufsiz: int) -> int:
        norm = _norm_path(path_str)
        target: bytes | None = None
        if norm == "/proc/self":
            target = str(pid).encode("ascii")
        elif norm == "/proc/self/exe":
            argv0 = (argv or ["/tmp/prog"])[0]
            target = (argv0 if argv0.startswith("/") else posixpath.normpath(posixpath.join(cwd, argv0))).encode("utf-8", "replace")
        elif norm.startswith("/proc/") and norm.endswith("/exe"):
            mid = norm[6:-4]
            if mid.isdigit():
                proc = proc_map.get(int(mid))
                if proc is not None:
                    words = str(proc.get("args", "")).split()
                    if words and words[0].startswith("/"):
                        target = words[0].encode("utf-8", "replace")
        if target is None:
            return -_ENOENT
        n = max(0, min(len(target), bufsiz))
        if n:
            uc.mem_write(buf_addr, target[:n])
        return n

    def handle_getdents(uc: Any, fd: int, dirp: int, count: int, is_64_dirent: bool, long_sz: int) -> int:
        if fd not in open_fds:
            return -_EBADF
        fpath, fdata, foff, dir_entries = open_fds[fd]
        if dir_entries is None:
            return -_ENOTDIR
        if foff >= len(dir_entries):
            return 0
        out = bytearray()
        idx = foff
        while idx < len(dir_entries):
            dname, dtype = dir_entries[idx]
            name_b = dname.encode("utf-8", "replace") + b"\x00"
            d_ino = int(dname) if dname.isdigit() else (1000 + idx)
            next_off = idx + 1
            if is_64_dirent:
                raw_len = 19 + len(name_b)
                reclen = (raw_len + 7) & ~7
                rec = (
                    struct.pack("<QqHB", d_ino, next_off, reclen, dtype)
                    + name_b
                    + b"\x00" * (reclen - raw_len)
                )
            elif long_sz == 8:
                raw_len = 18 + len(name_b) + 1
                reclen = (raw_len + 7) & ~7
                pad_len = reclen - 18 - len(name_b) - 1
                rec = (
                    struct.pack("<QQH", d_ino, next_off, reclen)
                    + name_b
                    + b"\x00" * pad_len
                    + bytes([dtype])
                )
            else:
                raw_len = 10 + len(name_b) + 1
                reclen = (raw_len + 3) & ~3
                pad_len = reclen - 10 - len(name_b) - 1
                rec = (
                    struct.pack("<IIH", d_ino & 0xFFFFFFFF, next_off & 0xFFFFFFFF, reclen)
                    + name_b
                    + b"\x00" * pad_len
                    + bytes([dtype])
                )
            if len(out) + len(rec) > count:
                if not out:
                    return -_EINVAL
                break
            out.extend(rec)
            idx += 1
        try:
            uc.mem_write(dirp, bytes(out))
        except Exception:
            return -_EFAULT
        open_fds[fd] = (fpath, fdata, idx, dir_entries)
        return len(out)

    def handle_fork() -> int:
        if len(fake_children) >= MAX_FAKE_CHILDREN:
            return -_EAGAIN
        cpid = next_child_pid[0]
        next_child_pid[0] += 1
        fake_children.append(cpid)
        fork_count[0] += 1
        log_sc(f"fork:{cpid}")
        return cpid

    def handle_clone(uc: Any, flags: int, parent_tid: int) -> int:
        if flags & _CLONE_THREAD:
            log_sc(f"clone_thread:0x{flags:x}")
            return -_ENOSYS
        cpid = handle_fork()
        if cpid < 0:
            return cpid
        if (flags & _CLONE_PARENT_SETTID) and parent_tid:
            try:
                uc.mem_write(parent_tid, struct.pack("<I", cpid))
            except Exception:
                pass
        return cpid

    def handle_wait4(uc: Any, wpid: int, status_ptr: int) -> int:
        signed_pid = struct.unpack("<i", struct.pack("<I", wpid & 0xFFFFFFFF))[0]
        if not fake_children:
            return -_ECHILD
        if signed_pid in (-1, 0):
            reaped = fake_children.pop(0)
        elif signed_pid in fake_children:
            fake_children.remove(signed_pid)
            reaped = signed_pid
        else:
            return -_ECHILD
        if status_ptr:
            try:
                uc.mem_write(status_ptr, struct.pack("<i", 0))
            except Exception:
                return -_EFAULT
        log_sc(f"wait4:{reaped}")
        return reaped

    def handle_kill(uc: Any, raw_pid: int, raw_sig: int) -> int | None:
        target_pid = struct.unpack("<i", struct.pack("<I", raw_pid & 0xFFFFFFFF))[0]
        sig = raw_sig & 0xFFFFFFFF
        if target_pid <= 0:
            return 0
        if target_pid == pid:
            if sig != 0:
                log_sc(f"kill_self:{pid}:{sig}")
                exit_code[0] = (128 + sig) & 0xFF
                exited[0] = True
                uc.emu_stop()
                return None
            return 0
        proc = proc_map.get(target_pid)
        if proc is None:
            log_sc(f"kill_esrch:{target_pid}:{sig}")
            return -_ESRCH
        target_uid = int(proc.get("uid", 0))
        if uid != 0 and target_uid != uid:
            log_sc(f"kill_eperm:{target_pid}:{sig}")
            return -_EPERM
        if len(kills_log) < MAX_KILLS_LOG:
            kills_log.append((target_pid, int(sig)))
        log_sc(f"kill:{target_pid}:{sig}")
        return 0

    def handle_write(uc: Any, fd: int, buf_addr: int, count: int) -> int:
        count = max(0, min(count, 16384))
        try:
            data = bytes(uc.mem_read(buf_addr, count)) if count else b""
        except Exception:
            return -_EFAULT
        if fd == 1:
            rem = MAX_STDOUT_BYTES - len(stdout_buf)
            if rem > 0:
                stdout_buf.extend(data[:rem])
            return count
        if fd == 2:
            rem = MAX_STDOUT_BYTES - len(stderr_buf)
            if rem > 0:
                stderr_buf.extend(data[:rem])
            return count
        if fd in open_fds:
            return count
        return -_EBADF

    def handle_read(uc: Any, fd: int, buf_addr: int, count: int) -> int:
        if fd not in open_fds:
            return 0 if fd == 0 else -_EBADF
        fpath, fdata, foff, dir_entries = open_fds[fd]
        if dir_entries is not None:
            return -_EISDIR
        chunk = fdata[foff : foff + max(0, min(count, 65536))]
        if chunk:
            try:
                uc.mem_write(buf_addr, chunk)
            except UcError:
                return -_EFAULT
            open_fds[fd] = (fpath, fdata, foff + len(chunk), None)
        return len(chunk)

    def handle_lseek(fd: int, raw_offset: int, whence: int, bits: int) -> int:
        if fd not in open_fds:
            return -_EBADF
        mask = (1 << bits) - 1
        offset = raw_offset & mask
        if offset >> (bits - 1):
            offset -= 1 << bits
        fp, fd_data, foff, dir_entries = open_fds[fd]
        length = len(dir_entries) if dir_entries is not None else len(fd_data)
        if whence == 0:
            noff = offset
        elif whence == 1:
            noff = foff + offset
        elif whence == 2:
            noff = length + offset
        else:
            return -_EINVAL
        if noff < 0:
            return -_EINVAL
        open_fds[fd] = (fp, fd_data, noff, dir_entries)
        return noff

    def handle_uname(uc: Any, buf_addr: int) -> int:
        log_sc("uname")
        fields = [
            b"Linux",
            hostname.encode("utf-8", "replace"),
            (files_map.get("/proc/sys/kernel/osrelease") or b"5.15.0-122-generic").rstrip(b"\n"),
            (files_map.get("/proc/sys/kernel/version") or b"#132-Ubuntu SMP Thu Aug 29 13:45:52 UTC 2024").rstrip(b"\n"),
            b"x86_64",
            b"(none)",
        ]
        uts = b"".join(f[:64].ljust(65, b"\x00") for f in fields)
        uc.mem_write(buf_addr, uts)
        return 0

    def handle_mmap(uc: Any, addr: int, length: int) -> int:
        if length == 0 or length > 16 * 1024 * 1024:
            return -_EINVAL if length == 0 else -_ENOMEM
        length = _align_up(length)
        # Without MAP_FIXED the address is only a hint: honour it when it is
        # page aligned and free, otherwise fall back to the mmap cursor.
        if addr and addr % 0x1000 == 0 and range_is_free(addr, length):
            base = addr
        else:
            base = _align_down(mmap_cursor[0] - length)
            if not range_is_free(base, length):
                return -_ENOMEM
        try:
            ensure_mapped(uc, base, length)
        except _GuestMemError:
            return -_ENOMEM
        if base != addr:
            mmap_cursor[0] = base
        return base

    def handle_brk(uc: Any, new_brk: int) -> int:
        if new_brk == 0 or new_brk < brk_cur[0]:
            return brk_cur[0]
        if new_brk - brk_cur[0] > 16 * 1024 * 1024:
            return brk_cur[0]
        try:
            ensure_mapped(uc, brk_cur[0], new_brk - brk_cur[0])
        except _GuestMemError:
            # Linux brk reports failure by returning the unchanged break.
            return brk_cur[0]
        brk_cur[0] = new_brk
        return new_brk

    def dispatch_x86_64(uc: Any) -> None:
        nr = uc.reg_read(UC_X86_REG_RAX)
        a1 = uc.reg_read(UC_X86_REG_RDI)
        a2 = uc.reg_read(UC_X86_REG_RSI)
        a3 = uc.reg_read(UC_X86_REG_RDX)
        a4 = uc.reg_read(UC_X86_REG_R10)
        _a5 = uc.reg_read(UC_X86_REG_R8)
        _a6 = uc.reg_read(UC_X86_REG_R9)

        ret: int = -_ENOSYS
        if nr == 0:  # read
            ret = handle_read(uc, a1, a2, a3)
        elif nr == 1:  # write
            ret = handle_write(uc, a1, a2, a3)
        elif nr == 2:  # open
            ret = handle_open(_read_cstr(uc, a1))
        elif nr == 3:  # close
            open_fds.pop(a1, None)
            ret = 0
        elif nr == 4 or nr == 6:  # stat / lstat
            ret = handle_stat_path(uc, _read_cstr(uc, a1), a2, True)
        elif nr == 5:  # fstat
            if a1 in (0, 1, 2):
                uc.mem_write(a2, _build_stat_x86_64(0))
                ret = 0
            elif a1 in open_fds:
                _, fdata, _, dir_entries = open_fds[a1]
                is_dir = dir_entries is not None
                uc.mem_write(a2, _build_stat_x86_64(0 if is_dir else len(fdata), is_dir=is_dir))
                ret = 0
            else:
                ret = -_EBADF
        elif nr == 8:  # lseek
            ret = handle_lseek(a1, a2, a3, 64)
        elif nr == 9:  # mmap
            ret = handle_mmap(uc, a1, a2)
        elif nr in (10, 11):  # mprotect / munmap
            ret = 0
        elif nr == 12:  # brk
            ret = handle_brk(uc, a1)
        elif nr in (13, 14):  # rt_sigaction / rt_sigprocmask
            ret = 0
        elif nr == 16:  # ioctl
            ret = -_ENOTTY
        elif nr == 20:  # writev
            total = 0
            for idx in range(min(a3, 32)):
                iov_base, iov_len = struct.unpack("<QQ", bytes(uc.mem_read(a2 + idx * 16, 16)))
                w = handle_write(uc, a1, iov_base, iov_len)
                if w < 0:
                    total = w
                    break
                total += w
            ret = total
        elif nr == 21:  # access
            ret = handle_access(_read_cstr(uc, a1))
        elif nr == 39:  # getpid
            ret = pid
        elif nr == 41:  # socket
            if len(open_fds) >= MAX_OPEN_FDS:
                ret = -_EMFILE
            else:
                fd = next_fd[0]
                next_fd[0] += 1
                open_fds[fd] = ("socket", b"", 0, None)
                log_sc(f"socket(af={a1},type={a2})")
                ret = fd
        elif nr in (42, 44):  # connect / sendto
            sa_ptr = a2 if nr == 42 else a4
            sa_len = a3 if nr == 42 else 28
            target = ""
            if sa_ptr and sa_len:
                try:
                    target = _parse_sockaddr(bytes(uc.mem_read(sa_ptr, min(sa_len, 32))))
                except Exception:
                    target = "bad_addr"
            if target and len(connects_log) < MAX_CONNECTS_LOG:
                connects_log.append(target)
            log_sc(f"connect:{target}")
            ret = -_ENETUNREACH
        elif nr == 56:  # clone
            ret = handle_clone(uc, a1, a3)
        elif nr in (57, 58):  # fork / vfork
            ret = handle_fork()
        elif nr == 60 or nr == 231:  # exit / exit_group
            exit_code[0] = a1 & 0xFF
            exited[0] = True
            uc.emu_stop()
            return
        elif nr == 61:  # wait4
            ret = handle_wait4(uc, a1, a2)
        elif nr == 62:  # kill
            kres = handle_kill(uc, a1, a2)
            if kres is None:
                return
            ret = kres
        elif nr == 63:  # uname
            ret = handle_uname(uc, a1)
        elif nr == 78:  # getdents
            ret = handle_getdents(uc, a1, a2, a3, is_64_dirent=False, long_sz=8)
        elif nr == 79:  # getcwd
            b = cwd.encode() + b"\x00"
            if len(b) <= a2:
                uc.mem_write(a1, b)
                ret = len(b)
            else:
                ret = -_ERANGE
        elif nr == 89:  # readlink
            ret = handle_readlink(uc, _read_cstr(uc, a1), a2, a3)
        elif nr == 96:  # gettimeofday
            now = time.time()
            uc.mem_write(a1, struct.pack("<qq", int(now), int((now % 1) * 1_000_000)))
            ret = 0
        elif nr in (102, 107):  # getuid / geteuid
            ret = uid
        elif nr in (104, 108):  # getgid / getegid
            ret = gid
        elif nr == 110:  # getppid
            ret = max(1, pid - 1)
        elif nr == 158:  # arch_prctl
            if a1 == 0x1002:  # ARCH_SET_FS
                uc.reg_write(UC_X86_REG_FS_BASE, a2)
                ret = 0
            else:
                ret = 0
        elif nr == 186:  # gettid
            ret = pid
        elif nr == 201:  # time
            t = int(time.time())
            if a1:
                uc.mem_write(a1, struct.pack("<q", t))
            ret = t
        elif nr == 217:  # getdents64
            ret = handle_getdents(uc, a1, a2, a3, is_64_dirent=True, long_sz=8)
        elif nr in (218, 273, 302, 334):  # set_tid_address / set_robust_list / prlimit64 / rseq
            ret = pid if nr == 218 else 0
        elif nr == 228:  # clock_gettime
            now = time.time()
            uc.mem_write(a2, struct.pack("<qq", int(now), int((now % 1) * 1_000_000_000)))
            ret = 0
        elif nr == 257:  # openat
            ret = handle_open(_read_cstr(uc, a2))
        elif nr == 262:  # newfstatat
            ret = handle_stat_path(uc, _read_cstr(uc, a2), a3, True)
        elif nr == 267:  # readlinkat
            ret = handle_readlink(uc, _read_cstr(uc, a2), a3, a4)
        elif nr == 318:  # getrandom
            n = max(0, min(a2, 4096))
            uc.mem_write(a1, (hashlib.sha512(b"h100-emu-rand").digest() * 64)[:n])
            ret = n
        else:
            log_sc(f"unimpl_x64:{nr}")
            ret = -_ENOSYS

        uc.reg_write(UC_X86_REG_RAX, ret & 0xFFFFFFFFFFFFFFFF)

    def dispatch_x86(uc: Any) -> None:
        nr = uc.reg_read(UC_X86_REG_EAX)
        a1 = uc.reg_read(UC_X86_REG_EBX)
        a2 = uc.reg_read(UC_X86_REG_ECX)
        a3 = uc.reg_read(UC_X86_REG_EDX)
        _a4 = uc.reg_read(UC_X86_REG_ESI)
        _a5 = uc.reg_read(UC_X86_REG_EDI)

        ret: int = -_ENOSYS
        if nr in (1, 252):  # exit / exit_group
            exit_code[0] = a1 & 0xFF
            exited[0] = True
            uc.emu_stop()
            return
        elif nr == 2:  # fork
            ret = handle_fork()
        elif nr == 3:  # read
            ret = handle_read(uc, a1, a2, a3)
        elif nr == 4:  # write
            ret = handle_write(uc, a1, a2, a3)
        elif nr == 5:  # open
            ret = handle_open(_read_cstr(uc, a1))
        elif nr == 6:  # close
            open_fds.pop(a1, None)
            ret = 0
        elif nr == 7:  # waitpid
            ret = handle_wait4(uc, a1, a2)
        elif nr == 13:  # time
            t = int(time.time())
            if a1:
                uc.mem_write(a1, struct.pack("<I", t))
            ret = t
        elif nr == 19:  # lseek
            ret = handle_lseek(a1, a2, a3, 32)
        elif nr == 20:  # getpid
            ret = pid
        elif nr in (24, 49, 199, 201):  # getuid / geteuid / getuid32 / geteuid32
            ret = uid
        elif nr == 33:  # access
            ret = handle_access(_read_cstr(uc, a1))
        elif nr == 37:  # kill
            kres = handle_kill(uc, a1, a2)
            if kres is None:
                return
            ret = kres
        elif nr in (47, 50, 200, 202):  # getgid / getegid / getgid32 / getegid32
            ret = gid
        elif nr == 45:  # brk
            ret = handle_brk(uc, a1)
        elif nr == 85:  # readlink
            ret = handle_readlink(uc, _read_cstr(uc, a1), a2, a3)
        elif nr in (106, 107, 195, 196):  # stat / lstat / stat64 / lstat64
            ret = handle_stat_path(uc, _read_cstr(uc, a1), a2, False)
        elif nr == 114:  # wait4
            ret = handle_wait4(uc, a1, a2)
        elif nr == 120:  # clone
            ret = handle_clone(uc, a1, a3)
        elif nr == 122:  # uname
            ret = handle_uname(uc, a1)
        elif nr == 141:  # getdents
            ret = handle_getdents(uc, a1, a2, a3, is_64_dirent=False, long_sz=4)
        elif nr == 146:  # writev
            total = 0
            for idx in range(min(a3, 32)):
                iov_base, iov_len = struct.unpack("<II", bytes(uc.mem_read(a2 + idx * 8, 8)))
                w = handle_write(uc, a1, iov_base, iov_len)
                if w < 0:
                    total = w
                    break
                total += w
            ret = total
        elif nr == 190:  # vfork
            ret = handle_fork()
        elif nr == 192:  # mmap2
            ret = handle_mmap(uc, a1, a2)
        elif nr in (197, 108):  # fstat64 / fstat
            if a1 in (0, 1, 2):
                uc.mem_write(a2, _build_stat64_x86(0))
                ret = 0
            elif a1 in open_fds:
                _, fdata, _, dir_entries = open_fds[a1]
                is_dir = dir_entries is not None
                uc.mem_write(a2, _build_stat64_x86(0 if is_dir else len(fdata), is_dir=is_dir))
                ret = 0
            else:
                ret = -_EBADF
        elif nr == 220:  # getdents64
            ret = handle_getdents(uc, a1, a2, a3, is_64_dirent=True, long_sz=4)
        elif nr == 295:  # openat
            ret = handle_open(_read_cstr(uc, a2))
        elif nr == 300:  # fstatat64
            ret = handle_stat_path(uc, _read_cstr(uc, a2), a3, False)
        elif nr == 305:  # readlinkat
            ret = handle_readlink(uc, _read_cstr(uc, a2), a3, _a4)
        elif nr == 359:  # socket
            if len(open_fds) >= MAX_OPEN_FDS:
                ret = -_EMFILE
            else:
                fd = next_fd[0]
                next_fd[0] += 1
                open_fds[fd] = ("socket", b"", 0, None)
                ret = fd
        elif nr == 362:  # connect
            try:
                target = _parse_sockaddr(bytes(uc.mem_read(a2, min(a3, 32))))
            except Exception:
                target = "bad_addr"
            if target and len(connects_log) < MAX_CONNECTS_LOG:
                connects_log.append(target)
            log_sc(f"connect:{target}")
            ret = -_ENETUNREACH
        else:
            log_sc(f"unimpl_x86:{nr}")
            ret = -_ENOSYS

        uc.reg_write(UC_X86_REG_EAX, ret & 0xFFFFFFFF)

    cpuid_profile = _resolve_cpuid_profile(cpu=cpu, vfiles=vfiles)

    def hook_cpuid(uc: Any, _user_data: Any) -> int:
        _spoof_cpuid(uc, is_64, cpuid_profile)
        return 1

    # Any guest pointer a syscall dereferences may be unmapped; Linux answers
    # EFAULT instead of killing the process, so do the same for every handler
    # (stat, readlink, read, uname, fstat, writev, getcwd, time, getrandom...).
    def hook_syscall(uc: Any, _user_data: Any) -> None:
        try:
            dispatch_x86_64(uc)
        except (UcError, struct.error):
            uc.reg_write(UC_X86_REG_RAX, -_EFAULT & 0xFFFFFFFFFFFFFFFF)

    def hook_intr(uc: Any, intno: int, _user_data: Any) -> None:
        if intno == 0x80:
            try:
                dispatch_x86(uc)
            except (UcError, struct.error):
                uc.reg_write(UC_X86_REG_EAX, -_EFAULT & 0xFFFFFFFF)
        else:
            uc.emu_stop()

    hooks: list[int] = []
    entry = e_entry + load_bias
    try:
        hooks.append(mu.hook_add(UC_HOOK_INSN, hook_cpuid, None, 1, 0, UC_X86_INS_CPUID))
        if is_64:
            hooks.append(
                mu.hook_add(UC_HOOK_INSN, hook_syscall, None, 1, 0, UC_X86_INS_SYSCALL)
            )
        else:
            hooks.append(mu.hook_add(UC_HOOK_INTR, hook_intr))

        try:
            mu.emu_start(entry, 0, timeout=timeout_us, count=max_insns)
        except UcError as exc:
            if not exited[0]:
                return EmuResult(
                    status="error",
                    exit_code=exit_code[0],
                    stdout=bytes(stdout_buf),
                    stderr=bytes(stderr_buf),
                    syscalls=syscalls_log,
                    connects=connects_log,
                    forks=fork_count[0],
                    kills=kills_log,
                    error=str(exc),
                )
    finally:
        for h in hooks:
            with contextlib.suppress(Exception):
                mu.hook_del(h)
        if hasattr(mu, "close"):
            mu.close()

    if exited[0]:
        return EmuResult(
            status="ok",
            exit_code=exit_code[0],
            stdout=bytes(stdout_buf),
            stderr=bytes(stderr_buf),
            syscalls=syscalls_log,
            connects=connects_log,
            forks=fork_count[0],
            kills=kills_log,
        )
    return EmuResult(
        status="timeout",
        exit_code=0,
        stdout=bytes(stdout_buf),
        stderr=bytes(stderr_buf),
        syscalls=syscalls_log,
        connects=connects_log,
        forks=fork_count[0],
        kills=kills_log,
        error="insn_or_time_limit",
    )


def emulate_via_socket(
    raw: bytes,
    *,
    argv: list[str],
    hostname: str,
    cwd: str,
    uid: int,
    gid: int,
    pid: int,
    vfiles: dict[str, bytes] | None = None,
    procs: list[dict[str, Any]] | None = None,
    cpu: dict[str, Any] | None = None,
    socket_path: str = DEFAULT_SOCKET_PATH,
    timeout: float = 2.5,
) -> EmuResult:
    """Send an ELF emulation request to the isolated cowrie-elf-emu daemon."""
    if not hasattr(socket, "AF_UNIX") or not os.path.exists(socket_path):
        return EmuResult("unsupported", error="daemon_unavailable")

    payload: dict[str, Any] = {
        "elf_b64": base64.b64encode(raw).decode("ascii"),
        "argv": argv,
        "hostname": hostname,
        "cwd": cwd,
        "uid": uid,
        "gid": gid,
        "pid": pid,
        "vfiles_b64": {
            k: base64.b64encode(v[:65536]).decode("ascii")
            for k, v in (vfiles or {}).items()
        },
    }
    if procs is not None:
        payload["procs"] = procs
    if cpu is not None:
        payload["cpu"] = cpu
    wire = json.dumps(payload).encode("utf-8") + b"\n"
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(socket_path)
        sock.sendall(wire)
        sock.shutdown(socket.SHUT_WR)
        chunks: list[bytes] = []
        total = 0
        while total < 512 * 1024:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        resp = json.loads(b"".join(chunks).decode("utf-8"))
        return EmuResult.from_dict(resp)
    except Exception as exc:
        return EmuResult("error", error=f"socket:{exc}")
    finally:
        sock.close()
