# SPDX-License-Identifier: BSD-3-Clause

"""
Plausible bytes for the system binaries the filesystem lists but does not
hold, and file(1)-style descriptions of ELF images.

The filesystem knows the size of /usr/bin/curl but not its contents. Serving
the same tiny stub ELF for every binary makes ``wc -c``, ``md5sum`` and
``head -c`` disagree with ``ls -l`` and gives every binary the same hash.
:func:`synthesize` builds, for a path and size, a deterministic image of
exactly that size laid out like a stripped, dynamically linked PIE (or shared
library) from an Ubuntu build: ELF and program headers, an interpreter, build
id and ABI notes, a dynamic string table naming the libraries and symbols the
binary would import, code-like text, rodata and section headers at the end.
The same path and size always give the same bytes.
"""

from __future__ import annotations

import hashlib
import posixpath
import random
import re
import struct
from collections import OrderedDict

# Images up to this size are built in full; past it, the image is cut short
# (only /usr/bin/docker{,d} and containerd are bigger). Bounds the work one
# read can cause.
MAX_SYNTH_SIZE = 20 * 1024 * 1024
# Recently built images are kept up to this many bytes in total.
_CACHE_BYTES = 24 * 1024 * 1024
_cache: OrderedDict[tuple[str, int, str], bytes] = OrderedDict()
_cache_size = 0

SHARED_LIBRARY = re.compile(r"\.so(\.\d+)*$")

_ARCHES = {
    # arch name prefix: (e_machine, interpreter, page size)
    "linux-x64-lsb": (0x3E, "/lib64/ld-linux-x86-64.so.2", 0x1000),
    "linux-aarch64-lsb": (0xB7, "/lib/ld-linux-aarch64.so.1", 0x10000),
}

_LIBRARIES = {
    "curl": ["libcurl.so.4", "libz.so.1"],
    "wget": [
        "libpcre2-8.so.0",
        "libuuid.so.1",
        "libidn2.so.0",
        "libssl.so.3",
        "libcrypto.so.3",
        "libz.so.1",
        "libpsl.so.5",
    ],
    "bash": ["libtinfo.so.6"],
    "ssh": ["libselinux.so.1", "libgssapi_krb5.so.2", "libcrypto.so.3", "libz.so.1"],
    "scp": ["libcrypto.so.3"],
    "sudo": ["libaudit.so.1", "libselinux.so.1", "libsudo_util.so.0"],
    "python3.10": ["libm.so.6", "libz.so.1", "libexpat.so.1"],
    "python3": ["libm.so.6", "libz.so.1", "libexpat.so.1"],
    "nvidia-smi": ["libpthread.so.0", "libm.so.6", "libdl.so.2"],
    "ls": ["libselinux.so.1"],
    "ps": ["libprocps.so.8", "libsystemd.so.0"],
    "top": ["libprocps.so.8", "libtinfo.so.6", "libsystemd.so.0"],
    "tar": ["libacl.so.1", "libselinux.so.1"],
    "gzip": [],
    "openssl": ["libssl.so.3", "libcrypto.so.3"],
    "git": ["libpcre2-8.so.0", "libz.so.1"],
    "systemctl": ["libsystemd-shared-249.so"],
}

_EXTRA_SYMBOLS = {
    "curl": [
        "curl_easy_init",
        "curl_easy_setopt",
        "curl_easy_perform",
        "curl_easy_getinfo",
        "curl_easy_cleanup",
        "curl_global_init",
        "curl_slist_append",
        "curl_version_info",
        "curl_easy_strerror",
        "CURL_OPENSSL_4",
    ],
    "wget": ["SSL_CTX_new", "SSL_connect", "pcre2_compile_8", "idn2_lookup_u8"],
    "bash": ["tgetent", "tgetstr", "tputs", "BC", "UP", "PC"],
    "ssh": ["EVP_CIPHER_CTX_new", "gss_init_sec_context", "inflate", "deflate"],
}

_COMMON_SYMBOLS = [
    "__cxa_finalize",
    "__libc_start_main",
    "_ITM_deregisterTMCloneTable",
    "_ITM_registerTMCloneTable",
    "__gmon_start__",
    "__stack_chk_fail",
    "__errno_location",
    "__fprintf_chk",
    "__printf_chk",
    "__snprintf_chk",
    "__memcpy_chk",
    "abort",
    "bindtextdomain",
    "calloc",
    "close",
    "dcgettext",
    "exit",
    "fclose",
    "fflush",
    "fileno",
    "fopen64",
    "fputs",
    "free",
    "fwrite",
    "getenv",
    "getopt_long",
    "isatty",
    "malloc",
    "memchr",
    "memcmp",
    "memcpy",
    "memmove",
    "memset",
    "nl_langinfo",
    "open64",
    "optarg",
    "optind",
    "read",
    "realloc",
    "setlocale",
    "sigaction",
    "stderr",
    "stdout",
    "strchr",
    "strcmp",
    "strerror",
    "strlen",
    "strncmp",
    "strrchr",
    "strtol",
    "textdomain",
    "write",
]

_GLIBC_VERSIONS = [
    "GLIBC_2.3",
    "GLIBC_2.14",
    "GLIBC_2.4",
    "GLIBC_2.33",
    "GLIBC_2.34",
    "GLIBC_2.3.4",
    "GLIBC_2.2.5",
]

_RODATA_STRINGS = [
    "Try '%s --help' for more information.\n",
    "Usage: %s [OPTION]... [FILE]...\n",
    "%s: option requires an argument -- '%c'\n",
    "%s: invalid option -- '%c'\n",
    "memory exhausted",
    "write error",
    "/usr/share/locale",
    "coreutils",
    "Report bugs to: %s\n",
    "standard output",
    "invalid argument",
    "%s: %s",
    "POSIXLY_CORRECT",
    "LC_ALL",
    "TERM",
    "HOME",
    "%lu",
    "%.*s",
]

_SECTION_NAMES = [
    "",
    ".interp",
    ".note.gnu.property",
    ".note.gnu.build-id",
    ".note.ABI-tag",
    ".gnu.hash",
    ".dynsym",
    ".dynstr",
    ".gnu.version",
    ".gnu.version_r",
    ".rela.dyn",
    ".rela.plt",
    ".init",
    ".plt",
    ".plt.got",
    ".plt.sec",
    ".text",
    ".fini",
    ".rodata",
    ".eh_frame_hdr",
    ".eh_frame",
    ".init_array",
    ".fini_array",
    ".data.rel.ro",
    ".dynamic",
    ".got",
    ".data",
    ".bss",
    ".gnu_debuglink",
    ".shstrtab",
]


def wants_synthesis(path: str, size: int, executable: bool) -> bool:
    """Whether a file with no stored contents should read as an ELF image:
    an executable, or a shared library by name."""
    if size <= 0:
        return False
    return executable or SHARED_LIBRARY.search(posixpath.basename(path)) is not None


def synthesize(path: str, size: int, arch: str) -> bytes | None:
    """A deterministic ELF image of ``size`` bytes (at most
    MAX_SYNTH_SIZE) for ``path``, or None for an architecture this module
    does not build."""
    spec = next((v for k, v in _ARCHES.items() if arch.startswith(k)), None)
    if spec is None or size <= 0:
        return None
    key = (path, size, arch)
    cached = _cache.get(key)
    if cached is not None:
        _cache.move_to_end(key)
        return cached
    image = _build(path, min(size, MAX_SYNTH_SIZE), spec)
    _remember(key, image)
    return image


def _sensor_seed() -> str:
    try:
        from cowrie.core.node_profile import veneer_profile

        return str(veneer_profile().get("seed") or "")
    except Exception:
        return ""


def _remember(key: tuple[str, int, str], image: bytes) -> None:
    global _cache_size
    if len(image) > _CACHE_BYTES // 4:
        return
    _cache[key] = image
    _cache_size += len(image)
    while _cache_size > _CACHE_BYTES and _cache:
        _, old = _cache.popitem(last=False)
        _cache_size -= len(old)


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def _build(path: str, size: int, spec: tuple[int, str, int]) -> bytes:
    machine, interp, page = spec
    name = posixpath.basename(path)
    library = SHARED_LIBRARY.search(name) is not None
    # The sensor's seed goes in too: an image computable from the public repo
    # alone would hand anyone a "known honeypot" hash for sha256sum to match.
    seed = hashlib.sha256(f"{_sensor_seed()}\0{path}\0{size}".encode("utf-8", "replace")).digest()
    rng = random.Random(seed)
    build_id = hashlib.sha1(b"build-id" + seed).digest()

    out = bytearray(size)

    def put(offset: int, data: bytes) -> None:
        if offset < size:
            out[offset : offset + len(data)] = data[: size - offset]

    # Dynamic string table: libraries, symbols, versions.
    base = name.split(".so")[0] if library else name
    libraries = [*_LIBRARIES.get(base, []), "libc.so.6"]
    symbols = [*_EXTRA_SYMBOLS.get(base, []), *_COMMON_SYMBOLS]
    dynstr = b"\0" + b"\0".join(
        s.encode() for s in [*libraries, *symbols, *_GLIBC_VERSIONS]
    ) + b"\0"
    nsyms = len(symbols) + 1

    # Layout. Offsets for small files collapse onto each other; put() then
    # simply keeps what fits.
    phnum = 11 if library else 13
    shnum = len(_SECTION_NAMES)
    shstrtab = b"\0".join(n.encode() for n in _SECTION_NAMES) + b"\0"
    debuglink = (build_id.hex()[2:] + ".debug").encode() + b"\0"
    debuglink = debuglink.ljust(_align(len(debuglink), 4), b"\0") + struct.pack(
        "<I", rng.getrandbits(32)
    )
    shoff = max(0, size - shnum * 64) & ~7
    tail = _align(len(debuglink) + len(shstrtab), 8)
    tail_start = max(0, shoff - tail)

    off_interp = 64 + phnum * 56
    off_prop = _align(off_interp + (0 if library else len(interp) + 1), 8)
    off_buildid = off_prop + 0x30
    off_abi = off_buildid + 0x24
    off_gnuhash = _align(off_abi + 0x20, 8)
    off_dynsym = _align(off_gnuhash + 0x24 + 8 * (nsyms // 4 + 1), 8)
    off_dynstr = off_dynsym + 24 * nsyms
    off_version = _align(off_dynstr + len(dynstr), 2)
    off_version_r = _align(off_version + 2 * nsyms, 8)
    off_rela = off_version_r + 0x50
    rela_size = 24 * (nsyms + 40)
    off_text_seg = _align(off_rela + rela_size, page)

    # Proportions of a typical stripped PIE: text, rodata, eh_frame, data.
    body = max(0, tail_start - off_text_seg)
    text_size = body * 58 // 100
    rodata_size = body * 22 // 100
    ehframe_size = body * 11 // 100
    off_text = off_text_seg
    off_rodata = _align(off_text + text_size, page)
    off_ehframe = off_rodata + rodata_size
    off_data = _align(off_ehframe + ehframe_size, page)
    off_data = min(off_data, tail_start)
    data_size = max(0, tail_start - off_data)
    vaddr_data = off_data + page

    # ELF header.
    e_type = 3  # ET_DYN: a PIE or a shared library
    entry = off_text + 0x40 + rng.randrange(0, max(1, min(text_size, 0x4000) // 16)) * 16
    put(
        0,
        b"\x7fELF\x02\x01\x01\x00"
        + bytes(8)
        + struct.pack(
            "<HHIQQQIHHHHHH",
            e_type,
            machine,
            1,
            entry,
            64,
            shoff,
            0,
            64,
            56,
            phnum,
            64,
            shnum,
            shnum - 1,
        ),
    )

    # Program headers.
    def phdr(p_type, flags, offset, filesz, vaddr=None, memsz=None, align=8):
        vaddr = offset if vaddr is None else vaddr
        memsz = filesz if memsz is None else memsz
        return struct.pack(
            "<IIQQQQQQ", p_type, flags, offset, vaddr, vaddr, filesz, memsz, align
        )

    headers = []
    if not library:
        headers.append(phdr(6, 4, 64, phnum * 56))  # PT_PHDR
        headers.append(phdr(3, 4, off_interp, len(interp) + 1, align=1))  # PT_INTERP
    headers += [
        phdr(1, 4, 0, off_rela + rela_size, align=page),  # LOAD r
        phdr(1, 5, off_text, text_size, align=page),  # LOAD r-x
        phdr(1, 4, off_rodata, rodata_size + ehframe_size, align=page),  # LOAD r
        phdr(1, 6, off_data, data_size, vaddr_data, data_size + 0x1000, page),  # LOAD rw-
        phdr(2, 6, off_data + 0x2E8, 0x1F0, vaddr_data + 0x2E8),  # PT_DYNAMIC
        phdr(4, 4, off_prop, 0x30),  # PT_NOTE
        phdr(4, 4, off_buildid, 0x44, align=4),  # PT_NOTE
        phdr(0x6474E553, 4, off_prop, 0x30),  # PT_GNU_PROPERTY
        phdr(0x6474E550, 4, off_ehframe, min(ehframe_size, 0x1000), align=4),
        phdr(0x6474E551, 6, 0, 0, 0, 0, 16),  # PT_GNU_STACK
        phdr(0x6474E552, 4, off_data, 0x2E8, vaddr_data, 0x2E8, 1),  # PT_GNU_RELRO
    ]
    put(64, b"".join(headers))

    if not library:
        put(off_interp, interp.encode() + b"\0")
    # .note.gnu.property: x86 feature IBT/SHSTK
    put(off_prop, struct.pack("<III4sIIII", 4, 0x20, 5, b"GNU\0", 0xC0000002, 4, 3, 0))
    put(off_buildid, struct.pack("<III4s", 4, 20, 3, b"GNU\0") + build_id)
    put(off_abi, struct.pack("<III4sIIII", 4, 16, 1, b"GNU\0", 0, 3, 2, 0))
    put(off_gnuhash, rng.randbytes(max(0, off_dynsym - off_gnuhash)))
    syms = bytearray(24)
    pos = 1 + sum(len(lib) + 1 for lib in libraries)
    for sym in symbols:
        syms += struct.pack("<IBBHQQ", pos, 0x12, 0, 0, 0, 0)
        pos += len(sym) + 1
    put(off_dynsym, bytes(syms))
    put(off_dynstr, dynstr)
    put(off_version, bytes(rng.choice((0, 2, 3, 4, 5)) for _ in range(2 * nsyms)))
    put(off_version_r, rng.randbytes(0x50))
    rela = bytearray()
    for i in range(nsyms + 40):
        rela += struct.pack("<QQq", off_data + 0x300 + 8 * i, 8, off_text + rng.randrange(0, max(1, text_size)))
    put(off_rela, bytes(rela))

    # .text: random code with function prologues and padding between them.
    if text_size:
        text = bytearray(rng.randbytes(text_size))
        cursor = 0
        while cursor < text_size - 16:
            text[cursor : cursor + 4] = b"\xf3\x0f\x1e\xfa"  # endbr64
            length = 48 + rng.randrange(0, 600)
            end = min(text_size, cursor + length)
            pad = rng.choice((b"\xc3", b"\xc3\x0f\x1f\x00", b"\xc3\x66\x0f\x1f\x44\x00\x00"))
            text[max(cursor + 4, end - len(pad)) : end] = pad[: end - max(cursor + 4, end - len(pad))]
            cursor = end
        put(off_text, bytes(text))

    # .rodata: format strings and mostly-zero tables.
    if rodata_size:
        strings = b"\0".join(s.encode() for s in _RODATA_STRINGS) + b"\0"
        rodata = bytearray(rodata_size)
        rodata[: len(strings)] = strings[:rodata_size]
        filler = rng.randbytes(rodata_size)
        for start in range(len(strings), rodata_size, 64):
            if rng.random() < 0.45:
                rodata[start : start + 64] = filler[start : start + 64]
        put(off_rodata, bytes(rodata))
    if ehframe_size:
        put(off_ehframe, rng.randbytes(ehframe_size))
    if data_size:
        data = bytearray(data_size)
        chunk = rng.randbytes(min(data_size, 0x2000))
        data[: len(chunk)] = chunk
        put(off_data, bytes(data))

    # .gnu_debuglink, .shstrtab and the section headers close the file.
    put(tail_start, debuglink + shstrtab)
    sections = [bytes(64)]
    layout = {
        ".interp": (1, 2, off_interp, len(interp) + 1 if not library else 0),
        ".note.gnu.property": (7, 2, off_prop, 0x30),
        ".note.gnu.build-id": (7, 2, off_buildid, 0x24),
        ".note.ABI-tag": (7, 2, off_abi, 0x20),
        ".gnu.hash": (0x6FFFFFF6, 2, off_gnuhash, off_dynsym - off_gnuhash),
        ".dynsym": (11, 2, off_dynsym, 24 * nsyms),
        ".dynstr": (3, 2, off_dynstr, len(dynstr)),
        ".gnu.version": (0x6FFFFFFF, 2, off_version, 2 * nsyms),
        ".gnu.version_r": (0x6FFFFFFE, 2, off_version_r, 0x50),
        ".rela.dyn": (4, 2, off_rela, rela_size - 24 * 40),
        ".rela.plt": (4, 0x42, off_rela + rela_size - 24 * 40, 24 * 40),
        ".init": (1, 6, off_text, 0x1B),
        ".plt": (1, 6, off_text + 0x20, 0x290),
        ".plt.got": (1, 6, off_text + 0x2B0, 0x10),
        ".plt.sec": (1, 6, off_text + 0x2C0, 0x280),
        ".text": (1, 6, off_text + 0x540, max(0, text_size - 0x560)),
        ".fini": (1, 6, off_text + text_size - 0x10, 0xD),
        ".rodata": (1, 2, off_rodata, rodata_size),
        ".eh_frame_hdr": (1, 2, off_ehframe, min(ehframe_size, 0x1000)),
        ".eh_frame": (1, 2, off_ehframe + 0x1000, max(0, ehframe_size - 0x1000)),
        ".init_array": (14, 3, off_data, 8),
        ".fini_array": (15, 3, off_data + 8, 8),
        ".data.rel.ro": (1, 3, off_data + 0x10, 0x2D8),
        ".dynamic": (6, 3, off_data + 0x2E8, 0x1F0),
        ".got": (1, 3, off_data + 0x4D8, 0x328),
        ".data": (1, 3, off_data + 0x800, max(0, data_size - 0x800)),
        ".bss": (8, 3, off_data + data_size, 0x1000),
        ".gnu_debuglink": (1, 0, tail_start, len(debuglink)),
        ".shstrtab": (3, 0, tail_start + len(debuglink), len(shstrtab)),
    }
    name_offsets = {}
    pos = 0
    for section in _SECTION_NAMES:
        name_offsets[section] = pos
        pos += len(section) + 1
    for section in _SECTION_NAMES[1:]:
        sh_type, flags, offset, length = layout[section]
        addr = offset + (page if flags & 1 and offset >= off_data else 0) if flags & 2 else 0
        link = 7 if section in (".dynsym", ".gnu.hash", ".gnu.version_r", ".dynamic") else 0
        if section in (".rela.dyn", ".rela.plt", ".gnu.version"):
            link = 6
        entsize = {11: 24, 4: 24, 6: 16}.get(sh_type, 0)
        sections.append(
            struct.pack(
                "<IIQQQQIIQQ",
                name_offsets[section],
                sh_type,
                flags,
                addr,
                offset,
                length,
                link,
                1 if section == ".dynsym" else 0,
                8 if sh_type in (11, 4, 6, 14, 15) or section == ".got" else 1,
                entsize,
            )
        )
    put(shoff, b"".join(sections))
    return bytes(out)


_MACHINES = {
    0x02: "SPARC",
    0x03: "Intel 80386",
    0x08: "MIPS",
    0x14: "PowerPC",
    0x15: "64-bit PowerPC or cisco 7500",
    0x16: "IBM S/390",
    0x28: "ARM",
    0x2B: "SPARC V9",
    0x32: "IA-64",
    0x3E: "x86-64",
    0xB7: "ARM aarch64",
    0xF3: "UCB RISC-V",
    0x102: "LoongArch",
}

_OSABI = {0: "SYSV", 3: "GNU/Linux", 9: "FreeBSD"}


def describe(raw: bytes) -> str:
    """What file(1) says about an ELF image, as far as its headers tell."""
    generic = "ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked"
    try:
        bits = {1: 32, 2: 64}[raw[4]]
        endian = {1: "<", 2: ">"}[raw[5]]
    except (IndexError, KeyError):
        return "ELF, unknown class" if len(raw) > 4 else generic
    order = "LSB" if endian == "<" else "MSB"
    try:
        if bits == 64:
            (e_type, machine, _, _, phoff, shoff, flags, _, phentsize, phnum,
             shentsize, shnum, _) = struct.unpack_from(endian + "HHIQQQIHHHHHH", raw, 16)
        else:
            (e_type, machine, _, _, phoff, shoff, flags, _, phentsize, phnum,
             shentsize, shnum, _) = struct.unpack_from(endian + "HHIIIIIHHHHHH", raw, 16)
    except struct.error:
        return f"ELF {bits}-bit {order} *unknown arch 0x0* (SYSV)"

    interp = None
    dynamic = False
    build_id = None
    abi = None
    for i in range(min(phnum, 64)):
        base = phoff + i * phentsize
        try:
            if bits == 64:
                p_type, _, p_offset, _, _, p_filesz = struct.unpack_from(
                    endian + "IIQQQQ", raw, base
                )
            else:
                p_type, p_offset, _, _, p_filesz = struct.unpack_from(
                    endian + "IIIII", raw, base
                )
        except struct.error:
            break
        if p_type == 3:
            interp = raw[p_offset : p_offset + p_filesz].split(b"\0")[0].decode(
                "latin-1"
            )
        elif p_type == 2:
            dynamic = True
        elif p_type == 4:
            pos, end = p_offset, min(len(raw), p_offset + p_filesz)
            while pos + 12 <= end:
                namesz, descsz, n_type = struct.unpack_from(endian + "III", raw, pos)
                name_at = pos + 12
                desc_at = name_at + _align(namesz, 4)
                owner = raw[name_at : name_at + namesz].rstrip(b"\0")
                desc = raw[desc_at : desc_at + descsz]
                if owner == b"GNU" and n_type == 3:
                    build_id = desc.hex()
                elif owner == b"GNU" and n_type == 1 and len(desc) >= 16:
                    os_id, major, minor, sub = struct.unpack_from(endian + "IIII", desc)
                    if os_id == 0:
                        abi = f"for GNU/Linux {major}.{minor}.{sub}"
                pos = desc_at + _align(descsz, 4)

    if e_type == 2:
        kind = "executable"
    elif e_type == 3:
        kind = "pie executable" if interp else "shared object"
    elif e_type == 1:
        kind = "relocatable"
    elif e_type == 4:
        kind = "core file"
    else:
        kind = "*unknown type*"

    arch = _MACHINES.get(machine, f"*unknown arch 0x{machine:x}*")
    version = f"version 1 ({_OSABI.get(raw[7], 'SYSV')})"
    if machine == 0x28 and (flags >> 24) == 5:
        version = "EABI5 " + version
    parts = [f"ELF {bits}-bit {order} {kind}", arch, version]
    if e_type in (2, 3):
        if interp or dynamic:
            parts.append("dynamically linked" if interp or e_type == 2 else "dynamically linked")
        else:
            parts.append("static-pie linked" if e_type == 3 else "statically linked")
    if interp:
        parts.append(f"interpreter {interp}")
    if build_id:
        parts.append(f"BuildID[sha1]={build_id}")
    if abi:
        parts.append(abi)

    if e_type != 4:
        if not shoff or not shnum:
            parts.append("no section header")
        else:
            symtab = False
            for i in range(min(shnum, 4096)):
                try:
                    sh_type = struct.unpack_from(endian + "I", raw, shoff + i * shentsize + 4)[0]
                except struct.error:
                    break
                if sh_type == 2:
                    symtab = True
                    break
            parts.append("not stripped" if symtab else "stripped")
    return ", ".join(parts)
