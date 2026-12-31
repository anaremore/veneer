"""Procedural, seed-varied honeyfs decoys.

The public repo's ``honeyfs/`` is only a skeleton. Every file an attacker would
read to fingerprint a deployment after login (histories, dotenv files, cloud
credentials, inventories, launch scripts, datasets, model directories, account
databases, logs, /proc snapshots) is synthesised here from the resolved profile
and its seed, so no two deployments share decoy filenames, contents, or hashes.
"""

from __future__ import annotations

import base64
import hashlib
import json
import random
import shutil
import struct
from datetime import datetime
from pathlib import Path
from typing import Any

from veneer.entropy import _REGIONS, home_dir, model_meta, model_slug, rng_for
from veneer.hostmodel import (
    mem_total_kb,
    nfs_mount,
    render_partitions,
    root_fs_type,
    tcp_listeners,
    team_name,
)
from veneer.procs import (
    _tz,
    docker_installed,
    has_nvswitch,
    is_dgx,
    os_family,
    persistenced_user,
    python_bin,
)

# Static, repo-wide decoys of the base template (paths relative to honeyfs/,
# before the default ``mladmin`` home is renamed). They are always removed and
# replaced by seed-varied equivalents.
STATIC_DECOY_PATHS: tuple[str, ...] = (
    "home/mladmin/cluster_inventory.yaml",
    "home/mladmin/deploy_vllm.sh",
    "home/mladmin/.bash_history",
    "home/mladmin/.env",
    "home/mladmin/.ssh",
    "home/mladmin/.cache",
    "home/nvidia",
    "home/ubuntu",
    "mnt",
    "raid",
    "root/.bash_history",
    "root/launch_fsdp_benchmark.sh",
    "root/README-DGX-MAINTENANCE.txt",
    "root/.aws",
    "root/.ssh",
    "etc/systemd/system/autossh-wan-ingress.service",
    "etc/wireguard",
    "etc/motd",
    "etc/slurm",
    "etc/fstab",
    "etc/dgx-release",
    "etc/lsb-release",
    "etc/debian_version",
    "etc/issue",
    "etc/issue.net",
    "etc/apt",
    "etc/passwd",
    "etc/group",
    "etc/shadow",
    "var/log/auth.log",
    "usr/local/cuda-12.4",
    "proc/version",
    "proc/cmdline",
    "proc/mounts",
    "proc/partitions",
    "proc/loadavg",
    "proc/net/tcp",
    "sys/devices/virtual/dmi/id",
    "etc/ssh/sshd_config",
)

_B64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_FIRST = ("alex", "sam", "jordan", "priya", "wei", "maria", "omar", "lena", "raj", "kenji",
          "nina", "tomas", "ana", "li", "david", "sara", "ivan", "fatima", "chris", "mei")
_LAST = ("chen", "kumar", "garcia", "patel", "kim", "nguyen", "wang", "mueller", "rossi",
         "silva", "novak", "tanaka", "okafor", "haddad", "larsen", "moreau", "singh", "ito")


def purge_static_decoys(honeyfs: Path) -> None:
    for rel in STATIC_DECOY_PATHS:
        p = honeyfs / rel
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p)
        elif p.exists() or p.is_symlink():
            p.unlink()


def write_tree(honeyfs: Path, files: dict[str, bytes]) -> None:
    """Write generated files below ``honeyfs``; any path resolving outside it is an error."""
    root = honeyfs.resolve()
    for rel, data in files.items():
        out = (root / rel.lstrip("/")).resolve()
        if not out.is_relative_to(root):
            raise ValueError(f"decoy path escapes honeyfs root: {rel!r}")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)


# ---------------------------------------------------------------- helpers ---
def _hex(rng: random.Random, n: int) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(n))


def _alnum(rng: random.Random, n: int) -> str:
    return "".join(rng.choice(_B64[2:]) for _ in range(n))


def _uuid(rng: random.Random) -> str:
    h = _hex(rng, 32)
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-{rng.choice('89ab')}{h[17:20]}-{h[20:]}"


def _ed25519_pub(rng: random.Random, comment: str) -> str:
    blob = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + rng.randbytes(32)
    return f"ssh-ed25519 {base64.b64encode(blob).decode()} {comment}".rstrip()


def ssh_fingerprint(pubkey_line: str) -> str:
    """``SHA256:...`` fingerprint of an OpenSSH public key line, as ``ssh-keygen -lf`` prints it."""
    blob = base64.b64decode(pubkey_line.split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def _yescrypt(rng: random.Random) -> str:
    salt = "".join(rng.choice(_B64) for _ in range(22))
    digest = "".join(rng.choice(_B64) for _ in range(43))
    return f"$y$j9T${salt}${digest}"


def _sha512crypt(rng: random.Random) -> str:
    salt = "".join(rng.choice(_B64[2:]) for _ in range(16))
    digest = "".join(rng.choice(_B64) for _ in range(86))
    return f"$6${salt}${digest}"


def peer_hostnames(hostname: str, n: int = 3) -> list[str]:
    """Same derivation as cowrie.commands.hwprofile.peer_hostnames."""
    stem = hostname.rstrip("0123456789")
    digits = hostname[len(stem):]
    if digits:
        width, base = len(digits), int(digits)
        return [f"{stem}{base + i:0{width}d}" for i in range(1, n + 1)]
    return [f"{hostname}-{i:02d}" for i in range(2, n + 2)]


def _peer_ips(internal_ip: str, n: int = 3) -> list[str]:
    head, _, last = internal_ip.rpartition(".")
    base = int(last) if last.isdigit() else 10
    return [f"{head}.{(base + i - 1) % 250 + 2}" for i in range(1, n + 1)]


def _js(obj: Any) -> bytes:
    return (json.dumps(obj, indent=2) + "\n").encode()


def _txt(s: str) -> bytes:
    return s.encode()


# ----------------------------------------------------------- the generator --
class _Ctx:
    def __init__(self, profile: dict[str, Any], procs: list[dict[str, Any]], now: float) -> None:
        self.p = profile
        self.procs = procs
        self.now = now
        self.seed = profile["seed"]
        self.ident = profile["identity"]
        self.hw = profile["hardware"]
        self.gpu = self.hw["gpu"]
        self.svc = profile["services"]
        self.vllm = self.svc["vllm"]
        self.can = profile["canaries"]
        self.os = profile["os"]
        self.fam = os_family(profile)
        self.admin = self.ident["admin_user"]
        self.host = self.ident["hostname"]
        self.domain = self.ident["domain"]
        self.has_gpu = bool(self.gpu["enabled"])
        self.docker = docker_installed(profile)
        self.peers = peer_hostnames(self.host)
        self.peer_ips = _peer_ips(self.ident["internal_ip"])
        self.tz = _tz(self.ident.get("timezone", "UTC"))
        r = self.rng("org")
        self.team = team_name(profile)
        self.region = r.choice(_REGIONS)
        self.bucket = f"{self.team}-{r.choice(('artifacts', 'models', 'datasets', 'backups', 'ckpt', 'exports'))}-{_hex(r, 6)}"
        self.home = home_dir(self.admin)
        self.root_uuid = _uuid(self.rng("root-uuid"))
        self.nfs = nfs_mount(profile)
        self.uids: dict[str, int] = {}  # filled by _accounts
        self.admin_keys: list[str] = []  # filled by _ssh_material
        self.files: dict[str, bytes] = {}
        self.slug = model_slug(self.vllm["primary_model"])
        self.model_root = self.vllm["model_path"].rsplit("/", 1)[0] or "/opt/models"
        self.extra_users: list[str] = []
        self.dataset_dir = self.nfs.mountpoint if self.nfs else ""

    def rng(self, domain: str) -> random.Random:
        return rng_for(self.seed, f"decoy:{domain}")

    def put(self, path: str, data: bytes | str) -> None:
        self.files[path.lstrip("/")] = data.encode() if isinstance(data, str) else data

    def proc_pid(self, needle: str, default: int) -> int:
        for row in self.procs:
            if needle in str(row["COMMAND"]):
                return int(row["PID"])
        return default


def generate_decoys(
    profile: dict[str, Any], procs: list[dict[str, Any]], now: float, skel: dict[str, bytes]
) -> dict[str, bytes]:
    """Return {honeyfs-relative path: bytes} for every procedural decoy file."""
    c = _Ctx(profile, procs, now)
    _accounts(c, skel)
    _os_files(c)
    _proc_files(c)
    _proc_sys(c)
    _ssh_material(c)
    _secrets(c)
    _model_and_data(c)
    _work_files(c)
    _cluster_files(c)
    _histories(c)
    _auth_log(c)
    return c.files


# ---------------------------------------------------------------- accounts --
def _accounts(c: _Ctx, skel: dict[str, bytes]) -> None:
    r = c.rng("accounts")
    nolog = "/sbin/nologin" if c.fam == "rhel" else "/usr/sbin/nologin"
    if c.fam == "rhel":
        users = [
            ("root", 0, 0, "root", "/root", "/bin/bash"), ("bin", 1, 1, "bin", "/bin", nolog),
            ("daemon", 2, 2, "daemon", "/sbin", nolog), ("adm", 3, 4, "adm", "/var/adm", nolog),
            ("lp", 4, 7, "lp", "/var/spool/lpd", nolog), ("sync", 5, 0, "sync", "/sbin", "/bin/sync"),
            ("shutdown", 6, 0, "shutdown", "/sbin", "/sbin/shutdown"),
            ("halt", 7, 0, "halt", "/sbin", "/sbin/halt"), ("mail", 8, 12, "mail", "/var/spool/mail", nolog),
            ("operator", 11, 0, "operator", "/root", nolog), ("games", 12, 100, "games", "/usr/games", nolog),
            ("ftp", 14, 50, "FTP User", "/var/ftp", nolog),
            ("nobody", 65534, 65534, "Kernel Overflow User", "/", nolog),
            ("dbus", 81, 81, "System message bus", "/", nolog),
            ("systemd-coredump", 999, 997, "systemd Core Dumper", "/", nolog),
            ("polkitd", 998, 996, "User for polkitd", "/", nolog),
            ("tss", 59, 59, "Account used for TPM access", "/dev/null", nolog),
            ("chrony", 997, 994, "chrony system user", "/var/lib/chrony", nolog),
            ("sshd", 74, 74, "Privilege-separated SSH", "/usr/share/empty.sshd", nolog),
        ]
        sys_next, sys_gid = 990, 990
    else:
        users = [
            ("root", 0, 0, "root", "/root", "/bin/bash"), ("daemon", 1, 1, "daemon", "/usr/sbin", nolog),
            ("bin", 2, 2, "bin", "/bin", nolog), ("sys", 3, 3, "sys", "/dev", nolog),
            ("sync", 4, 65534, "sync", "/bin", "/bin/sync"), ("games", 5, 60, "games", "/usr/games", nolog),
            ("man", 6, 12, "man", "/var/cache/man", nolog), ("lp", 7, 7, "lp", "/var/spool/lpd", nolog),
            ("mail", 8, 8, "mail", "/var/mail", nolog), ("news", 9, 9, "news", "/var/spool/news", nolog),
            ("uucp", 10, 10, "uucp", "/var/spool/uucp", nolog), ("proxy", 13, 13, "proxy", "/bin", nolog),
            ("www-data", 33, 33, "www-data", "/var/www", nolog),
            ("backup", 34, 34, "backup", "/var/backups", nolog),
            ("list", 38, 38, "Mailing List Manager", "/var/list", nolog),
            ("irc", 39, 39, "ircd", "/run/ircd", nolog),
        ]
        if c.fam == "ubuntu" and c.os["version_id"] == "22.04":
            users.append(("gnats", 41, 41, "Gnats Bug-Reporting System (admin)", "/var/lib/gnats", nolog))
        users.append(("nobody", 65534, 65534, "nobody", "/nonexistent", nolog))
        if c.fam == "debian":
            users += [
                ("_apt", 42, 65534, "", "/nonexistent", nolog),
                ("systemd-network", 998, 998, "systemd Network Management", "/", nolog),
                ("systemd-timesync", 997, 997, "systemd Time Synchronization", "/", nolog),
                ("messagebus", 100, 107, "", "/nonexistent", nolog),
                ("sshd", 101, 65534, "", "/run/sshd", nolog),
            ]
            sys_next, sys_gid = 102, 109
        else:
            users += [
                ("_apt", 100, 65534, "", "/nonexistent", nolog),
                ("systemd-network", 101, 102, "systemd Network Management,,,", "/run/systemd", nolog),
                ("systemd-resolve", 102, 103, "systemd Resolver,,,", "/run/systemd", nolog),
                ("messagebus", 103, 104, "", "/nonexistent", nolog),
                ("systemd-timesync", 104, 105, "systemd Time Synchronization,,,", "/run/systemd", nolog),
                ("pollinate", 105, 1, "", "/var/cache/pollinate", "/bin/false"),
                ("sshd", 106, 65534, "", "/run/sshd", nolog),
                ("syslog", 107, 113, "", "/home/syslog", nolog),
                ("uuidd", 108, 114, "", "/run/uuidd", nolog),
                ("tcpdump", 109, 115, "", "/nonexistent", nolog),
                ("tss", 110, 116, "TPM software stack,,,", "/var/lib/tpm", "/bin/false"),
                ("landscape", 111, 117, "", "/var/lib/landscape", nolog),
                ("fwupd-refresh", 112, 118, "fwupd-refresh user,,,", "/run/systemd", nolog),
            ]
            sys_next, sys_gid = 113, 119
    if c.has_gpu:
        pu = persistenced_user(c.p)
        users.append((pu, sys_next, sys_gid, "NVIDIA Persistence Daemon,,,",
                      "/var/run/nvidia-persistenced", nolog))
        if c.svc["dcgm"]["enabled"]:
            users.append(("nvidia-dcgm", sys_next + 1, sys_gid + 1, "NVIDIA DCGM Service,,,",
                          "/var/lib/nvidia-dcgm", nolog))
    if c.svc["ollama"]["enabled"]:
        ollama_id = 995 if c.fam == "rhel" else 996
        users.append(("ollama", ollama_id, ollama_id, "", "/usr/share/ollama", "/bin/false"))

    gecos_pool = ("", f"{c.team.upper()} Admin,,,", "Cluster Admin,,,", "Ops,,,",
                  f"{c.admin},,,", "Service Account,,,", "Administrator,,,")
    if c.admin != "root":
        users.append((c.admin, 1000, 1000, r.choice(gecos_pool), c.home, "/bin/bash"))
    humans = [c.admin] if c.admin != "root" else []
    n_extra = r.choice((0, 0, 1, 1, 2)) if c.has_gpu else r.choice((0, 0, 0, 1))
    if c.fam == "ubuntu" and c.admin != "ubuntu" and r.random() < 0.3:
        c.extra_users.append("ubuntu")
    while len(c.extra_users) < n_extra + (1 if "ubuntu" in c.extra_users else 0):
        name = f"{r.choice(_FIRST)[0]}{r.choice(_LAST)}"
        if name not in c.extra_users and name != c.admin:
            c.extra_users.append(name)
    for i, name in enumerate(c.extra_users, start=1):
        gecos = "Ubuntu,,," if name == "ubuntu" else f"{name[0].upper()}. {name[1:].title()},,,"
        users.append((name, 1000 + i, 1000 + i, gecos, f"/home/{name}", "/bin/bash"))
        humans.append(name)
        for fname, data in skel.items():
            c.put(f"home/{name}/{fname}", data)

    c.uids = {u: uid for u, uid, *_ in users}
    c.put("etc/passwd", "".join(f"{u}:x:{uid}:{gid}:{g}:{h}:{s}\n" for u, uid, gid, g, h, s in users))

    # /etc/group: system groups, service groups, then per-user private groups.
    admin_grp = "wheel" if c.fam == "rhel" else "sudo"
    groups: list[tuple[str, int, list[str]]] = []
    if c.fam == "rhel":
        base = [("root", 0), ("bin", 1), ("daemon", 2), ("sys", 3), ("adm", 4), ("tty", 5),
                ("disk", 6), ("lp", 7), ("mem", 8), ("kmem", 9), ("wheel", 10), ("cdrom", 11),
                ("mail", 12), ("man", 15), ("dialout", 18), ("floppy", 19), ("games", 20),
                ("tape", 33), ("video", 39), ("ftp", 50), ("lock", 54), ("audio", 63),
                ("users", 100), ("nobody", 65534), ("utmp", 22), ("utempter", 35),
                ("input", 999), ("kvm", 36), ("render", 998), ("systemd-journal", 190),
                ("dbus", 81), ("polkitd", 996), ("tss", 59), ("chrony", 994), ("sshd", 74)]
    else:
        base = [("root", 0), ("daemon", 1), ("bin", 2), ("sys", 3), ("adm", 4), ("tty", 5),
                ("disk", 6), ("lp", 7), ("mail", 8), ("news", 9), ("uucp", 10), ("man", 12),
                ("proxy", 13), ("kmem", 15), ("dialout", 20), ("fax", 21), ("voice", 22),
                ("cdrom", 24), ("floppy", 25), ("tape", 26), ("sudo", 27), ("audio", 29),
                ("dip", 30), ("www-data", 33), ("backup", 34), ("operator", 37), ("list", 38),
                ("irc", 39), ("src", 40), ("shadow", 42), ("utmp", 43), ("video", 44),
                ("sasl", 45), ("plugdev", 46), ("staff", 50), ("games", 60), ("users", 100),
                ("nogroup", 65534)]
        if c.fam == "ubuntu":
            if c.os["version_id"] == "22.04":
                base.append(("gnats", 41))
            base += [("systemd-journal", 101), ("systemd-network", 102), ("systemd-resolve", 103),
                     ("messagebus", 104), ("systemd-timesync", 105), ("input", 106), ("sgx", 107),
                     ("kvm", 108), ("render", 109), ("lxd", 110), ("_ssh", 111), ("crontab", 112),
                     ("syslog", 113), ("uuidd", 114), ("tcpdump", 115), ("tss", 116),
                     ("landscape", 117), ("fwupd-refresh", 118)]
        else:
            base += [("systemd-journal", 999), ("systemd-network", 998), ("systemd-timesync", 997),
                     ("input", 101), ("sgx", 102), ("kvm", 103), ("render", 104), ("crontab", 105),
                     ("netdev", 106), ("messagebus", 107), ("_ssh", 108)]
    for name, gid in base:
        groups.append((name, gid, []))
    for u, _uid, gid, *_ in users:
        service = 990 <= gid < 65534 and u not in c.extra_users and u != c.admin
        service = service or (c.has_gpu and u in (persistenced_user(c.p), "nvidia-dcgm"))
        if service and not any(g[0] == u for g in groups):
            groups.append((u, gid, []))
    if c.docker:
        groups.append(("docker", 995 if c.fam != "rhel" else 989, []))
    human_gids = {u: gid for u, _uid, gid, *_ in users if u in humans}
    for name in humans:
        groups.append((name, human_gids[name], []))
    members = {g: [] for g, _gid, _m in groups}
    for i, h in enumerate(humans):
        wanted = ["adm", admin_grp, "plugdev"] if i == 0 else (["video"] if r.random() < 0.5 else [])
        if c.has_gpu:
            wanted += ["video", "render"]
        if c.docker and (i == 0 or r.random() < 0.6):
            wanted.append("docker")
        if c.fam == "ubuntu" and i == 0:
            wanted += ["cdrom", "dip", "lxd"]
        for g in dict.fromkeys(wanted):
            if g in members:
                members[g].append(h)
    if c.fam == "ubuntu":
        members["adm"].insert(0, "syslog")
    if c.svc["ollama"]["enabled"]:
        for g in ("video", "render"):
            if g in members:
                members[g].append("ollama")
    c.put("etc/group", "".join(f"{g}:x:{gid}:{','.join(members[g])}\n" for g, gid, _m in groups))

    # /etc/shadow: per-seed hashes and password-change days.
    day0 = int(c.os["fs_ctime"]) // 86400
    lines = []
    for u, uid, *_ in users:
        if uid == 0:
            pw = "!" if c.fam == "ubuntu" else (_sha512crypt(r) if c.fam == "rhel" else _yescrypt(r))
            lines.append(f"root:{pw}:{day0 + r.randint(0, 3)}:0:99999:7:::")
        elif uid >= 1000 and uid < 65534:
            pw = _sha512crypt(r) if c.fam == "rhel" else _yescrypt(r)
            lines.append(f"{u}:{pw}:{day0 + r.randint(1, 60)}:0:99999:7:::")
        elif uid < 100 and c.fam != "rhel":
            lines.append(f"{u}:*:{day0 - r.randint(30, 200)}:0:99999:7:::")
        else:
            lines.append(f"{u}:{'!!' if c.fam == 'rhel' else '!*'}:{day0 + r.randint(0, 2)}::::::")
    c.put("etc/shadow", "\n".join(lines) + "\n")


# ---------------------------------------------------------------- OS files --
def _os_files(c: _Ctx) -> None:
    r = c.rng("os")
    pretty = c.os["pretty_name"]
    codename = c.os.get("version_codename") or ""
    if c.fam == "ubuntu":
        c.put("etc/lsb-release", f"DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE={c.os['version_id']}\n"
              f"DISTRIB_CODENAME={codename}\nDISTRIB_DESCRIPTION=\"{pretty}\"\n")
        c.put("etc/debian_version", "bookworm/sid\n" if codename == "jammy" else "trixie/sid\n")
        c.put("etc/issue", f"{pretty} \\n \\l\n\n")
        c.put("etc/issue.net", f"{pretty}\n")
        mirror = r.choice(("http://archive.ubuntu.com/ubuntu", "http://us.archive.ubuntu.com/ubuntu",
                           "http://de.archive.ubuntu.com/ubuntu", "http://mirrors.edge.kernel.org/ubuntu"))
        if codename == "jammy":
            c.put("etc/apt/sources.list", "".join(
                f"deb {mirror} {s} main restricted universe multiverse\n"
                for s in ("jammy", "jammy-updates", "jammy-backports")
            ) + "deb http://security.ubuntu.com/ubuntu jammy-security main restricted universe multiverse\n")
        else:
            c.put("etc/apt/sources.list", "# Ubuntu sources have moved to /etc/apt/sources.list.d/ubuntu.sources\n")
            c.put("etc/apt/sources.list.d/ubuntu.sources",
                  f"Types: deb\nURIs: {mirror}\nSuites: {codename} {codename}-updates {codename}-backports\n"
                  "Components: main restricted universe multiverse\n"
                  "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n\n"
                  "Types: deb\nURIs: http://security.ubuntu.com/ubuntu\n"
                  f"Suites: {codename}-security\nComponents: main restricted universe multiverse\n"
                  "Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n")
        if c.has_gpu:
            rel = c.os["version_id"].replace(".", "")
            c.put(f"etc/apt/sources.list.d/cuda-ubuntu{rel}-x86_64.list",
                  "deb [signed-by=/usr/share/keyrings/cuda-archive-keyring.gpg] "
                  f"https://developer.download.nvidia.com/compute/cuda/repos/ubuntu{rel}/x86_64/ /\n")
        if c.docker:
            c.put("etc/apt/sources.list.d/docker.list",
                  "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] "
                  f"https://download.docker.com/linux/ubuntu {codename} stable\n")
    elif c.fam == "debian":
        c.put("etc/debian_version", f"12.{r.choice((7, 8, 8, 9))}\n")
        c.put("etc/issue", "Debian GNU/Linux 12 \\n \\l\n\n")
        c.put("etc/issue.net", "Debian GNU/Linux 12\n")
        mirror = r.choice(("http://deb.debian.org/debian", "http://ftp.us.debian.org/debian",
                           "http://ftp.de.debian.org/debian", "http://mirrors.kernel.org/debian"))
        c.put("etc/apt/sources.list",
              f"deb {mirror}/ bookworm main non-free-firmware\n"
              f"deb-src {mirror}/ bookworm main non-free-firmware\n\n"
              "deb http://security.debian.org/debian-security bookworm-security main non-free-firmware\n"
              "deb-src http://security.debian.org/debian-security bookworm-security main non-free-firmware\n\n"
              f"deb {mirror}/ bookworm-updates main non-free-firmware\n"
              f"deb-src {mirror}/ bookworm-updates main non-free-firmware\n")
        if c.docker:
            c.put("etc/apt/sources.list.d/docker.list",
                  "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] "
                  "https://download.docker.com/linux/debian bookworm stable\n")
    else:
        rel = f"Rocky Linux release {c.os['version_id']} (Blue Onyx)\n"
        c.put("etc/redhat-release", rel)
        c.put("etc/rocky-release", rel)
        c.put("etc/system-release", rel)
        c.put("etc/issue", "\\S\nKernel \\r on an \\m\n\n")
        c.put("etc/issue.net", "\\S\nKernel \\r on an \\m\n")

    # DMI identity (matches dmidecode / lscpu personas)
    manu = str(c.hw.get("manufacturer", ""))
    low = manu.lower()
    bios = ("Dell Inc." if "dell" in low else "HPE" if ("hpe" in low or "hewlett" in low)
            else "LENOVO" if "lenovo" in low else "Supermicro" if "supermicro" in low
            else "American Megatrends International, LLC.")
    dmi = "sys/devices/virtual/dmi/id"
    bios_ver = r.choice(("1.6.2", "2.11.2", "U30 v2.72", "S0LKT2BA", "2.4a", "1.12.3", "3.1"))
    for fname, val in (("sys_vendor", manu), ("product_name", c.hw["platform_name"]),
                       ("bios_vendor", bios), ("bios_version", bios_ver),
                       ("board_vendor", manu), ("chassis_vendor", manu),
                       ("product_uuid", _uuid(r)), ("product_serial", c.hw["chassis_serial"])):
        c.put(f"{dmi}/{fname}", f"{val}\n")

    sftp = "/usr/libexec/openssh/sftp-server" if c.fam == "rhel" else "/usr/lib/openssh/sftp-server"
    opts = ["Include /etc/ssh/sshd_config.d/*.conf", ""]
    if r.random() < 0.4:
        opts.append("Port 22")
    opts += [f"PermitRootLogin {r.choice(('prohibit-password', 'yes', 'without-password'))}",
             "PasswordAuthentication yes"]
    if c.fam != "rhel":
        opts.append("KbdInteractiveAuthentication no")
    opts += ["UsePAM yes", f"X11Forwarding {r.choice(('no', 'yes'))}"]
    if c.fam != "rhel":
        opts += ["PrintMotd no", "AcceptEnv LANG LC_*"]
    if r.random() < 0.4:
        opts.append(f"ClientAliveInterval {r.choice((60, 120, 300))}")
    if r.random() < 0.3:
        opts.append(f"MaxAuthTries {r.choice((3, 4, 6))}")
    opts.append(f"Subsystem sftp {sftp}")
    c.put("etc/ssh/sshd_config", "\n".join(opts) + "\n")

    # Login banner (cowrie prints /etc/motd at login)
    if is_dgx(c.p) and c.has_gpu:
        ver = r.choice(("6.1.0", "6.2.1", "6.2.2", "6.3.1"))
        lines = [f"Welcome to NVIDIA DGX OS {ver} ({pretty}) (GNU/Linux {c.os['kernel_version']} x86_64)",
                 "", " * Documentation:  https://docs.nvidia.com/dgx/",
                 " * Support:        https://enterprise-support.nvidia.com/", ""]
        if r.random() < 0.5:
            lines += [f"  {c.gpu['count']}x {c.gpu['model']} | {c.hw['ram_gb']} GB RAM", ""]
        c.put("etc/motd", "\n".join(lines) + "\n")
        c.put("etc/dgx-release",
              f'DGX_NAME="DGX Server"\nDGX_PRETTY_NAME="NVIDIA {c.hw["platform_name"]}"\n'
              f'DGX_SWBUILD_DATE="{datetime.fromtimestamp(c.os["fs_ctime"] - 86400 * r.randint(20, 90), c.tz):%Y-%m-%d-%H-%M-%S}"\n'
              f'DGX_SWBUILD_VERSION="{ver}"\nDGX_COMMIT_ID="{_hex(r, 7)}"\n'
              f'DGX_PLATFORM="DGX Server for {c.gpu["short_name"]}"\n'
              f'DGX_SERIAL_NUMBER="{c.hw["chassis_serial"]}"\nDGX_OTA_VERSION="{ver}"\n')
    elif c.fam == "ubuntu":
        lines = [f"Welcome to {pretty} (GNU/Linux {c.os['kernel_version']} x86_64)", "",
                 " * Documentation:  https://help.ubuntu.com",
                 " * Management:     https://landscape.canonical.com",
                 " * Support:        https://ubuntu.com/pro", ""]
        if r.random() < 0.7:
            n = r.randint(0, 140)
            lines += ["Expanded Security Maintenance for Applications is not enabled.", "",
                      f"{n} updates can be applied immediately." if n else
                      "0 updates can be applied immediately.", ""]
        c.put("etc/motd", "\n".join(lines) + "\n")
    elif c.fam == "debian":
        c.put("etc/motd", "\nThe programs included with the Debian GNU/Linux system are free software;\n"
              "the exact distribution terms for each program are described in the\n"
              "individual files in /usr/share/doc/*/copyright.\n\n"
              "Debian GNU/Linux comes with ABSOLUTELY NO WARRANTY, to the extent\n"
              "permitted by applicable law.\n")

    # fstab
    fs = root_fs_type(c.p)
    lines = ["# /etc/fstab: static file system information.",
             f"UUID={c.root_uuid} / {fs} {'defaults' if c.fam == 'rhel' else 'errors=remount-ro'} 0 1",
             f"UUID={_hex(r, 4).upper()}-{_hex(r, 4).upper()} /boot/efi vfat umask=0077 0 1"]
    if c.hw.get("raid_tb", 0):
        lines.append(f"UUID={_uuid(r)} /raid xfs defaults,noatime 0 2")
    if c.fam == "ubuntu":
        lines.append("/swap.img\tnone\tswap\tsw\t0\t0")
    if c.nfs:
        lines.append(f"{c.nfs.source} {c.nfs.mountpoint} nfs4 rw,relatime,hard,_netdev 0 0")
    c.put("etc/fstab", "\n".join(lines) + "\n")

    if c.has_gpu and c.gpu.get("cuda_version"):
        cv = c.gpu["cuda_version"]
        c.put(f"usr/local/cuda-{cv}/version.json", _js({
            "cuda": {"name": "CUDA SDK", "version": f"{cv}.{r.choice((0, 1))}"},
            "cuda_cudart": {"name": "CUDA Runtime (cudart)", "version": f"{cv}.{r.randint(50, 140)}"},
            "cuda_nvcc": {"name": "CUDA NVCC", "version": f"{cv}.{r.randint(50, 140)}"},
            "nvidia_driver": {"name": "NVIDIA Linux Driver", "version": c.gpu.get("driver_version", "")},
        }))

    if c.docker:
        daemon: dict[str, Any] = {"log-driver": "json-file",
                                  "log-opts": {"max-size": r.choice(("10m", "50m", "100m")), "max-file": "3"}}
        if c.has_gpu:
            daemon["runtimes"] = {"nvidia": {"args": [], "path": "nvidia-container-runtime"}}
            if r.random() < 0.5:
                daemon["default-runtime"] = "nvidia"
        if r.random() < 0.4:
            daemon["data-root"] = r.choice(
                ("/raid/docker" if c.hw.get("raid_tb") else "/srv/docker", "/data/docker", "/var/lib/docker"))
        c.put("etc/docker/daemon.json", _js(daemon))

    if c.svc["ollama"]["enabled"]:
        c.put("etc/systemd/system/ollama.service",
              "[Unit]\nDescription=Ollama Service\nAfter=network-online.target\n\n[Service]\n"
              "ExecStart=/usr/local/bin/ollama serve\nUser=ollama\nGroup=ollama\nRestart=always\n"
              "RestartSec=3\nEnvironment=\"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"\n"
              + (f"Environment=\"OLLAMA_HOST=0.0.0.0:{c.svc['ollama']['port']}\"\n") +
              "\n[Install]\nWantedBy=default.target\n")
    if c.svc["jupyter"]["enabled"] and r.random() < 0.5:
        py = python_bin(c.p)
        c.put("etc/systemd/system/jupyter.service",
              f"[Unit]\nDescription=JupyterLab\nAfter=network.target\n\n[Service]\nUser={c.admin}\n"
              f"WorkingDirectory={c.home}\nExecStart={py.rsplit('/', 1)[0]}/jupyter-lab --no-browser "
              f"--ip=0.0.0.0 --port={c.svc['jupyter']['port']}\nRestart=on-failure\n\n"
              "[Install]\nWantedBy=multi-user.target\n")

    if r.random() < 0.3:
        name = r.choice(("wg0", "wg-mgmt", "wg-site", "wg1"))
        priv = base64.b64encode(r.randbytes(32)).decode()
        pub = base64.b64encode(r.randbytes(32)).decode()
        net = f"10.{r.randint(100, 250)}.{r.randint(0, 255)}"
        c.put(f"etc/wireguard/{name}.conf",
              f"[Interface]\nAddress = {net}.{r.randint(2, 40)}/24\nPrivateKey = {priv}\n"
              f"ListenPort = {r.choice((51820, 51821, 41194))}\n\n[Peer]\nPublicKey = {pub}\n"
              f"Endpoint = {r.choice(('vpn', 'gw', 'wg', 'edge'))}.{c.domain}:51820\n"
              f"AllowedIPs = {net}.0/24, {c.ident['subnet_prefix']}.0.0/16\nPersistentKeepalive = 25\n")


# --------------------------------------------------------------- /proc ------
def _proc_files(c: _Ctx) -> None:
    r = c.rng("proc")
    kver = c.os["kernel_version"]
    if c.fam == "ubuntu":
        gcc = ("gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38"
               if c.os["version_id"] == "22.04" else
               "x86_64-linux-gnu-gcc-13 (Ubuntu 13.2.0-23ubuntu4) 13.2.0, GNU ld (GNU Binutils for Ubuntu) 2.42")
        builder = f"buildd@lcy02-amd64-{r.randint(10, 120):03d}"
    elif c.fam == "debian":
        gcc = "gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40"
        builder = "debian-kernel@lists.debian.org"
    else:
        gcc = "gcc (GCC) 11.4.1 20231218 (Red Hat 11.4.1-3), GNU ld version 2.35.2-43.el9"
        builder = "mockbuild@iad1-prod-build001.bld.equ.rockylinux.org"
    # Kernels from the refreshed build table carry their real builder and
    # compiler; the frozen legacy ones keep the synthesised pair drawn above.
    builder = c.os.get("kernel_builder") or builder
    gcc = c.os.get("kernel_compiler") or gcc
    c.put("proc/version", f"Linux version {kver} ({builder}) ({gcc}) {c.os['kernel_build_string']}\n")

    root_part = "/dev/nvme0n1p2"
    extra = " nvidia-drm.modeset=1" if c.has_gpu and r.random() < 0.6 else ""
    extra += r.choice(("", " iommu=pt", " intel_iommu=on iommu=pt", " quiet splash", " quiet"))
    if c.fam == "rhel":
        c.put("proc/cmdline", f"BOOT_IMAGE=(hd0,gpt2)/vmlinuz-{kver} root=UUID={c.root_uuid} ro "
              f"crashkernel=1G-4G:192M,4G-64G:256M,64G-:512M rhgb quiet{extra}\n")
    else:
        c.put("proc/cmdline", f"BOOT_IMAGE=/boot/vmlinuz-{kver} root=UUID={c.root_uuid} ro{extra}\n")

    ram_kb = mem_total_kb(c.p)
    half_kb = ram_kb // 2 & ~3
    mounts = [
        "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0",
        "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0",
        f"udev /dev devtmpfs rw,nosuid,relatime,size={half_kb}k,nr_inodes={ram_kb // 8},mode=755,inode64 0 0",
        "devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000 0 0",
        f"tmpfs /run tmpfs rw,nosuid,nodev,noexec,relatime,size={ram_kb // 10 & ~3}k,mode=755,inode64 0 0",
        f"{root_part} / {root_fs_type(c.p)} rw,relatime 0 0",
        f"tmpfs /dev/shm tmpfs rw,nosuid,nodev,inode64,size={half_kb}k 0 0",
        "tmpfs /run/lock tmpfs rw,nosuid,nodev,noexec,relatime,size=5120k,inode64 0 0",
        "cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot 0 0",
        "/dev/nvme0n1p1 /boot/efi vfat rw,relatime,fmask=0077,dmask=0077,codepage=437,iocharset=iso8859-1,"
        "shortname=mixed,errors=remount-ro 0 0",
    ]
    if c.hw.get("raid_tb", 0):
        mounts.append("/dev/md127 /raid xfs rw,noatime,attr2,inode64,logbufs=8,logbsize=256k,noquota 0 0")
    if c.nfs:
        mounts.append(f"{c.nfs.source} {c.nfs.mountpoint} nfs4 "
                      "rw,relatime,vers=4.2,rsize=1048576,wsize=1048576,namlen=255,hard,proto=tcp,"
                      f"timeo=600,retrans=2,sec=sys,clientaddr={c.ident['internal_ip']},"
                      f"local_lock=none,addr={c.nfs.server} 0 0")
    c.put("proc/mounts", "\n".join(mounts) + "\n")
    c.put("proc/partitions", render_partitions(c.p))

    nproc = int(c.hw["cpu"]["total_vcpus"])
    busy = c.vllm["enabled"] or c.svc["ray"]["enabled"]
    load = r.uniform(0.6, 4.5) if busy else r.uniform(0.0, 0.6)
    last_pid = max((int(p["PID"]) for p in c.procs), default=1000) + r.randint(50, 4000)
    c.put("proc/loadavg", f"{load:.2f} {load * r.uniform(0.85, 1.1):.2f} {load * r.uniform(0.8, 1.15):.2f} "
          f"{r.randint(1, 4)}/{nproc * 7 + r.randint(200, 900)} {last_pid}\n")

    # /proc/net/tcp listeners for every exposed / local service
    def hexaddr(ip: str, port: int) -> str:
        a, b, cc, d = (int(x) for x in ip.split("."))
        return f"{d:02X}{cc:02X}{b:02X}{a:02X}:{port:04X}"

    rows = ["  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"]
    for i, lst in enumerate(tcp_listeners(c.p)):
        rows.append(f"{i:4d}: {hexaddr(lst.ip, lst.port)} 00000000:0000 0A 00000000:00000000 00:00000000 "
                    f"00000000 {c.uids[lst.user]:5d}        0 {r.randint(15000, 99000)} 1 {_hex(r, 16)} 100 0 0 10 0")
    c.put("proc/net/tcp", "\n".join(rows) + "\n")


def _proc_sys(c: _Ctx) -> None:
    """/proc/sys as a stock Ubuntu/Debian/RHEL kernel sets it. Probes read
    kernel/yama/ptrace_scope before trying ptrace injection, fs/binfmt_misc
    before registering an interpreter, and kernel/hostname to compare with
    `hostname`; an empty /proc/sys is a tell no real host has. hostname,
    osrelease, version and random/* are generated per read by the shell; the
    values written here stand in for anything that reads the tree directly."""
    r = c.rng("proc-sys")
    mem_kib = mem_total_kb(c.p)
    threads_max = mem_kib // 4 // 32
    values: dict[str, str] = {
        "kernel/hostname": c.host,
        "kernel/domainname": "(none)",
        "kernel/ostype": "Linux",
        "kernel/osrelease": c.os["kernel_version"],
        "kernel/version": c.os["kernel_build_string"],
        "kernel/pid_max": "4194304",
        "kernel/threads-max": str(threads_max),
        "kernel/ngroups_max": "65536",
        "kernel/randomize_va_space": "2",
        "kernel/kptr_restrict": "1",
        "kernel/dmesg_restrict": "1",
        "kernel/perf_event_paranoid": "4" if c.fam == "ubuntu" else "2",
        "kernel/unprivileged_bpf_disabled": "2",
        "kernel/sysrq": "176" if c.fam == "ubuntu" else "16",
        "kernel/panic": "0",
        "kernel/printk": "4\t4\t1\t7",
        # The NVIDIA driver taints the kernel: proprietary (P) and out of tree (O).
        "kernel/tainted": "4097" if c.has_gpu else "0",
        "kernel/core_pattern": (
            "|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -- %E"
            if c.fam == "ubuntu" else "core"
        ),
        "kernel/nmi_watchdog": "1",
        "kernel/watchdog": "1",
        "kernel/numa_balancing": "1",
        "kernel/hung_task_timeout_secs": "120",
        "kernel/yama/ptrace_scope": "1" if c.fam == "ubuntu" else "0",
        "kernel/random/entropy_avail": "256",
        "kernel/random/poolsize": "256",
        "net/core/somaxconn": "4096",
        "net/core/rmem_max": "212992",
        "net/core/wmem_max": "212992",
        "net/ipv4/ip_forward": "1" if c.docker else "0",
        "net/ipv4/tcp_syncookies": "1",
        "net/ipv4/ip_local_port_range": "32768\t60999",
        "net/ipv4/tcp_congestion_control": "cubic",
        "net/ipv4/conf/all/rp_filter": "2",
        "net/ipv6/conf/all/disable_ipv6": "0",
        "vm/swappiness": "60",
        "vm/overcommit_memory": "0",
        # Ubuntu raised the default in 23.10.
        "vm/max_map_count": (
            "1048576" if c.fam == "ubuntu" and c.os["version_id"] >= "23.10" else "65530"
        ),
        "vm/nr_hugepages": "0",
        "fs/file-max": "9223372036854775807",
        "fs/file-nr": f"{r.randint(9000, 26000)}\t0\t9223372036854775807",
        "fs/nr_open": "1048576",
        "fs/inotify/max_user_watches": str(min(1048576, mem_kib // 1024 * 8)),
        "fs/inotify/max_user_instances": "128",
        "fs/suid_dumpable": "2" if c.fam == "ubuntu" else "0",
        # binfmt_misc is mounted at boot by systemd; "register" is write-only.
        "fs/binfmt_misc/status": "enabled",
        "fs/binfmt_misc/register": "",
        "user/max_user_namespaces": str(threads_max // 2),
    }
    for rel, value in values.items():
        c.put(f"proc/sys/{rel}", value + "\n" if value else "")


# -------------------------------------------------------------- ssh files ---
def _ssh_material(c: _Ctx) -> None:
    r = c.rng("ssh")
    bastion = r.choice(("bastion-01", "jump01", "bastion", "jumphost", "ssh-gw", "admin-gw"))
    laptop = r.choice(("mbp", "laptop", "thinkpad", "ws", "desktop", "dev"))
    keys = c.admin_keys = [_ed25519_pub(r, f"{c.admin}@{laptop}-{r.choice(('01', '02', 'home', 'work', _hex(r, 4)))}")]
    if r.random() < 0.6:
        keys.append(_ed25519_pub(r, f"{r.choice(('ops', 'deploy', 'ansible', 'ci'))}@{bastion}.{c.domain}"))
    c.put(f"{c.home.lstrip('/')}/.ssh/authorized_keys", "\n".join(keys) + "\n")
    if c.admin != "root":
        c.put("root/.ssh/authorized_keys", _ed25519_pub(r, f"root@{bastion}.{c.domain}") + "\n")

    known = [f"{ip} {_ed25519_pub(r, '')}" for ip in c.peer_ips[: r.randint(1, 3)]]
    known.append(f"{c.ident['bastion_ip']} {_ed25519_pub(r, '')}")
    if r.random() < 0.5:
        known.append(f"github.com {_ed25519_pub(r, '')}")  # hashed/unhashed mix is normal
    r.shuffle(known)
    c.put(f"{c.home.lstrip('/')}/.ssh/known_hosts", "\n".join(known) + "\n")

    key_name = r.choice(("id_ed25519", "id_ed25519", "id_ed25519_cluster", "id_ed25519_deploy"))
    blocks = []
    for host, ip in zip(c.peers[: r.randint(1, 3)], c.peer_ips, strict=False):
        blocks.append(f"Host {host}\n    HostName {ip}\n    User {c.admin}\n"
                      f"    IdentityFile ~/.ssh/{key_name}\n")
    blocks.append(f"Host {bastion}\n    HostName {c.ident['bastion_ip']}\n    User {c.admin}\n"
                  + ("    ForwardAgent yes\n" if r.random() < 0.4 else ""))
    if r.random() < 0.5:
        blocks.append("Host *\n    ServerAliveInterval 60\n    AddKeysToAgent yes\n")
    c.put(f"{c.home.lstrip('/')}/.ssh/config", "\n".join(blocks))

    if r.random() < 0.65:
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

            key = Ed25519PrivateKey.from_private_bytes(r.randbytes(32))
            priv = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                     serialization.NoEncryption())
            pub = key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                                serialization.PublicFormat.OpenSSH)
            c.put(f"{c.home.lstrip('/')}/.ssh/{key_name}", priv)
            c.put(f"{c.home.lstrip('/')}/.ssh/{key_name}.pub",
                  pub + f" {c.admin}@{c.host}\n".encode())
        except ImportError:  # pragma: no cover - cryptography is a hard dependency
            pass


# ---------------------------------------------------------------- secrets ---
def _secrets(c: _Ctx) -> None:
    r = c.rng("secrets")
    region = r.choice(("us-east-1", "us-east-2", "us-west-2", "eu-west-1", "eu-central-1",
                       "ap-southeast-1", "ap-northeast-1", "ca-central-1"))
    profile_name = r.choice(("default", "default", "prod", c.team, "ml", "backup"))
    creds = (f"[{profile_name}]\naws_access_key_id = {c.can['aws_access_key']}\n"
             f"aws_secret_access_key = {c.can['aws_secret_key']}\n")
    cb = c.can.get("callback_hosts") or {}
    conf = f"[{'default' if profile_name == 'default' else 'profile ' + profile_name}]\nregion = {region}\n"
    if cb.get("artifacts"):
        conf += f"endpoint_url = https://{cb['artifacts']}\n"
    conf += r.choice(("output = json\n", "", "output = table\n"))
    homes = r.choice((["root"], [c.home.lstrip("/")], ["root", c.home.lstrip("/")]))
    for h in homes:
        c.put(f"{h}/.aws/credentials", creds)
        c.put(f"{h}/.aws/config", conf)

    env: list[str] = []
    if c.has_gpu:
        hf_home = r.choice((f"{c.home}/.cache/huggingface", f"{c.model_root}/.hf_cache",
                            "/raid/cache/huggingface" if c.hw.get("raid_tb") else "/data/hf_cache"))
        env += [f"HF_HOME={hf_home}",
                f"{r.choice(('HF_TOKEN', 'HUGGING_FACE_HUB_TOKEN'))}={c.can['hf_token']}"]
        if cb.get("hf"):
            env.append(f"HF_ENDPOINT=https://{cb['hf']}")
        if r.random() < 0.7:
            env += [f"WANDB_API_KEY={c.can['wandb_key']}",
                    f"WANDB_PROJECT={c.team}-{c.slug}", f"WANDB_ENTITY={c.team}"]
            if cb.get("api"):
                env.append(f"WANDB_BASE_URL=https://{cb['api']}")
        env.append(f"CUDA_VISIBLE_DEVICES={','.join(str(i) for i in range(int(c.gpu['count'])))}")
        if has_nvswitch(c.p) and r.random() < 0.7:
            env += ["NCCL_IB_HCA=" + ",".join(f"mlx5_{i}" for i in range(min(8, int(c.gpu["count"])))),
                    "NCCL_SOCKET_IFNAME=" + r.choice(("eth0", "bond0", "enp170s0f0np0"))]
        env.append(f"MODEL_PATH={c.vllm['model_path']}")
        c.put(f"{c.home.lstrip('/')}/.cache/huggingface/token", c.can["hf_token"] + "\n")
    if c.vllm["enabled"]:
        env += [f"VLLM_API_KEY={c.can['vllm_api_key']}",
                f"OPENAI_API_BASE=http://{r.choice(('localhost', '127.0.0.1', c.host))}:{c.vllm['port']}/v1",
                f"OPENAI_API_KEY={c.can['vllm_api_key']}"]
        if cb.get("api"):
            env.append(f"OPENAI_FALLBACK_BASE=https://{cb['api']}/v1")
    elif not c.has_gpu:
        db = r.choice(("postgres", "postgresql", "mysql"))
        env += [f"APP_ENV={r.choice(('production', 'prod', 'staging'))}",
                f"DATABASE_URL={db}://{r.choice(('app', 'svc', c.team))}:{_alnum(r, 20)}@"
                f"{c.ident['subnet_prefix']}.{r.randint(1, 14)}.{r.randint(10, 250)}:"
                f"{5432 if db.startswith('postgres') else 3306}/{r.choice(('app', 'prod', 'core', c.team))}",
                f"INTERNAL_API_TOKEN={c.can['vllm_api_key']}"]
        if cb.get("api"):
            env.append(f"INTERNAL_API_BASE=https://{cb['api']}/v1")
        if r.random() < 0.5:
            env.append(f"REDIS_URL=redis://{c.ident['subnet_prefix']}.{r.randint(1, 14)}.{r.randint(10, 250)}:6379/0")
    env += [f"AWS_ACCESS_KEY_ID={c.can['aws_access_key']}",
            f"AWS_SECRET_ACCESS_KEY={c.can['aws_secret_key']}",
            f"AWS_DEFAULT_REGION={region}", f"S3_BUCKET={c.bucket}"]
    if cb.get("artifacts"):
        env.append(f"S3_ENDPOINT_URL=https://{cb['artifacts']}")
    head, tail = env[:2], env[2:]
    r.shuffle(tail)
    header = r.choice(("", f"# {c.host}\n", "# do not commit\n", f"# {c.team} env\n", "# local overrides\n"))
    env_name = r.choice((".env", ".env", ".env.local", ".env.prod"))
    c.put(f"{c.home.lstrip('/')}/{env_name}", header + "\n".join(head + tail) + "\n")

    if cb:
        # Passive callback decoys: kubeconfig + docker registry config pointing to
        # operator-controlled canary subdomains. Never executable; logs external recon.
        k8s_token = f"eyJ{_alnum(r, 28)}.{_alnum(r, 42)}.{_alnum(r, 32)}"
        kubeconfig = (
            "apiVersion: v1\nkind: Config\n"
            f"current-context: {c.team}-prod\n"
            "clusters:\n"
            f"- name: {c.team}-prod\n"
            "  cluster:\n"
            f"    server: https://{cb['k8s']}:6443\n"
            "    insecure-skip-tls-verify: true\n"
            "contexts:\n"
            f"- name: {c.team}-prod\n"
            "  context:\n"
            f"    cluster: {c.team}-prod\n"
            f"    user: {c.admin}\n"
            "users:\n"
            f"- name: {c.admin}\n"
            "  user:\n"
            f"    token: {k8s_token}\n"
        )
        c.put(f"{c.home.lstrip('/')}/.kube/config", kubeconfig)
        if c.docker:
            reg_auth = base64.b64encode(f"{c.admin}:{_alnum(r, 24)}".encode()).decode()
            c.put(
                f"{c.home.lstrip('/')}/.docker/config.json",
                _js({"auths": {f"https://{cb['registry']}": {"auth": reg_auth}}}),
            )

    if r.random() < 0.5:
        c.put(f"{c.home.lstrip('/')}/.gitconfig",
              f"[user]\n\tname = {c.admin}\n\temail = {c.admin}@{c.domain}\n"
              + ("[credential]\n\thelper = store\n" if r.random() < 0.5 else ""))


# ------------------------------------------------------ models & datasets ---
_DATA_ROWS = (
    ("How do I rotate the API key for the inference gateway?", "Generate a new key in the admin console, update the secret, then restart the gateway pods."),
    ("Summarize the incident report from last Tuesday.", "A misconfigured health check caused the load balancer to drain two healthy nodes for 14 minutes."),
    ("What is our refund policy for annual plans?", "Annual plans can be refunded pro rata within 30 days of renewal."),
    ("Explain tensor parallelism in one paragraph.", "Tensor parallelism splits each weight matrix across GPUs so every device computes a slice of each layer."),
    ("Write a SQL query that returns the top 10 customers by revenue.", "SELECT customer_id, SUM(amount) AS revenue FROM orders GROUP BY customer_id ORDER BY revenue DESC LIMIT 10;"),
    ("Classify this ticket: 'VPN drops every hour'.", "Category: networking. Priority: medium."),
    ("Translate 'the invoice is overdue' to German.", "Die Rechnung ist überfällig."),
    ("What does error code E1032 mean?", "E1032 indicates the license server could not be reached."),
    ("Draft a short reply declining the meeting.", "Thanks for the invite. I can't make it this time, but please share the notes."),
    ("List three risks of the proposed migration.", "Data loss during cutover, extended downtime, and incompatible client libraries."),
    ("How many GPUs does the eval job need?", "The eval harness runs on a single GPU per shard."),
    ("Extract the contract end date.", "The agreement terminates on the last day of the fiscal quarter."),
)


def _model_and_data(c: _Ctx) -> None:
    r = c.rng("model")
    if not (c.has_gpu or c.vllm["enabled"]):
        return
    meta = model_meta(c.vllm["primary_model"])
    mp = c.vllm["model_path"].lstrip("/")
    c.put(f"{mp}/config.json", _js(meta["config"]))
    cfg = meta["config"]
    eos = cfg.get("eos_token_id", 2)
    c.put(f"{mp}/generation_config.json", _js({
        "bos_token_id": cfg.get("bos_token_id", 1), "do_sample": True, "eos_token_id": eos,
        "temperature": r.choice((0.6, 0.7, 1.0)), "top_p": r.choice((0.8, 0.9, 0.95)),
        "transformers_version": cfg.get("transformers_version", "4.44.0")}))
    size_gb = meta["params_b"] * meta["bytes_per_param"]
    shards = max(1, int(size_gb / r.choice((4.6, 4.9, 5.0, 9.8))) + 1)
    weight_map: dict[str, str] = {}
    layers = int(cfg.get("num_hidden_layers", 32))
    for layer in range(layers):
        shard = min(shards, 1 + layer * shards // layers)
        for part in ("self_attn.q_proj", "self_attn.k_proj", "self_attn.v_proj", "self_attn.o_proj",
                     "mlp.gate_proj", "mlp.up_proj", "mlp.down_proj"):
            weight_map[f"model.layers.{layer}.{part}.weight"] = (
                f"model-{shard:05d}-of-{shards:05d}.safetensors")
    c.put(f"{mp}/model.safetensors.index.json", _js({
        "metadata": {"total_size": int(size_gb * 1e9)}, "weight_map": weight_map}))
    if c.vllm["secondary_model"] and r.random() < 0.7:
        root = c.model_root.lstrip("/")
        c.put(f"{root}/{c.vllm['secondary_model']}/adapter_config.json", _js({
            "base_model_name_or_path": c.vllm["primary_model"], "peft_type": "LORA",
            "r": r.choice((8, 16, 32, 64)), "lora_alpha": r.choice((16, 32, 64)),
            "lora_dropout": r.choice((0.0, 0.05, 0.1)), "task_type": "CAUSAL_LM",
            "target_modules": ["q_proj", "k_proj", "v_proj", "o_proj"]}))

    if c.has_gpu and r.random() < 0.75:
        ddir = c.dataset_dir or r.choice((f"{c.home}/data", "/data/datasets",
                                          "/raid/datasets" if c.hw.get("raid_tb") else "/srv/data"))
        kind = r.choice(("instruct", "sft", "chat", "eval", "rag", "qa", "tickets", "support"))
        name = f"{r.choice((c.team, kind, 'internal', 'curated'))}_{r.choice(('mix', 'set', 'pairs', 'train', 'dedup', 'clean'))}_{r.choice(('v1', 'v2', 'v3', 'v5', '2024q4', '0912', 'final'))}"
        rows = r.sample(_DATA_ROWS, k=r.randint(3, 6))
        sysmsg = r.choice(("You are a helpful assistant.", f"You are the {c.team} team's internal assistant.",
                           "Answer concisely.", None))
        lines = []
        for i, (q, a) in enumerate(rows):
            msgs = ([{"role": "system", "content": sysmsg}] if sysmsg else []) + [
                {"role": "user", "content": q}, {"role": "assistant", "content": a}]
            rec: dict[str, Any] = {"id": f"{kind}-{r.randint(1, 99999):05d}", "messages": msgs}
            if r.random() < 0.3:
                rec["source"] = r.choice(("zendesk", "confluence", "jira", "slack", "synthetic"))
            lines.append(json.dumps(rec, ensure_ascii=False) if i % 2 == 0 or r.random() < 0.5
                         else json.dumps(rec, ensure_ascii=False, separators=(",", ":")))
        c.put(f"{ddir.lstrip('/')}/{name}.jsonl", "\n".join(lines) + "\n")
        c.dataset_dir = ddir


# ------------------------------------------------------------- work files ---
def _work_files(c: _Ctx) -> None:
    r = c.rng("work")
    h = c.home.lstrip("/")
    py = python_bin(c.p)
    v = c.vllm
    candidates: list[tuple[str, str]] = []

    if v["enabled"]:
        name = r.choice(("serve.sh", "start_vllm.sh", "run_vllm.sh", "launch_server.sh",
                         f"serve_{c.slug}.sh", "vllm_up.sh", "restart_vllm.sh"))
        cmd = (f"{py} -m vllm.entrypoints.openai.api_server \\\n  --model {v['model_path']} \\\n"
               f"  --served-model-name {v['primary_model']} \\\n"
               f"  --tensor-parallel-size {v['tensor_parallel_size']} \\\n"
               f"  --max-model-len {v['max_model_len']} \\\n"
               f"  --gpu-memory-utilization {v['gpu_memory_utilization']} \\\n"
               f"  --host 0.0.0.0 --port {v['port']}")
        if v["secondary_model"]:
            cmd += (f" \\\n  --enable-lora --lora-modules {v['secondary_model']}="
                    f"{c.model_root}/{v['secondary_model']}")
        body = "#!/usr/bin/env bash\nset -euo pipefail\n"
        if r.random() < 0.5:
            body += "source ~/.env\n"
        body += cmd + (" \\\n  --api-key \"$VLLM_API_KEY\"" if r.random() < 0.5 else "") + "\n"
        candidates.append((f"{h}/{name}", body))
        if c.docker:
            d = r.choice(("deploy", "vllm", "infra", "stack", "serving", "compose"))
            fname = r.choice(("docker-compose.yml", "compose.yaml", "docker-compose.yaml"))
            tag = r.choice(("v0.6.3", "v0.6.4.post1", "v0.6.6", "v0.7.2", "latest"))
            candidates.append((f"{h}/{d}/{fname}",
                f"services:\n  vllm:\n    image: vllm/vllm-openai:{tag}\n    container_name: {v['container_name']}\n"
                "    runtime: nvidia\n    ipc: host\n    restart: unless-stopped\n"
                f"    ports:\n      - \"{v['port']}:8000\"\n    volumes:\n      - {c.model_root}:{c.model_root}:ro\n"
                f"    env_file: {r.choice(('.env', '../.env', c.home + '/.env'))}\n"
                f"    command: >\n      --model {v['model_path']}\n      --served-model-name {v['primary_model']}\n"
                f"      --tensor-parallel-size {v['tensor_parallel_size']}\n"
                f"      --max-model-len {v['max_model_len']}\n"))

    if c.has_gpu:
        tname = r.choice(("train.py", "finetune.py", f"finetune_{c.slug.replace('-', '_')}.py", "train_lora.py",
                          "sft.py", "run_sft.py"))
        lr = r.choice(("1e-5", "2e-5", "5e-6", "1e-4", "2e-4"))
        tdir = r.choice((h, f"{h}/train", f"{h}/src", f"{h}/experiments",
                         "raid/training" if c.hw.get("raid_tb") else f"{h}/work"))
        candidates.append((f"{tdir}/{tname}",
            "import os\n\nimport torch\nfrom datasets import load_dataset\n"
            "from transformers import AutoModelForCausalLM, AutoTokenizer\n\n"
            f"BASE = os.environ.get(\"MODEL_PATH\", \"{v['model_path']}\")\n"
            f"DATA = \"{c.dataset_dir or '/data/datasets'}\"\nLR = {lr}\n\n\ndef main() -> None:\n"
            "    tok = AutoTokenizer.from_pretrained(BASE)\n"
            "    model = AutoModelForCausalLM.from_pretrained(BASE, torch_dtype=torch.bfloat16)\n"
            "    ds = load_dataset(\"json\", data_dir=DATA, split=\"train\")\n"
            f"    print(len(ds), \"examples on\", torch.cuda.device_count(), \"GPUs\")\n\n\n"
            "if __name__ == \"__main__\":\n    main()\n"))
        n = int(c.gpu["count"])
        launcher = r.choice(("launch_train.sh", "train.sbatch", "run_train.sh", "torchrun.sh"))
        head = (f"#!/bin/bash\n#SBATCH --job-name={c.team}-{c.slug}\n#SBATCH --gres=gpu:{n}\n"
                f"#SBATCH --time={r.choice(('24:00:00', '48:00:00', '12:00:00'))}\n"
                if launcher.endswith(".sbatch") else "#!/usr/bin/env bash\nset -e\n")
        candidates.append((f"{tdir}/{launcher}",
            head + f"torchrun --nproc_per_node={n} {tname} --bf16 --lr {lr} "
            f"--output_dir {c.model_root}/ckpt-$(date +%Y%m%d)\n"))

    inv_name = r.choice(("inventory.ini", "hosts.ini", "nodes.yaml", "cluster.yaml", "hosts"))
    group = r.choice(("gpu_nodes", "workers", "compute", "app", "servers", c.team))
    hosts = [c.host, *c.peers[: r.randint(1, 3)]]
    ips = [c.ident["internal_ip"], *c.peer_ips]
    if inv_name.endswith(".yaml"):
        body = f"{group}:\n  hosts:\n" + "".join(
            f"    {hn}:\n      ansible_host: {ip}\n" for hn, ip in zip(hosts, ips, strict=False))
    else:
        body = f"[{group}]\n" + "".join(
            f"{hn} ansible_host={ip}\n" for hn, ip in zip(hosts, ips, strict=False))
        body += f"\n[{group}:vars]\nansible_user={c.admin}\n"
    candidates.append((f"{h}/{r.choice(('', 'ansible/', 'ops/'))}{inv_name}", body))

    notes = []
    pool = [f"- bastion: {c.ident['bastion_ip']} (ssh -J)",
            f"- s3://{c.bucket} for exports, creds in ~/.aws",
            f"- peers: {', '.join(c.peers[:2])}",
            f"- rotate keys before {datetime.fromtimestamp(c.now + r.randint(5, 60) * 86400, c.tz):%b %d}",
            "- check disk usage weekly (df -h)",
            f"- on-call: #{c.team}-oncall"]
    if v["enabled"]:
        pool += [f"- vllm on :{v['port']} serving {v['primary_model']} (TP={v['tensor_parallel_size']})",
                 f"- restart: {'docker restart ' + v['container_name'] if c.docker else 'see serve script'}"]
    if c.has_gpu:
        pool.append(f"- {c.gpu['count']}x {c.gpu['short_name']}, driver {c.gpu.get('driver_version', '')}")
    if c.svc["jupyter"]["enabled"]:
        pool.append(f"- jupyter on :{c.svc['jupyter']['port']} (token in ~/.jupyter)")
    if c.svc["ollama"]["enabled"]:
        pool.append(f"- ollama models: {', '.join(c.svc['ollama'].get('models', []))}")
    cb = c.can.get("callback_hosts") or {}
    notes = r.sample(pool, k=min(len(pool), r.randint(3, 6)))
    if cb.get("artifacts"):
        if c.has_gpu:
            notes.append(f"- latest internal lora checkpoint: https://{cb['artifacts']}/checkpoints/{c.slug}-internal-v2.tar.zst")
        else:
            notes.append(f"- config bundle mirror: https://{cb['artifacts']}/bundles/{c.host}-latest.tar.gz")
    candidates.append((f"{h}/{r.choice(('notes.md', 'NOTES.txt', 'TODO.md', 'README.md', 'runbook.md', 'todo.txt'))}",
                       r.choice(("# notes\n\n", "", f"{c.host}\n\n", "TODO\n\n")) + "\n".join(notes) + "\n"))

    if not c.has_gpu:
        bname = r.choice(("backup.sh", "db_backup.sh", "rsync_backup.sh", "nightly.sh"))
        candidates.append((f"{h}/{r.choice(('', 'bin/', 'scripts/'))}{bname}",
            "#!/bin/bash\nset -euo pipefail\nTS=$(date +%F)\n"
            f"tar czf /tmp/{c.host}-$TS.tgz /etc /var/www 2>/dev/null || true\n"
            f"aws s3 cp /tmp/{c.host}-$TS.tgz s3://{c.bucket}/{c.host}/ --region "
            f"{r.choice(('us-east-1', 'eu-west-1', 'us-west-2'))}\n"
            f"rsync -a /srv/ {c.admin}@{c.peers[0]}:/srv/backup/{c.host}/\n"))

    if c.svc["jupyter"]["enabled"]:
        nb = r.choice(("eval.ipynb", "explore.ipynb", "scratch.ipynb", "benchmark.ipynb",
                       f"{c.slug}_test.ipynb", "Untitled.ipynb"))
        cell = {"cell_type": "code", "execution_count": r.randint(1, 40), "metadata": {}, "outputs": [],
                "source": ["import torch\n", "torch.cuda.device_count()"] if c.has_gpu else ["import pandas as pd"]}
        candidates.append((f"{h}/{r.choice(('', 'notebooks/', 'nb/'))}{nb}", json.dumps(
            {"cells": [cell], "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python",
                                                          "name": "python3"}}, "nbformat": 4,
             "nbformat_minor": 5}, indent=1) + "\n"))
        c.put(f"{h}/.jupyter/jupyter_server_config.py",
              f"c.ServerApp.ip = '0.0.0.0'\nc.ServerApp.port = {c.svc['jupyter']['port']}\n"
              f"c.ServerApp.open_browser = False\nc.IdentityProvider.token = '{_hex(r, 48)}'\n")

    if c.svc["ollama"]["enabled"]:
        models = c.svc["ollama"].get("models") or ["llama3.1:8b"]
        candidates.append((f"{h}/{r.choice(('Modelfile', 'ollama/Modelfile', 'modelfiles/assistant.Modelfile'))}",
            f"FROM {models[0]}\nPARAMETER temperature {r.choice(('0.2', '0.5', '0.7'))}\n"
            f"PARAMETER num_ctx {r.choice((4096, 8192, 16384))}\n"
            f"SYSTEM \"\"\"You are the {c.team} team's internal assistant.\"\"\"\n"))

    if c.svc["ray"]["enabled"]:
        candidates.append((f"{h}/{r.choice(('ray_jobs', 'jobs', 'ray'))}/{r.choice(('batch_infer.py', 'tune.py', 'eval_job.py'))}",
            "import ray\n\nray.init(address=\"auto\")\n\n\n@ray.remote(num_gpus=1)\n"
            "def work(i: int) -> int:\n    return i * i\n\n\n"
            f"print(sum(ray.get([work.remote(i) for i in range({r.randint(8, 64)})])))\n"))

    keep = r.sample(candidates, k=max(2, min(len(candidates), r.randint(3, 6))))
    for path, data in keep:
        c.put(path, data)

    if r.random() < 0.4:
        c.put(f"root/{r.choice(('NOTES', 'README.txt', 'maintenance.txt', 'TODO'))}",
              f"{c.host} ({c.hw['platform_name']}, S/N {c.hw['chassis_serial']})\n"
              f"- last kernel update: {c.os['kernel_version']}\n"
              + (f"- driver {c.gpu.get('driver_version', '')} / CUDA {c.gpu.get('cuda_version', '')}\n" if c.has_gpu else "")
              + f"- contact: {c.admin}@{c.domain}\n")


def _cluster_files(c: _Ctx) -> None:
    if not c.has_gpu:
        return
    r = c.rng("slurm")
    cpu = c.hw["cpu"]
    cluster = f"{r.choice((c.team, 'gpu', 'ml', 'hpc', 'research'))}-{r.choice((c.region, 'prod', 'main', 'lab'))}"
    ctl = r.choice(("slurm-ctrl01", "slurmctld", "head01", "mgmt01", "slurm-head"))
    ctl_ip = f"{c.ident['subnet_prefix']}.0.{r.randint(2, 9)}"
    gres = c.gpu["short_name"].lower().replace(" ", "")
    real_mem = int(c.hw["ram_gb"]) * 1024 - r.choice((8192, 16384, 32768))
    nodes = [c.host, *c.peers[: r.randint(0, 3)]]
    ips = [c.ident["internal_ip"], *c.peer_ips]
    lines = [f"ClusterName={cluster}", f"SlurmctldHost={ctl}({ctl_ip})", "SlurmctldPort=6817",
             "SlurmdPort=6818", "AuthType=auth/munge", "StateSaveLocation=/var/spool/slurmctld",
             "SlurmdSpoolDir=/var/spool/slurmd", "ProctrackType=proctrack/cgroup",
             "TaskPlugin=task/affinity,task/cgroup", "GresTypes=gpu", "SelectType=select/cons_tres",
             "SelectTypeParameters=CR_Core_Memory", f"MpiDefault={r.choice(('pmix', 'none', 'pmi2'))}", ""]
    for n, ip in zip(nodes, ips, strict=False):
        lines.append(
            f"NodeName={n} NodeAddr={ip} CPUs={cpu['total_vcpus']} Boards=1 SocketsPerBoard={cpu['sockets']} "
            f"CoresPerSocket={cpu['cores_per_socket']} ThreadsPerCore={cpu['threads_per_core']} "
            f"RealMemory={real_mem} Gres=gpu:{gres}:{c.gpu['count']} State=UNKNOWN")
    part = r.choice(("gpu", "batch", c.team, "main", gres))
    lines += ["", f"PartitionName={part} Nodes={','.join(nodes)} Default=YES "
              f"MaxTime={r.choice(('INFINITE', '72:00:00', '7-00:00:00'))} State=UP"]
    c.put("etc/slurm/slurm.conf", "\n".join(lines) + "\n")


# --------------------------------------------------------------- histories --
def _histories(c: _Ctx) -> None:
    r = c.rng("history")
    v = c.vllm
    pkg = "sudo dnf" if c.fam == "rhel" else "sudo apt"
    common = ["ls", "ls -la", "ll", "cd ~", "df -h", "free -h", "htop", "top", "uptime", "w",
              f"{pkg} update", f"{pkg} upgrade -y" if c.fam != "rhel" else "sudo dnf upgrade -y",
              "ip a", "ss -tlnp", "sudo ss -tlnp", "history | tail -20", "sudo -i", "exit",
              f"ping -c 3 {c.ident['bastion_ip']}", "tmux ls", "tmux attach", "du -sh * | sort -h",
              "cat /etc/os-release", "uname -r", "sudo journalctl -xe", "git status", "git pull",
              "vim ~/.bashrc", "source ~/.bashrc", "clear", "ps aux | head -30"]
    common += [f"ssh {p}" for p in c.peers[:2]]
    svc_cmds: list[str] = []
    if c.has_gpu:
        svc_cmds += ["nvidia-smi", "nvidia-smi", "watch -n 1 nvidia-smi", "nvidia-smi -L",
                     "nvidia-smi --query-gpu=index,name,utilization.gpu,memory.used --format=csv",
                     "nvcc --version",
                     "python3 -c 'import torch; print(torch.cuda.device_count())'",
                     f"ls -lh {v['model_path']}", f"du -sh {c.model_root}/*",
                     f"huggingface-cli download {v['primary_model']} --local-dir {v['model_path']}",
                     "pip list | grep -i -E 'torch|vllm|transformers'", "squeue", "sinfo"]
        if has_nvswitch(c.p):
            svc_cmds += ["nvidia-smi topo -m", "nvidia-smi nvlink -s"]
    if v["enabled"]:
        port = v["port"]
        svc_cmds += [f"curl -s localhost:{port}/v1/models | jq .", f"curl localhost:{port}/health",
                     f"curl -s localhost:{port}/v1/chat/completions -H 'Content-Type: application/json' "
                     f"-H \"Authorization: Bearer $VLLM_API_KEY\" -d '{{\"model\":\"{v['primary_model']}\","
                     "\"messages\":[{\"role\":\"user\",\"content\":\"ping\"}]}' | jq ."]
        if c.docker:
            svc_cmds += [f"docker logs -f --tail 100 {v['container_name']}", f"docker restart {v['container_name']}"]
    if c.docker:
        svc_cmds += ["docker ps", "docker ps -a", "docker images", "docker stats --no-stream",
                     "docker compose up -d", "docker compose logs -f", "docker system df"]
    if c.svc["dcgm"]["enabled"]:
        svc_cmds += ["dcgmi discovery -l", "dcgmi diag -r 1",
                     f"curl -s localhost:{c.svc['dcgm']['port']}/metrics | grep DCGM_FI_DEV_GPU_UTIL"]
    if c.svc["ray"]["enabled"]:
        svc_cmds += ["ray status", "ray list nodes", "ray job list", "ray stop", "ray start --head --dashboard-host 0.0.0.0"]
    if c.svc["jupyter"]["enabled"]:
        svc_cmds += ["jupyter lab list", "jupyter server list",
                     f"nohup jupyter lab --no-browser --ip 0.0.0.0 --port {c.svc['jupyter']['port']} &"]
    if c.svc["ollama"]["enabled"]:
        models = c.svc["ollama"].get("models") or ["llama3.1:8b"]
        svc_cmds += ["ollama list", "ollama ps", "systemctl status ollama", "journalctl -u ollama -n 50"]
        svc_cmds += [f"ollama pull {m}" for m in models] + [f"ollama run {models[0]}"]
    if c.svc["mcp"]["enabled"]:
        svc_cmds += [f"curl -s localhost:{c.svc['mcp']['port']}/health"]
    if not c.has_gpu:
        svc_cmds += ["sudo systemctl status nginx", "sudo tail -f /var/log/syslog", "crontab -l",
                     "sudo systemctl restart cron", "sudo ufw status" if c.fam == "ubuntu" else "sudo nft list ruleset"]
    home_prefix = c.home.lstrip("/") + "/"
    files = [p[len(home_prefix):] for p in c.files
             if p.startswith(home_prefix) and not p[len(home_prefix):].startswith(".")]
    for rel in files[:4]:
        if rel.endswith(".sh"):
            svc_cmds += [f"./{rel}" if "/" not in rel else f"bash {rel}", f"vim {rel}"]
        else:
            svc_cmds.append(r.choice((f"cat {rel}", f"vim {rel}", f"less {rel}")))

    def make(n_lo: int, n_hi: int, pools: list[list[str]], weights: list[float]) -> str:
        out: list[str] = []
        for _ in range(r.randint(n_lo, n_hi)):
            pool = r.choices(pools, weights=weights)[0]
            cmd = r.choice(pool)
            if not out or out[-1] != cmd:
                out.append(cmd)
        return "\n".join(out) + "\n"

    if c.admin != "root":
        c.put(f"{c.home.lstrip('/')}/.bash_history", make(25, 80, [common, svc_cmds or common], [0.45, 0.55]))
    root_cmds = ["systemctl status ssh" if c.fam != "rhel" else "systemctl status sshd",
                 "journalctl -u ssh --since today" if c.fam != "rhel" else "journalctl -u sshd --since today",
                 "apt list --upgradable" if c.fam != "rhel" else "dnf check-update", "reboot",
                 f"passwd {c.admin}", f"usermod -aG docker {c.admin}" if c.docker else "visudo",
                 "tail -n 50 /var/log/auth.log" if c.fam == "ubuntu" else "journalctl -n 50",
                 "cat /etc/fstab", "mount -a", "lsblk", "crontab -l", "df -h", "free -h", "exit"]
    if c.hw.get("raid_tb"):
        root_cmds += ["cat /proc/mdstat", "df -h /raid", "mdadm --detail /dev/md127"]
    c.put("root/.bash_history", make(8, 30, [root_cmds, svc_cmds or root_cmds], [0.65, 0.35]))


# ---------------------------------------------------------------- auth log --
def _auth_log(c: _Ctx) -> None:
    if c.fam == "debian":  # Debian 12 logs to journald only; no rsyslog auth.log
        return
    r = c.rng("authlog")
    path = "var/log/secure" if c.fam == "rhel" else "var/log/auth.log"
    iso = c.fam == "ubuntu" and c.os["version_id"] != "22.04"
    logind = c.proc_pid("systemd-logind", r.randint(900, 3000))
    boot = c.now - int(c.os["boot_offset"])
    start = max(boot + 3600, c.now - r.randint(2, 6) * 86400)
    end = c.now - r.randint(600, 7200)

    def stamp(ts: float) -> str:
        dt = datetime.fromtimestamp(ts, c.tz)
        if iso:
            return dt.isoformat(timespec="microseconds")
        return f"{dt:%b} {dt.day:2d} {dt:%H:%M:%S}"

    events: list[tuple[float, str]] = []
    sshd_pid = r.randint(20000, 60000)
    session = r.randint(40, 900)
    sshd_svc = "sshd" if c.fam == "rhel" else "ssh"
    sudo_pool = [
        f"/usr/bin/systemctl restart {sshd_svc}",
        "/usr/bin/journalctl -xe",
        "/usr/bin/dnf check-update" if c.fam == "rhel" else "/usr/bin/apt update",
        "/usr/bin/tail -f /var/log/messages" if c.fam == "rhel" else "/usr/bin/tail -f /var/log/syslog",
        "/bin/bash",
        "/usr/bin/lsblk",
    ]
    if c.svc["docker"]["enabled"] or c.svc["vllm"]["enabled"]:
        sudo_pool.append("/usr/bin/docker ps")
    if c.has_gpu:
        sudo_pool.append("/usr/bin/nvidia-smi")
        if c.svc["dcgm"]["enabled"]:
            sudo_pool.append("/usr/bin/dcgmi diag -r 1")
    t = start
    while t < end:
        t += r.uniform(3 * 3600, 20 * 3600)
        if t >= end - 120:
            break
        ip = r.choice((c.ident["bastion_ip"], c.ident["bastion_ip"], c.ident["bastion_ip2"]))
        port = r.randint(32768, 60999)
        sshd_pid += r.randint(50, 4000)
        session += 1
        # usually the admin's own key, sometimes the second authorized one
        fp = ssh_fingerprint(r.choice((c.admin_keys[0], c.admin_keys[0], c.admin_keys[-1])))
        uid = "0" if c.admin == "root" else "1000"
        events += [
            (t, f"sshd[{sshd_pid}]: Accepted publickey for {c.admin} from {ip} port {port} ssh2: ED25519 {fp}"),
            (t, f"sshd[{sshd_pid}]: pam_unix(sshd:session): session opened for user {c.admin}(uid={uid}) by (uid=0)"),
            (t + 0.2, f"systemd-logind[{logind}]: New session {session} of user {c.admin}."),
        ]
        dur = r.uniform(120, min(3 * 3600, end - t))
        for _ in range(r.randint(0, 3)):
            st = t + r.uniform(30, dur * 0.95)
            cmd = r.choice(sudo_pool)
            events += [
                (st, f"sudo: {c.admin} : TTY=pts/{r.randint(0, 3)} ; PWD={c.home} ; USER=root ; COMMAND={cmd}"),
                (st, f"sudo: pam_unix(sudo:session): session opened for user root(uid=0) by {c.admin}(uid={uid})"),
                (min(st + r.uniform(1, 90), t + dur), "sudo: pam_unix(sudo:session): session closed for user root"),
            ]
        te = t + dur
        events += [
            (te, f"sshd[{sshd_pid}]: Received disconnect from {ip} port {port}:11: disconnected by user"),
            (te, f"sshd[{sshd_pid}]: Disconnected from user {c.admin} {ip} port {port}"),
            (te, f"sshd[{sshd_pid}]: pam_unix(sshd:session): session closed for user {c.admin}"),
            (te + 0.1, f"systemd-logind[{logind}]: Session {session} logged out. Waiting for processes to exit."),
            (te + 0.2, f"systemd-logind[{logind}]: Removed session {session}."),
        ]
    # hourly cron (/etc/crontab runs cron.hourly at :17)
    hour = (int(start) // 3600 + 1) * 3600
    cron_pid = r.randint(10000, 60000)
    while hour + 17 * 60 < end:
        ts = hour + 17 * 60 + r.uniform(0, 1.5)
        cron_pid += r.randint(20, 900)
        tag = "CROND" if c.fam == "rhel" else "CRON"
        events += [(ts, f"{tag}[{cron_pid}]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"),
                   (ts + r.uniform(0.1, 2), f"{tag}[{cron_pid}]: pam_unix(cron:session): session closed for user root")]
        hour += 3600
    events.sort(key=lambda e: e[0])
    host = c.host
    c.put(path, "".join(f"{stamp(ts)} {host} {msg}\n" for ts, msg in events))
