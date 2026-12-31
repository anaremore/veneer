# SPDX-FileCopyrightText: 2009-2010 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""Ubuntu 22.04 apt / apt-get / add-apt-repository.

Options are parsed as apt parses them (-y, -qq, -o X=Y, --no-install-recommends
and friends are options, not package names), package names keep their dashes,
versions come from the jammy catalogue in debpkg and are the same on every
run, packages the host already has are "already the newest version", and what
gets installed is recorded so dpkg, `--version` and the next session agree.
"""

from __future__ import annotations

import random
import re
import zlib
from types import SimpleNamespace
from typing import Any

from twisted.internet import defer
from twisted.internet.defer import inlineCallbacks

from cowrie.commands import debpkg, pkgbin
from cowrie.shell import fs as fsmod
from cowrie.shell import instance_state
from cowrie.shell.command import HoneyPotCommand

commands = {}

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+.\-]+$")
# Unknown names apt would plausibly find somewhere in jammy's archive.
_PLAUSIBLE = re.compile(
    r"^(lib|python3-|golang-|ruby-|node-|perl-|fonts-|x11-|gir1\.2-|r-cran-|php)"
    r"|(-dev|-doc|-common|-utils|-tools|-data|-bin|-client|-server)$"
)
_HELD = ("cuda-drivers", "nvidia-driver-550-server", "nvidia-utils-550-server")
_ARGOPTS = {"-o", "-c", "-t", "--option", "--config-file", "--target-release", "--default-release", "-a", "--host-architecture"}


def _kb(n: float) -> str:
    """apt's sizes: '84.2 kB', '1,146 kB', '3,220 kB', '12.4 MB'."""
    if n >= 10000:
        return f"{n / 1000:.1f} MB"
    if n >= 1000:
        return f"{int(n):,} kB"
    return f"{n:.1f} kB"


def _ppa_url(ppa: str) -> str:
    owner, _, name = ppa[4:].partition("/")
    return f"https://ppa.launchpadcontent.net/{owner}/{name or 'ppa'}/ubuntu"


class Command_aptget(HoneyPotCommand):
    """apt / apt-get."""

    def _parse(self) -> None:
        self.assume_yes = False
        self.quiet = 0
        self.simulate = False
        self.no_recommends = False
        self.download_only = False
        self.purge = False
        self.subcmd = ""
        self.names: list[str] = []
        self.bad_option = ""
        args = list(self.args)
        i = 0
        while i < len(args):
            a = args[i]
            i += 1
            if a == "--":
                self.names.extend(args[i:])
                break
            if a.startswith("--"):
                opt, eq, _val = a.partition("=")
                if opt in ("--yes", "--assume-yes", "--force-yes"):
                    self.assume_yes = True
                elif opt == "--quiet":
                    self.quiet += 1
                elif opt in ("--simulate", "--just-print", "--dry-run", "--recon", "--no-act"):
                    self.simulate = True
                elif opt in ("--download-only",):
                    self.download_only = True
                elif opt == "--purge":
                    self.purge = True
                elif opt == "--no-install-recommends":
                    self.no_recommends = True
                elif opt in ("--help",):
                    self.subcmd = self.subcmd or "help"
                elif opt in ("--version",):
                    self.subcmd = self.subcmd or "version"
                elif opt in _ARGOPTS and not eq:
                    i += 1
                elif opt.startswith(("--allow-", "--fix-", "--no-", "--install-", "--auto-", "--reinstall", "--only-upgrade", "--ignore-", "--show-", "--verbose-", "--with-", "--list-", "--installed", "--upgradable", "--manual-", "--full", "--names-only", "--trivial-only", "--assume-no", "--print-uris", "--force-", "--mark-", "--color", "--format")):
                    pass
                else:
                    self.bad_option = a
                continue
            if a.startswith("-") and len(a) > 1:
                flags = a[1:]
                j = 0
                while j < len(flags):
                    f = flags[j]
                    j += 1
                    if f == "y":
                        self.assume_yes = True
                    elif f == "q":
                        self.quiet += 1
                    elif f == "s":
                        self.simulate = True
                    elif f == "d":
                        self.download_only = True
                    elif f == "h":
                        self.subcmd = self.subcmd or "help"
                    elif f == "v":
                        self.subcmd = self.subcmd or "version"
                    elif f in "octa":
                        if j >= len(flags):
                            i += 1  # value is the next word
                        break  # rest of this word is the value
                    elif f in "fmubVUVxi":
                        pass
                    else:
                        self.bad_option = f"-{f}"
                continue
            if not self.subcmd:
                self.subcmd = a
            else:
                self.names.append(a)

    @property
    def prog(self) -> str:
        argv0 = getattr(self, "argv0", None) or getattr(getattr(self, "pp", None), "argv0", None) or "apt"
        return str(argv0).rsplit("/", 1)[-1]

    @inlineCallbacks
    def start(self):
        self._parse()
        self.state = instance_state.of(self.protocol)
        try:
            if self.bad_option:
                opt = self.bad_option.lstrip("-")
                self.errorWrite(f"E: Command line option '{opt}' [from {self.bad_option}] is not understood in combination with the other options.\n")
                self.exit_code = 100
            elif self.subcmd in ("", "help"):
                self.do_help()
            elif self.subcmd == "version":
                self.do_version()
            elif self.subcmd == "moo":
                self.do_moo()
            elif self.subcmd in ("list",):
                self.do_list()
            elif self.subcmd in ("show", "showpkg", "policy"):
                self.do_show()
            elif self.subcmd in ("search",):
                self.do_search()
            elif self.subcmd in ("update", "install", "reinstall", "remove", "purge", "autoremove", "upgrade", "dist-upgrade", "full-upgrade", "clean", "autoclean", "check", "build-dep", "source", "download", "satisfy", "edit-sources"):
                if int(self.user.get("uid", 0)) != 0 and not self.simulate and self.subcmd not in ("download", "source"):
                    self.do_locked()
                elif self.subcmd == "update":
                    yield self.do_update()
                elif self.subcmd in ("install", "reinstall"):
                    yield self.do_install()
                elif self.subcmd in ("remove", "purge", "autoremove"):
                    yield self.do_remove()
                elif self.subcmd in ("upgrade", "dist-upgrade", "full-upgrade"):
                    self.do_upgrade()
                elif self.subcmd in ("clean", "autoclean", "check"):
                    if self.subcmd == "check":
                        self.write_lists()
                else:
                    self.write_lists()
            else:
                self.errorWrite(f"E: Invalid operation {self.subcmd}\n")
                self.exit_code = 100
        finally:
            self.exit()

    # -- output helpers ---------------------------------------------------

    def out(self, text: str, level: int = 1) -> None:
        """Write unless -q is at least ``level`` (apt's -qq drops all but
        dpkg's own lines and errors)."""
        if self.quiet < level:
            self.write(text)

    def write_lists(self) -> None:
        if self.quiet == 0:
            self.write("Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n")
        elif self.quiet == 1:
            self.write("Reading package lists...\nBuilding dependency tree...\nReading state information...\n")

    def sleep(self, lo: float, hi: float | None = None) -> defer.Deferred[Any]:
        d: defer.Deferred[Any] = defer.Deferred()
        t = random.uniform(lo, hi) if hi else lo
        self.callLater(t, d.callback, None)
        return d

    # -- package knowledge ------------------------------------------------

    def preinstalled(self) -> dict[str, str]:
        from cowrie.commands.sys_utils import Command_dpkg

        ns = SimpleNamespace(protocol=self.protocol, _PACKAGES=Command_dpkg._PACKAGES)
        return {row[0]: row[1] for row in Command_dpkg._installed(ns)}  # type: ignore[arg-type]

    def ppas(self) -> list[str]:
        return list(self.state.get("ppas") or [])

    def candidate(self, name: str) -> tuple[str, str, int, int, tuple[str, ...], tuple[str, ...], str] | None:
        """(version, component, dl kB, inst kB, deps, binaries, description)
        apt would install for ``name``, or None if no source carries it."""
        entry = debpkg.CATALOGUE.get(name)
        if name in debpkg.NOT_IN_JAMMY:
            unlocked = any(name in debpkg.PPA_PACKAGES.get(p, ()) for p in self.ppas())
            if not unlocked or entry is None:
                return None
            return entry
        if entry is not None:
            return entry
        if not _NAME_RE.match(name) or not _PLAUSIBLE.search(name):
            return None
        h = zlib.crc32(name.encode())
        dl = 20 + h % 900
        is_lib = name.startswith("lib") or name.endswith(("-dev", "-data", "-common", "-doc"))
        bins = () if is_lib else (f"/usr/bin/{name}",)
        return (debpkg.stable_version(name), "universe", dl, int(dl * 3.1), (), bins, f"{name} package")

    def source_line(self, n: int, name: str, ver: str, comp: str, size: int) -> str:
        if comp == "ppa":
            ppa = next((p for p in self.ppas() if name in debpkg.PPA_PACKAGES.get(p, ())), "ppa:unknown/ppa")
            return f"Get:{n} {_ppa_url(ppa)} jammy/main amd64 {name} amd64 {ver} [{_kb(size)}]\n"
        pocket = "jammy-updates" if "ubuntu" in ver and comp == "main" else "jammy"
        return f"Get:{n} http://archive.ubuntu.com/ubuntu {pocket}/{comp} amd64 {name} amd64 {ver} [{_kb(size)}]\n"

    # -- subcommands ------------------------------------------------------

    @inlineCallbacks
    def do_update(self):
        lines = [
            "Hit:1 http://archive.ubuntu.com/ubuntu jammy InRelease",
            "Get:2 http://archive.ubuntu.com/ubuntu jammy-updates InRelease [128 kB]",
            "Get:3 http://security.ubuntu.com/ubuntu jammy-security InRelease [129 kB]",
            "Get:4 http://archive.ubuntu.com/ubuntu jammy-backports InRelease [127 kB]",
            "Hit:5 https://download.docker.com/linux/ubuntu jammy InRelease",
            "Hit:6 https://developer.download.nvidia.com/compute/cuda/repos/ubuntu2204/x86_64  InRelease",
            "Hit:7 https://nvidia.github.io/libnvidia-container/stable/deb/amd64  InRelease",
        ]
        n = len(lines)
        for ppa in self.ppas():
            n += 1
            lines.append(f"Hit:{n} {_ppa_url(ppa)} jammy InRelease")
        for line in lines:
            self.out(line + "\n")
            yield self.sleep(0.05, 0.25)
        self.out("Fetched 384 kB in 1s (412 kB/s)\n")
        self.write_lists()
        if self.prog == "apt":
            self.out(f"{len(_HELD)} packages can be upgraded. Run 'apt list --upgradable' to see them.\n")

    def summary(self, new: int, removed: int = 0) -> None:
        self.out(f"0 upgraded, {new} newly installed, {removed} to remove and {len(_HELD)} not upgraded.\n")

    @inlineCallbacks
    def do_install(self):
        self.write_lists()
        if not self.names:
            self.summary(0)
            return
        have = self.preinstalled()
        mine = debpkg.installed(self.protocol)
        reinstall = self.subcmd == "reinstall"
        requested: list[str] = []
        for raw in self.names:
            name = raw.split("=", 1)[0].split("/", 1)[0]
            if name.endswith((":amd64", ":all", ":any")):
                name = name.rsplit(":", 1)[0]
            if name.endswith(".deb") or "/" in raw and raw.startswith((".", "/")):
                self.errorWrite(f"E: Unsupported file {raw} given on commandline\n")
                self.exit_code = 100
                return
            requested.append(name)
        plan: list[str] = []
        newest: list[tuple[str, str]] = []

        def add(name: str, top: bool) -> bool:
            if name in plan:
                return True
            if name in have and not (reinstall and top):
                if top:
                    newest.append((name, have[name]))
                return True
            if name in mine and not (reinstall and top):
                if top:
                    newest.append((name, str(mine[name].get("version"))))
                return True
            cand = self.candidate(name)
            if cand is None:
                return False
            plan.append(name)
            for dep in cand[4]:
                add(dep, False)
            return True

        for name in requested:
            if not add(name, True):
                self.errorWrite(f"E: Unable to locate package {name}\n")
                self.exit_code = 100
                return
        for name, ver in newest:
            self.out(f"{name} is already the newest version ({ver}).\n")
        if not plan:
            self.summary(0)
            return
        cands = {n: self.candidate(n) for n in plan}
        extra = [n for n in plan if n not in requested]
        if extra:
            self.out("The following additional packages will be installed:\n")
            self.out(self._wrap(extra))
        self.out("The following NEW packages will be installed:\n")
        self.out(self._wrap(sorted(plan)))
        self.summary(len(plan))
        dl = sum(c[2] for c in cands.values() if c)
        inst = sum(c[3] for c in cands.values() if c)
        if self.simulate:
            for n in plan:
                c = cands[n]
                assert c is not None
                self.write(f"Inst {n} ({c[0]} Ubuntu:22.04/jammy [amd64])\n")
            for n in plan:
                c = cands[n]
                assert c is not None
                self.write(f"Conf {n} ({c[0]} Ubuntu:22.04/jammy [amd64])\n")
            return
        self.out(f"Need to get {_kb(dl)} of archives.\n")
        self.out(f"After this operation, {_kb(inst)} of additional disk space will be used.\n")
        if extra and not self.assume_yes:
            self.write("Do you want to continue? [Y/n] ")
            if not (yield self._confirm()):
                self.write("Abort.\n")
                self.exit_code = 1
                return
        for i, n in enumerate(plan, 1):
            c = cands[n]
            assert c is not None
            self.out(self.source_line(i, n, c[0], c[1], c[2]))
            yield self.sleep(0.1, 0.4)
        self.out(f"Fetched {_kb(dl)} in {max(1, dl // 3000)}s ({_kb(min(dl, 2900) * 1.0)}/s)\n")
        if self.download_only:
            self.out("Download complete and in download only mode\n")
            return
        first = True
        for n in plan:
            c = cands[n]
            assert c is not None
            if n not in mine:
                self.write(f"Selecting previously unselected package {n}.\n")
            if first:
                self.write(f"(Reading database ... {debpkg.dpkg_file_base() + len(mine) * 37} files and directories currently installed.)\n")
                first = False
            self.write(f"Preparing to unpack .../{n}_{c[0].split(':')[-1]}_amd64.deb ...\n")
            self.write(f"Unpacking {n} ({c[0]}) ...\n")
            yield self.sleep(0.05, 0.25)
        for n in plan:
            c = cands[n]
            assert c is not None
            files = self._lay_down(n, c[0], c[5])
            if files is None:
                return
            debpkg.record(self.protocol, n, c[0], c[6], files)
            self.write(f"Setting up {n} ({c[0]}) ...\n")
            if n.startswith("tigervnc-standalone"):
                self.write("update-alternatives: using /usr/bin/tigervncserver to provide /usr/bin/vncserver (vncserver) in auto mode\n")
                self.write("update-alternatives: using /usr/bin/Xtigervnc to provide /usr/bin/Xvnc (Xvnc) in auto mode\n")
            elif n == "tigervnc-tools":
                self.write("update-alternatives: using /usr/bin/tigervncpasswd to provide /usr/bin/vncpasswd (vncpasswd) in auto mode\n")
            yield self.sleep(0.05, 0.2)
        self.write("Processing triggers for man-db (2.10.2-1) ...\n")
        self.out(
            "Scanning processes...                                                          \n"
            "Scanning candidates...                                                         \n"
            "Scanning linux images...                                                       \n\n"
            "Running kernel seems to be up-to-date.\n\n"
            "No services need to be restarted.\n\n"
            "No containers need to be restarted.\n\n"
            "No user sessions are running outdated binaries.\n\n"
            "No VM guests are running outdated hypervisor (qemu) binaries on this host.\n"
        )

    def _wrap(self, names: list[str]) -> str:
        out, line = [], " "
        for n in names:
            if len(line) + len(n) + 1 > 79:
                out.append(line)
                line = " "
            line += " " + n
        out.append(line)
        return "\n".join(out) + "\n"

    def _confirm(self) -> defer.Deferred[bool]:
        data = getattr(self, "input_data", None)
        d: defer.Deferred[bool] = defer.Deferred()
        if isinstance(data, bytes):
            answer = data.decode("utf-8", "replace").splitlines()[:1]
            self.write((answer[0] if answer else "") + "\n")
            d.callback(not answer or answer[0].strip().lower() in ("", "y", "yes"))
            return d
        self._pending_confirm = d
        return d

    def lineReceived(self, line: str) -> None:
        d = getattr(self, "_pending_confirm", None)
        if d is not None and not d.called:
            self._pending_confirm = None
            d.callback(line.strip().lower() in ("", "y", "yes"))

    def handle_CTRL_C(self) -> None:
        d = getattr(self, "_pending_confirm", None)
        if d is not None and not d.called:
            self._pending_confirm = None
            self.write("^C\n")
            d.callback(False)
            return
        super().handle_CTRL_C()

    def _lay_down(self, package: str, version: str, binaries: tuple[str, ...]) -> list[str] | None:
        written: list[str] = []
        for path in binaries:
            data = pkgbin.stub(package, path, version)
            try:
                if not self.fs.exists(path):
                    self.fs.mkfile(path, 0, 0, len(data), 0o100755)
                node = self.fs.getfile(path)
                if node is not None:
                    node[fsmod.A_CONTENTS] = data
                    node[fsmod.A_SIZE] = len(data)
                    node[fsmod.A_REALFILE] = None
            except fsmod.OperationNotPermitted:
                self.errorWrite(
                    f"dpkg: error processing archive /var/cache/apt/archives/{package}_{version}_amd64.deb (--unpack):\n"
                    f" unable to create '{path}.dpkg-new' (while processing '.{path}'): Operation not permitted\n"
                    "E: Sub-process /usr/bin/dpkg returned an error code (1)\n"
                )
                self.exit_code = 100
                return None
            written.append(path)
        written.append(f"/usr/share/doc/{package}/copyright")
        return written

    @inlineCallbacks
    def do_remove(self):
        self.write_lists()
        mine = debpkg.installed(self.protocol)
        have = self.preinstalled()
        targets = []
        for raw in self.names:
            name = raw.split("=", 1)[0]
            if name in mine:
                targets.append(name)
            elif name in have:
                self.errorWrite(
                    "Some packages could not be installed. This may mean that you have\n"
                    "requested an impossible situation or if you are using the unstable\n"
                    "distribution that some required packages have not yet been created\n"
                    "or been moved out of Incoming.\n"
                    "The following information may help to resolve the situation:\n\n"
                    "The following packages have unmet dependencies:\n"
                    f" ubuntu-server : Depends: {name} but it is not going to be installed\n"
                    "E: Error, pkgProblemResolver::Resolve generated breaks, this may be caused by held packages.\n"
                )
                self.exit_code = 100
                return
            elif self.candidate(name) is not None:
                self.out(f"Package '{name}' is not installed, so not removed\n")
            else:
                self.errorWrite(f"E: Unable to locate package {name}\n")
                self.exit_code = 100
                return
        if not targets:
            self.summary(0)
            return
        self.out("The following packages will be REMOVED:\n")
        self.out(self._wrap([t + ("*" if self.purge or self.subcmd == "purge" else "") for t in targets]))
        self.out(f"0 upgraded, 0 newly installed, {len(targets)} to remove and {len(_HELD)} not upgraded.\n")
        self.out(f"After this operation, {_kb(sum(debpkg.CATALOGUE.get(t, (0, 0, 0, 300))[3] for t in targets))} disk space will be freed.\n")
        if self.simulate:
            for t in targets:
                self.write(f"Remv {t} [{mine[t].get('version')}]\n")
            return
        if not self.assume_yes:
            self.write("Do you want to continue? [Y/n] ")
            if not (yield self._confirm()):
                self.write("Abort.\n")
                self.exit_code = 1
                return
        self.write(f"(Reading database ... {debpkg.dpkg_file_base() + len(mine) * 37} files and directories currently installed.)\n")
        pkgs = self.state.get("packages") or {}
        for t in targets:
            info = pkgs.pop(t, {})
            self.write(f"Removing {t} ({info.get('version')}) ...\n")
            for f in info.get("files") or ():
                try:
                    if self.fs.isfile(f):
                        self.fs.remove(f)
                except Exception:
                    pass
        self.write("Processing triggers for man-db (2.10.2-1) ...\n")

    def do_upgrade(self) -> None:
        self.write_lists()
        self.out("Calculating upgrade... Done\n")
        self.out("The following packages have been kept back:\n")
        self.out(self._wrap(list(_HELD)))
        self.out(f"0 upgraded, 0 newly installed, 0 to remove and {len(_HELD)} not upgraded.\n")

    def do_list(self) -> None:
        args = list(self.args)
        if "--upgradable" in args:
            self.out("Listing... Done\n")
            for n in _HELD:
                self.write(f"{n}/unknown 550.144.03-0ubuntu1 amd64 [upgradable from: 550.127.05-0ubuntu1]\n")
            return
        rows = dict(self.preinstalled())
        rows.update({k: str(v.get("version")) for k, v in debpkg.installed(self.protocol).items()})
        pats = list(self.names)
        self.out("Listing... Done\n")
        import fnmatch

        for n in sorted(rows):
            if pats and not any(fnmatch.fnmatch(n, p) for p in pats):
                continue
            self.write(f"{n}/jammy-updates,now {rows[n]} amd64 [installed]\n")
        if "--installed" not in args and pats:
            for p in pats:
                if p not in rows and self.candidate(p) is not None:
                    c = self.candidate(p)
                    assert c is not None
                    self.write(f"{p}/jammy {c[0]} amd64\n")

    def do_show(self) -> None:
        have = self.preinstalled()
        mine = debpkg.installed(self.protocol)
        for name in self.names:
            c = self.candidate(name)
            ver = have.get(name) or (str(mine[name].get("version")) if name in mine else (c[0] if c else None))
            if ver is None:
                self.errorWrite(f"N: Unable to locate package {name}\nE: No packages found\n")
                self.exit_code = 100
                return
            if self.subcmd == "policy":
                inst = ver if (name in have or name in mine) else "(none)"
                self.write(f"{name}:\n  Installed: {inst}\n  Candidate: {ver}\n  Version table:\n     {ver} 500\n        500 http://archive.ubuntu.com/ubuntu jammy/main amd64 Packages\n")
                continue
            desc = c[6] if c else next((d for n, _v, d in debpkg.BASE if n == name), name)
            comp = c[1] if c else "main"
            self.write(
                f"Package: {name}\nVersion: {ver}\nPriority: optional\nSection: {'universe/' if comp == 'universe' else ''}utils\n"
                f"Origin: Ubuntu\nMaintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\n"
                f"Installed-Size: {_kb(c[3] if c else 400)}\nDownload-Size: {_kb(c[2] if c else 120)}\n"
                f"APT-Sources: http://archive.ubuntu.com/ubuntu jammy/{comp} amd64 Packages\nDescription: {desc}\n\n"
            )

    def do_search(self) -> None:
        if not self.names:
            self.errorWrite("E: You must give at least one search pattern\n")
            self.exit_code = 100
            return
        self.out("Sorting... Done\nFull Text Search... Done\n")
        pat = self.names[0].lower()
        for name, entry in sorted(debpkg.CATALOGUE.items()):
            if name in debpkg.NOT_IN_JAMMY and self.candidate(name) is None:
                continue
            if pat in name or pat in entry[6].lower():
                self.write(f"{name}/jammy {entry[0]} amd64\n  {entry[6]}\n\n")

    def do_version(self) -> None:
        self.write("apt 2.4.13 (amd64)\n")

    def do_help(self) -> None:
        self.write(
            f"""apt 2.4.13 (amd64)
Usage: {self.prog} [options] command
       {self.prog} [options] install|remove pkg1 [pkg2 ...]

Most used commands:
  update - Retrieve new lists of packages
  upgrade - Perform an upgrade
  install - Install new packages (pkg is libc6 not libc6.deb)
  reinstall - Reinstall packages (pkg is libc6 not libc6.deb)
  remove - Remove packages
  purge - Remove packages and config files
  autoremove - Remove automatically all unused packages
  dist-upgrade - Distribution upgrade, see apt-get(8)
  full-upgrade - upgrade the system by removing/installing/upgrading packages
  search - search in package descriptions
  show - show package details
  list - list packages based on package names
  clean - Erase downloaded archive files
  autoclean - Erase old downloaded archive files

See {self.prog}(8) for more information about the available commands.
Configuration options and syntax is detailed in apt.conf(5).
Information about how to configure sources can be found in sources.list(5).
Package and version choices can be expressed via apt_preferences(5).
Security details are available in apt-secure(8).
                                        This APT has Super Cow Powers.
"""
        )

    def do_moo(self) -> None:
        self.write(
            "                 (__) \n                 (oo) \n           /------\\/ \n"
            "          / |    ||   \n         *  /\\---/\\ \n            ~~   ~~   \n"
            '..."Have you mooed today?"...\n'
        )

    def do_locked(self) -> None:
        self.errorWrite(
            "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\n"
            "E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?\n"
        )
        self.exit_code = 100


class Command_add_apt_repository(HoneyPotCommand):
    """add-apt-repository [-y] ppa:owner/name | 'deb ...' ; --remove."""

    def call(self) -> None:
        args = list(self.args)
        if "-h" in args or "--help" in args or not [a for a in args if not a.startswith("-")]:
            self.write(
                "usage: add-apt-repository [-h] [-d] [-r] [-s] [-p POCKET] [-c COMPONENT]\n"
                "                          [-y] [-n] [-l] [-L] [-P PPA] [-C CLOUD] [-U URI]\n"
                "                          [-S SOURCESLIST]\n"
                "                          [line]\n"
            )
            if not ("-h" in args or "--help" in args):
                self.exit_code = 2
            return
        if int(self.user.get("uid", 0)) != 0:
            self.errorWrite("Error: must run as root\n")
            self.exit_code = 1
            return
        line = next(a for a in args if not a.startswith("-"))
        remove = "-r" in args or "--remove" in args
        state = instance_state.of(self.protocol)
        ppas: list[str] = state.setdefault("ppas", [])
        if line.startswith("ppa:"):
            if "/" not in line[4:]:
                line += "/ppa"
            owner, name = line[4:].split("/", 1)
            if not re.match(r"^[a-z0-9][a-z0-9+.\-]*$", owner) or not re.match(r"^[a-z0-9][a-z0-9+.\-]*$", name):
                self.errorWrite(f"ERROR: '{line}' is not a valid PPA\n")
                self.exit_code = 1
                return
            if remove:
                if line in ppas:
                    ppas.remove(line)
                self.write(f"Repository: 'Types: deb\nURIs: {_ppa_url(line)}/\nSuites: jammy\nComponents: main\n'\n")
                return
            known = line in debpkg.PPA_PACKAGES
            self.write(f"Repository: 'deb {_ppa_url(line)}/ jammy main'\n")
            if known:
                self.write("Description:\nFastfetch PPA. Updated weekly.\nMore info: https://launchpad.net/~zhangsongcui3371/+archive/ubuntu/fastfetch\n")
            else:
                self.write(f"More info: https://launchpad.net/~{owner}/+archive/ubuntu/{name}\n")
            self.write("Adding repository.\n")
            if "-y" not in args and "--yes" not in args:
                self.write("Press [ENTER] to continue or Ctrl-c to cancel.\n")
            if line not in ppas:
                ppas.append(line)
            self.write(f"Adding deb entry to /etc/apt/sources.list.d/{owner}-ubuntu-{name}-jammy.list\n")
            self.write(f"Adding disabled deb-src entry to /etc/apt/sources.list.d/{owner}-ubuntu-{name}-jammy.list\n")
            self.write(f"Adding key to /etc/apt/trusted.gpg.d/{owner}-ubuntu-{name}.gpg with fingerprint {zlib.crc32(line.encode()):08X}{zlib.crc32(line[::-1].encode()):08X}\n")
            self._write_list(f"/etc/apt/sources.list.d/{owner}-ubuntu-{name}-jammy.list", f"deb {_ppa_url(line)}/ jammy main\n# deb-src {_ppa_url(line)}/ jammy main\n")
            if "-n" not in args and "--no-update" not in args:
                self.write(
                    "Hit:1 http://archive.ubuntu.com/ubuntu jammy InRelease\n"
                    "Hit:2 http://archive.ubuntu.com/ubuntu jammy-updates InRelease\n"
                    "Hit:3 http://security.ubuntu.com/ubuntu jammy-security InRelease\n"
                    f"Get:4 {_ppa_url(line)} jammy InRelease [18.1 kB]\n"
                    f"Get:5 {_ppa_url(line)} jammy/main amd64 Packages [1,032 B]\n"
                    "Fetched 19.1 kB in 1s (21.6 kB/s)\nReading package lists... Done\n"
                )
            return
        if remove:
            return
        self.write(f"Repository: '{line}'\nAdding repository.\n")
        self.write("Adding deb entry to /etc/apt/sources.list.d/archive_uri-jammy.list\n")

    def _write_list(self, path: str, text: str) -> None:
        data = text.encode()
        try:
            if not self.fs.exists(path):
                self.fs.mkfile(path, 0, 0, len(data), 0o100644)
            node = self.fs.getfile(path)
            if node is not None:
                node[fsmod.A_CONTENTS] = data
                node[fsmod.A_SIZE] = len(data)
                node[fsmod.A_REALFILE] = None
        except Exception:
            return


for _p in ("apt-get", "apt"):
    for _d in ("", "/usr/bin/", "/bin/"):
        commands[f"{_d}{_p}"] = Command_aptget
for _d in ("", "/usr/bin/", "/bin/"):
    commands[f"{_d}add-apt-repository"] = Command_add_apt_repository
