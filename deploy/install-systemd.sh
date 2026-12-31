#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Bare-metal systemd installer for Veneer (Ubuntu / Debian / Rocky / Alma).
#
#   sudo deploy/install-systemd.sh [persona.yaml]      # install or upgrade (idempotent)
#   sudo deploy/install-systemd.sh --uninstall         # remove units/code, KEEP data/
#   sudo deploy/install-systemd.sh --uninstall --purge # also delete data/ and the service users
#
# Installs to $VENEER_DIR (default /opt/veneer), compiles persona.yaml -> runtime/,
# verifies it, and registers hardened veneer-ssh, veneer-beacon and veneer-elf-emu
# units (systemd >= 248), each under its OWN unprivileged user:
#   veneer-ssh     SSH honeypot; owns data/ssh and the SSH host keys in runtime/
#   veneer-beacon  AI/infra beacon; owns data/beacon; reads only the non-secret part of runtime/
#   veneer-emu     Unicorn ELF emulator; no network, no access to runtime/ or data/
# A UID-scoped nftables egress filter (veneer-egress.service) is installed when nft is
# available. Upgrades never touch data/ (logs, captured payloads). If any step fails,
# persona, runtime/ (incl. SSH host keys), code, venv and units are restored and units
# restarted.
#
# Environment:
#   VENEER_DIR=/opt/veneer        install prefix
#   VENEER_PYTHON=python3         interpreter used to create the venv (>= 3.11)
#   VENEER_REDIRECT_PORT_22=1     redirect TCP :22 -> honeypot SSH port (with lockout pre-check)
#   VENEER_REDIRECT_FORCE=1       skip the lockout pre-check (dangerous)
#   VENEER_FW_BACKEND=nft|iptables  force firewall backend (default: auto, nft preferred)
#   VENEER_EGRESS=auto|0|1        UID egress filter: auto (default), 0 = off, 1 = require nft
#   VENEER_DNS_RESOLVERS="a b"    resolvers veneer-ssh may query (default: /etc/resolv.conf)
set -euo pipefail

INSTALL_DIR="${VENEER_DIR:-/opt/veneer}"
PYTHON_BIN="${VENEER_PYTHON:-python3}"
REDIRECT_PORT_22="${VENEER_REDIRECT_PORT_22:-0}"
EGRESS_MODE="${VENEER_EGRESS:-auto}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UNITS=(veneer-ssh.service veneer-beacon.service veneer-elf-emu.service)
REDIRECT_UNIT=veneer-redirect.service
EGRESS_UNIT=veneer-egress.service
SYSTEMD_DIR=/etc/systemd/system
CODE_ITEMS=(src scripts presets etc honeyfs txtcmds deploy pyproject.toml README.md LICENSE NOTICE)
SVC_USERS=(veneer-ssh veneer-beacon veneer-emu)
SOCK_GROUP=veneer-sock   # primary group of the veneer-ssh/veneer-emu *units* only: owns the emu socket
RT_GROUP=veneer-runtime  # primary group of the veneer-beacon *unit* only: reads the shared part of runtime/
LEGACY_USER=veneer       # single-user installs before the per-role split
STAMP="$(date +%Y%m%d-%H%M%S)"

log()  { echo "[veneer] $*"; }
warn() { echo "[veneer] WARNING: $*" >&2; }
die()  { echo "[veneer] ERROR: $*" >&2; exit 1; }

usage() {
  awk 'NR >= 3 { if (/^#/) { sub(/^# ?/, ""); print } else exit }' "${BASH_SOURCE[0]}"
  exit "${1:-0}"
}

MODE=install
PURGE=0
PERSONA_ARG=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --uninstall) MODE=uninstall ;;
    --purge) PURGE=1 ;;
    -h|--help) usage 0 ;;
    -*) echo "Unknown option: $1" >&2; usage 1 ;;
    *) [[ -z "$PERSONA_ARG" ]] || die "only one persona file may be given"; PERSONA_ARG="$1" ;;
  esac
  shift
done

[[ $EUID -eq 0 ]] || die "run as root: sudo $0 $*"

# Guard every rm -rf below against a bad prefix. Normalize first, so that "/opt/", "/opt/."
# "/opt/x/.." and symlinks cannot slip past the list. /home and /root are useless anyway:
# the units run with ProtectHome=true.
[[ "$INSTALL_DIR" == /* ]] || die "VENEER_DIR must be an absolute path (got $INSTALL_DIR)"
INSTALL_DIR="$(realpath -m -- "$INSTALL_DIR")"
case "$INSTALL_DIR" in
  /usr/local/?*/?*|/usr/local/veneer*) ;;
  /|/opt|/srv|/mnt|/media|/tmp|/home|/home/*|/root|/root/*|/var|/var/*|/etc|/etc/*|/usr|/usr/*|\
  /bin|/bin/*|/sbin|/sbin/*|/lib*|/boot|/boot/*|/dev|/dev/*|/proc|/proc/*|/run|/run/*|/sys|/sys/*)
    die "refusing unsafe VENEER_DIR=$INSTALL_DIR (use a dedicated directory such as /opt/veneer)" ;;
esac
MARKER="$INSTALL_DIR/.veneer-installed"

# True if INSTALL_DIR is recognizably ours. pyproject.toml covers installs predating MARKER.
is_veneer_dir() {
  [[ -f "$MARKER" ]] || grep -qs '^name = "veneer"' "$INSTALL_DIR/pyproject.toml"
}

ACTIVE_UNITS=()
record_active_units() {
  local u
  ACTIVE_UNITS=()
  # Egress filter and sensors first, so the :22 redirect only comes back once its target
  # is listening and the sensors never run unfiltered.
  for u in "$EGRESS_UNIT" "${UNITS[@]}" "$REDIRECT_UNIT"; do
    if systemctl is-active --quiet "$u"; then ACTIVE_UNITS+=("$u"); fi
  done
}

was_active() {
  local u
  for u in ${ACTIVE_UNITS[@]+"${ACTIVE_UNITS[@]}"}; do
    [[ "$u" == "$1" ]] && return 0
  done
  return 1
}

stop_units() {
  local u
  for u in "$REDIRECT_UNIT" "${UNITS[@]}" "$EGRESS_UNIT"; do
    if systemctl is-active --quiet "$u"; then
      systemctl stop "$u" || true
    fi
  done
}

# --------------------------------------------------------------------------- uninstall
if [[ "$MODE" == uninstall ]]; then
  if [[ -d "$INSTALL_DIR" ]]; then
    is_veneer_dir || die "$INSTALL_DIR has no .veneer-installed marker or Veneer pyproject.toml;
       refusing to delete anything there. Check VENEER_DIR, or remove it by hand."
    touch "$MARKER"  # keeps a later --uninstall --purge possible once pyproject.toml is gone
  fi
  log "Uninstalling Veneer from $INSTALL_DIR"
  stop_units
  if [[ -x "$INSTALL_DIR/deploy/veneer-redirect.sh" ]]; then
    "$INSTALL_DIR/deploy/veneer-redirect.sh" down || true
    "$INSTALL_DIR/deploy/veneer-redirect.sh" egress-down || true
  fi
  for u in "$REDIRECT_UNIT" "${UNITS[@]}" "$EGRESS_UNIT"; do
    systemctl disable "$u" >/dev/null 2>&1 || true
    rm -f "$SYSTEMD_DIR/$u"
  done
  systemctl daemon-reload
  systemctl reset-failed "${UNITS[@]}" "$REDIRECT_UNIT" "$EGRESS_UNIT" >/dev/null 2>&1 || true

  if [[ -d "$INSTALL_DIR" ]]; then
    for item in "${CODE_ITEMS[@]}" .venv runtime runtime.prev .rollback; do
      rm -rf "${INSTALL_DIR:?}/$item"
    done
  fi

  if [[ "$PURGE" == 1 ]]; then
    rm -rf "${INSTALL_DIR:?}"
    for u in "${SVC_USERS[@]}" "$LEGACY_USER"; do
      id -u "$u" >/dev/null 2>&1 && userdel "$u" 2>/dev/null || true
      getent group "$u" >/dev/null 2>&1 && groupdel "$u" 2>/dev/null || true
    done
    for g in "$SOCK_GROUP" "$RT_GROUP"; do
      getent group "$g" >/dev/null 2>&1 && groupdel "$g" 2>/dev/null || true
    done
    log "Purged $INSTALL_DIR (including data/) and the Veneer service users."
  else
    log "Removed units, code, venv and runtime. Preserved: $INSTALL_DIR/data, persona.yaml, backups/."
    log "Run again with --uninstall --purge to delete everything."
  fi
  exit 0
fi

# --------------------------------------------------------------------------- preflight
command -v systemctl >/dev/null 2>&1 || die "systemd is required"
command -v "$PYTHON_BIN" >/dev/null 2>&1 || die "$PYTHON_BIN not found (install python3 >= 3.11)"
"$PYTHON_BIN" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
  || die "$PYTHON_BIN is $("$PYTHON_BIN" -V 2>&1); Veneer needs Python >= 3.11 (set VENEER_PYTHON)"
"$PYTHON_BIN" -c 'import venv, ensurepip' 2>/dev/null \
  || die "python venv module missing (Debian/Ubuntu: apt install python3-venv)"
[[ -f "$REPO_ROOT/pyproject.toml" && -d "$REPO_ROOT/src/veneer" ]] \
  || die "cannot locate the Veneer source tree at $REPO_ROOT"
SYSTEMD_VERSION="$(systemctl --version 2>/dev/null | awk 'NR == 1 {print $2}')"
if [[ "$SYSTEMD_VERSION" =~ ^[0-9]+$ ]] && (( SYSTEMD_VERSION < 248 )); then
  warn "systemd $SYSTEMD_VERSION < 248: PrivateIPC=, ProtectProc=, ProcSubset= are unknown to it and will be ignored."
fi

UPGRADE=0
[[ -f "$INSTALL_DIR/persona.yaml" ]] && UPGRADE=1

# Persona: explicit arg > existing installed persona (upgrade) > ./persona.yaml
if [[ -n "$PERSONA_ARG" ]]; then
  PERSONA_SRC="$PERSONA_ARG"
elif [[ "$UPGRADE" == 1 ]]; then
  PERSONA_SRC="$INSTALL_DIR/persona.yaml"
else
  PERSONA_SRC="persona.yaml"
fi
if [[ ! -f "$PERSONA_SRC" ]]; then
  die "persona file not found: $PERSONA_SRC
       Create one first with: veneer init --preset dgx-h100-8x"
fi
PERSONA_SRC="$(cd "$(dirname "$PERSONA_SRC")" && pwd)/$(basename "$PERSONA_SRC")"

# --------------------------------------------------------------------------- port-22 safety
VENV="$INSTALL_DIR/.venv"
if [[ "$REDIRECT_PORT_22" == 1 && "${VENEER_REDIRECT_FORCE:-0}" != 1 ]]; then
  # Fail BEFORE changing anything if redirecting :22 would lock the operator out.
  bash "$REPO_ROOT/deploy/veneer-redirect.sh" check
fi

# The marker written below authorizes --purge, so never adopt someone else's directory.
if [[ -d "$INSTALL_DIR" && "$UPGRADE" == 0 ]] && ! is_veneer_dir; then
  foreign="$(find "$INSTALL_DIR" -mindepth 1 -maxdepth 1 ! -name data ! -name backups ! -name lost+found -print -quit)"
  [[ -z "$foreign" ]] || die "$INSTALL_DIR is not empty and is not a Veneer install (found $foreign)"
fi

# --------------------------------------------------------------------------- users + layout
# One user per role. The ssh and emu *units* share the group $SOCK_GROUP so the sensor can
# reach /run/cowrie-elf-emu/emu.sock; it owns no files (UMask=0077, 0700/0600 modes), so
# the shared group grants nothing. The beacon unit runs as group $RT_GROUP, which can read
# the non-secret files of runtime/ (owned by veneer-ssh, group $RT_GROUP). Supplementary
# groups are deliberately not used: PrivateUsers= only maps the unit's own User=/Group=,
# and setgroups() fails for unmapped groups.
for g in "$SOCK_GROUP" "$RT_GROUP"; do
  getent group "$g" >/dev/null 2>&1 || groupadd --system "$g"
done
for u in "${SVC_USERS[@]}"; do
  getent group "$u" >/dev/null 2>&1 || groupadd --system "$u"
  id -u "$u" >/dev/null 2>&1 || useradd --system --gid "$u" --home-dir "$INSTALL_DIR" --no-create-home \
    --shell /usr/sbin/nologin "$u"
done

mkdir -p "$INSTALL_DIR" "$INSTALL_DIR/backups"
chmod 0755 "$INSTALL_DIR"
chmod 0700 "$INSTALL_DIR/backups"
touch "$MARKER"

# --------------------------------------------------------------------------- rollback
ROLLBACK_DIR="$INSTALL_DIR/.rollback"
HAD_RUNTIME=0
[[ -d "$INSTALL_DIR/runtime" ]] && HAD_RUNTIME=1
RUNTIME_STAGE=0  # 1 once any stale runtime.prev is gone and runtime/ may be replaced
UNITS_STAGE=0    # 1 once unit files may have been rewritten
ROLLBACK_LEGACY=0  # 1 if the units being restored predate the per-role users (User=veneer)
BEACON_PORTS=""
MIGRATED_LEGACY=0

# runtime/ (per-role). Shared, non-secret files (profile.json, persona.sqlite, fs.pickle,
# honeyfs/, beacon/facts.json ...): veneer-ssh:$RT_GROUP 0640/0750, so veneer-ssh (owner)
# and veneer-beacon (group) read them and veneer-emu (neither) cannot. SSH-private files
# (host keys, ssh.cfg, userdb, ssh/ role view): veneer-ssh only, 0600/0700. Root-only:
# canaries.json, the full facts.json, ports.env and the compose override.
secure_runtime() {
  local R="$INSTALL_DIR/runtime" f
  chown -R veneer-ssh:"$RT_GROUP" "$R"
  find "$R" -type d -exec chmod 0750 {} +
  find "$R" -type f -exec chmod 0640 {} +
  for f in "$R"/ssh_host_* "$R/ssh.cfg" "$R/userdb.txt" "$R/cmdoutput.json"; do
    if [[ -f "$f" ]]; then chown veneer-ssh:veneer-ssh "$f"; chmod 0600 "$f"; fi
  done
  if [[ -d "$R/ssh" ]]; then
    chown -R veneer-ssh:veneer-ssh "$R/ssh"
    find "$R/ssh" -type d -exec chmod 0700 {} +
    find "$R/ssh" -type f -exec chmod 0600 {} +
  fi
  for f in canaries.json facts.json ports.env docker-compose.override.yml; do
    if [[ -f "$R/$f" ]]; then chown root:root "$R/$f"; chmod 0600 "$R/$f"; fi
  done
}

# Pre-split layout: readable by the single "veneer" group. Used only to roll back to
# units that still run as User=veneer.
secure_runtime_legacy() {
  chown -R root:"$LEGACY_USER" "$INSTALL_DIR/runtime"
  find "$INSTALL_DIR/runtime" -type d -exec chmod 0750 {} +
  find "$INSTALL_DIR/runtime" -type f -exec chmod 0640 {} +
  chown root:root "$INSTALL_DIR/runtime/canaries.json"
  chmod 0600 "$INSTALL_DIR/runtime/canaries.json"
}

# EXIT trap (covers set -e failures, die and signals), disarmed once the install is live.
rollback() {
  local rc=$? item u
  trap - EXIT
  trap '' HUP INT TERM
  set +e
  [[ "$rc" -ne 0 ]] || rc=1
  warn "install failed; restoring the previous state"
  stop_units  # before the unit files and redirect script they use are swapped back

  if [[ "$UPGRADE" == 1 ]]; then
    cp -p "$INSTALL_DIR/backups/persona.yaml.$STAMP" "$INSTALL_DIR/persona.yaml"
  else
    rm -f "$INSTALL_DIR/persona.yaml"
  fi
  if [[ "$RUNTIME_STAGE" == 1 && -d "$INSTALL_DIR/runtime.prev" ]]; then
    rm -rf "${INSTALL_DIR:?}/runtime"
    mv "$INSTALL_DIR/runtime.prev" "$INSTALL_DIR/runtime"
    if [[ "$ROLLBACK_LEGACY" == 1 ]]; then secure_runtime_legacy; else secure_runtime; fi
  elif [[ "$HAD_RUNTIME" == 0 ]]; then
    rm -rf "${INSTALL_DIR:?}/runtime"
  fi
  for item in "${CODE_ITEMS[@]}"; do
    rm -rf "${INSTALL_DIR:?}/$item.new"
    if [[ -e "$ROLLBACK_DIR/code/$item" ]]; then
      rm -rf "${INSTALL_DIR:?}/$item"
      mv "$ROLLBACK_DIR/code/$item" "$INSTALL_DIR/$item"
    fi
  done
  if [[ -d "$ROLLBACK_DIR/venv" ]]; then
    rm -rf "${VENV:?}"
    mv "$ROLLBACK_DIR/venv" "$VENV"
  fi
  if [[ "$UNITS_STAGE" == 1 ]]; then
    for u in "${UNITS[@]}" "$REDIRECT_UNIT" "$EGRESS_UNIT"; do
      if [[ -f "$ROLLBACK_DIR/units/$u" ]]; then
        cp -p "$ROLLBACK_DIR/units/$u" "$SYSTEMD_DIR/$u"
      elif [[ -f "$SYSTEMD_DIR/$u" ]]; then
        systemctl disable "$u" >/dev/null 2>&1
        rm -f "$SYSTEMD_DIR/$u"
      fi
    done
    systemctl daemon-reload
  fi
  for u in ${ACTIVE_UNITS[@]+"${ACTIVE_UNITS[@]}"}; do
    systemctl start "$u" || warn "could not restart $u -> journalctl -u $u -n 50"
  done
  rm -rf "${ROLLBACK_DIR:?}"
  exit "$rc"
}

# Take every backup while the old sensor is still running.
rm -rf "${ROLLBACK_DIR:?}"
mkdir -m 0700 "$ROLLBACK_DIR"
mkdir "$ROLLBACK_DIR/code" "$ROLLBACK_DIR/units"
for u in "${UNITS[@]}" "$REDIRECT_UNIT" "$EGRESS_UNIT"; do
  if [[ -f "$SYSTEMD_DIR/$u" ]]; then cp -p "$SYSTEMD_DIR/$u" "$ROLLBACK_DIR/units/$u"; fi
done
if grep -qs "^User=$LEGACY_USER\$" "$ROLLBACK_DIR/units/veneer-ssh.service"; then ROLLBACK_LEGACY=1; fi
if [[ -d "$VENV" ]]; then cp -a "$VENV" "$ROLLBACK_DIR/venv"; fi

if [[ "$UPGRADE" == 1 ]]; then
  log "Existing install detected -> upgrading in place (data/ is preserved)."
  cp -p "$INSTALL_DIR/persona.yaml" "$INSTALL_DIR/backups/persona.yaml.$STAMP"
  log "Backed up persona.yaml -> backups/persona.yaml.$STAMP"
  if ! cmp -s "$PERSONA_SRC" "$INSTALL_DIR/persona.yaml"; then
    warn "persona changed: identity/seed/canaries will differ from the running sensor."
  fi
fi

record_active_units
trap rollback EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
stop_units

# Replace code atomically per item (removes files deleted upstream; never touches data/).
for item in "${CODE_ITEMS[@]}"; do
  [[ -e "$REPO_ROOT/$item" ]] || { [[ "$item" == README.md ]] && continue; die "missing $item in $REPO_ROOT"; }
  rm -rf "${INSTALL_DIR:?}/$item.new"
  cp -a "$REPO_ROOT/$item" "$INSTALL_DIR/$item.new"
  if [[ -e "$INSTALL_DIR/$item" ]]; then mv "$INSTALL_DIR/$item" "$ROLLBACK_DIR/code/$item"; fi
  mv "$INSTALL_DIR/$item.new" "$INSTALL_DIR/$item"
done
find "$INSTALL_DIR" -path "$INSTALL_DIR/data" -prune -o -type d -name __pycache__ -prune \
  -exec rm -rf {} + 2>/dev/null || true
rm -f "$INSTALL_DIR/src/twisted/plugins/dropin.cache"
[[ "$PERSONA_SRC" -ef "$INSTALL_DIR/persona.yaml" ]] || install -m 0600 -o root -g root "$PERSONA_SRC" "$INSTALL_DIR/persona.yaml"

# data/ is split per role. Pre-split installs kept everything in data/{log,downloads,tty}:
# COPY (never move) it into data/ssh so a rollback to the old units still finds its data;
# the legacy copy is parked after the new units are healthy.
DATA_DIR="$INSTALL_DIR/data"
mkdir -p "$DATA_DIR/ssh/log" "$DATA_DIR/ssh/downloads" "$DATA_DIR/ssh/tty" \
  "$DATA_DIR/beacon/log" "$DATA_DIR/beacon/downloads"
if [[ -d "$DATA_DIR/log" && ! -e "$DATA_DIR/.layout-split" ]]; then
  log "Migrating the pre-split data/ layout to data/ssh and data/beacon (legacy copy is kept)."
  for sub in log downloads tty; do
    if [[ -d "$DATA_DIR/$sub" ]]; then cp -a --no-clobber "$DATA_DIR/$sub/." "$DATA_DIR/ssh/$sub/"; fi
  done
  # Cowrie state kept at the top of data/: the sensor UUID and the random-auth
  # memory of which passwords were already accepted. Losing it changes the
  # sensor ID and makes credentials that worked before start failing, which
  # attackers notice.
  for f in auth_random.json uuid; do
    if [[ -f "$DATA_DIR/$f" ]]; then cp -a --no-clobber "$DATA_DIR/$f" "$DATA_DIR/ssh/$f"; fi
  done
  for f in "$DATA_DIR"/ssh/log/beacon.jsonl*; do
    if [[ -e "$f" ]]; then mv "$f" "$DATA_DIR/beacon/log/"; fi
  done
  MIGRATED_LEGACY=1
fi

# --------------------------------------------------------------------------- venv
if [[ ! -x "$VENV/bin/python" ]] || ! "$VENV/bin/python" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
  rm -rf "${VENV:?}"
  "$PYTHON_BIN" -m venv "$VENV"
fi
"$VENV/bin/pip" install --quiet --disable-pip-version-check --upgrade pip
"$VENV/bin/pip" install --quiet --disable-pip-version-check --upgrade "$INSTALL_DIR"
"$VENV/bin/pip" install --quiet --disable-pip-version-check "unicorn>=2.0" \
  || warn "unicorn unavailable; ELF emulation will report 'unsupported'"
# Pre-build the Twisted plugin cache: the code tree is read-only to the service users.
PYTHONPATH="$INSTALL_DIR/src" "$VENV/bin/python" -c \
  "from twisted.plugin import IPlugin, getPlugins; list(getPlugins(IPlugin))" >/dev/null 2>&1 || true

# --------------------------------------------------------------------------- runtime
rm -rf "${INSTALL_DIR:?}/runtime.prev"
RUNTIME_STAGE=1
[[ -d "$INSTALL_DIR/runtime" ]] && mv "$INSTALL_DIR/runtime" "$INSTALL_DIR/runtime.prev"
# Carry SSH host keys forward: the compiler keeps existing keys, so the sensor's host
# fingerprint stays stable across upgrades (a changed key is itself a tell).
mkdir -p "$INSTALL_DIR/runtime"
if compgen -G "$INSTALL_DIR/runtime.prev/ssh_host_*" >/dev/null; then
  cp -p "$INSTALL_DIR"/runtime.prev/ssh_host_* "$INSTALL_DIR/runtime/"
fi
# `seed: auto` draws a new seed on every build, and the seed drives the whole
# identity (hostname, users, keys, IPs): left as-is, each upgrade would turn the
# sensor into a different machine in front of returning attackers. Pin the seed
# the running sensor already has, and on a fresh install write the one this
# build drew back into persona.yaml.
pin_persona_seed() {
  "$VENV/bin/python" - "$INSTALL_DIR/persona.yaml" "$1" <<'PY'
import re, sys
path, seed = sys.argv[1], sys.argv[2]
text = open(path, encoding="utf-8").read()
pattern = re.compile(r"""^seed:[ \t]*(?:auto|"auto"|'auto')?[ \t]*(#.*)?$""", re.M)
if not pattern.search(text):
    sys.exit(1)
text = pattern.sub(lambda m: f'seed: "{seed}"' + (f"  {m.group(1)}" if m.group(1) else ""), text, count=1)
open(path, "w", encoding="utf-8").write(text)
PY
}
profile_seed() {
  "$VENV/bin/python" -c 'import json,sys; print(json.load(open(sys.argv[1])).get("seed") or "")' \
    "$1" 2>/dev/null || true
}
persona_seed_is_auto() {
  grep -Eq "^seed:[[:space:]]*(auto|\"auto\"|'auto')?[[:space:]]*(#.*)?\$" "$INSTALL_DIR/persona.yaml"
}
if persona_seed_is_auto && [[ -f "$INSTALL_DIR/runtime.prev/profile.json" ]]; then
  PREV_SEED="$(profile_seed "$INSTALL_DIR/runtime.prev/profile.json")"
  if [[ -n "$PREV_SEED" ]]; then
    pin_persona_seed "$PREV_SEED" || die "could not pin the running sensor's seed into persona.yaml"
    warn "persona.yaml had 'seed: auto'; pinned the running sensor's seed so its identity is kept."
  fi
fi
# The SSH banner and kernel are drawn from the current distro builds, a table
# each release refreshes. Pin them the same way: a sensor whose banner or
# `uname -r` changes across an upgrade shows returning attackers a new machine.
pin_persona_field() {
  "$VENV/bin/python" - "$INSTALL_DIR/persona.yaml" "$1" "$2" <<'PY'
import re, sys
path, key, value = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(path, encoding="utf-8").read()
line = f'{key}: "{value}"'
auto = re.compile(rf"""^{key}:[ \t]*(?:auto|"auto"|'auto')?[ \t]*(#.*)?$""", re.M)
if auto.search(text):
    text = auto.sub(lambda m: line + (f"  {m.group(1)}" if m.group(1) else ""), text, count=1)
elif re.search(rf"^{key}:", text, re.M):
    sys.exit(1)
else:
    block = f"# Pinned by install-systemd.sh; changing it shows returning attackers a new machine.\n{line}\n"
    seed = re.search(r"^seed:.*$", text, re.M)
    if seed:
        text = text[: seed.end()] + "\n" + block.rstrip("\n") + text[seed.end():]
    else:
        text = text.rstrip("\n") + "\n" + block
open(path, "w", encoding="utf-8").write(text)
PY
}
profile_os_field() {
  "$VENV/bin/python" -c 'import json,sys; print(json.load(open(sys.argv[1]))["os"].get(sys.argv[2]) or "")' \
    "$1" "$2" 2>/dev/null || true
}
persona_field() {
  "$VENV/bin/python" -c 'import sys,yaml; print((yaml.safe_load(open(sys.argv[1])) or {}).get(sys.argv[2]) or "")' \
    "$INSTALL_DIR/persona.yaml" "$1" 2>/dev/null || true
}
persona_field_is_auto() {
  local v; v="$(persona_field "$1")"
  [[ "$v" == "" || "$v" == "auto" ]]
}
# persona.yaml key -> profile.json os.* field it pins
PINNED_FIELDS=("ssh_banner:ssh_banner" "kernel:kernel_version")
PREV_PROFILE="$INSTALL_DIR/runtime.prev/profile.json"
if [[ -f "$PREV_PROFILE" ]] \
  && [[ "$(profile_seed "$PREV_PROFILE")" == "$(persona_field seed)" ]] \
  && [[ "$(profile_os_field "$PREV_PROFILE" profile)" == "$(persona_field os_profile)" ]]; then
  for pair in "${PINNED_FIELDS[@]}"; do
    key="${pair%%:*}"; field="${pair#*:}"
    persona_field_is_auto "$key" || continue
    PREV_VALUE="$(profile_os_field "$PREV_PROFILE" "$field")"
    [[ -n "$PREV_VALUE" ]] || continue
    pin_persona_field "$key" "$PREV_VALUE" || die "could not pin the running sensor's $key into persona.yaml"
    log "Pinned the running sensor's $key into persona.yaml: $PREV_VALUE"
  done
fi
(cd "$INSTALL_DIR" && "$VENV/bin/veneer" build -c "$INSTALL_DIR/persona.yaml" \
  -o "$INSTALL_DIR/runtime" --data "$DATA_DIR/ssh")
"$VENV/bin/veneer" verify -r "$INSTALL_DIR/runtime"
if persona_seed_is_auto; then
  NEW_SEED="$(profile_seed "$INSTALL_DIR/runtime/profile.json")"
  [[ -n "$NEW_SEED" ]] || die "build wrote no seed to runtime/profile.json"
  pin_persona_seed "$NEW_SEED" || die "could not pin the drawn seed into persona.yaml"
  log "Pinned the drawn seed into persona.yaml so later upgrades keep this identity."
fi
for pair in "${PINNED_FIELDS[@]}"; do
  key="${pair%%:*}"; field="${pair#*:}"
  persona_field_is_auto "$key" || continue
  NEW_VALUE="$(profile_os_field "$INSTALL_DIR/runtime/profile.json" "$field")"
  [[ -n "$NEW_VALUE" ]] || die "build wrote no os.$field to runtime/profile.json"
  pin_persona_field "$key" "$NEW_VALUE" || die "could not pin the drawn $key into persona.yaml"
  log "Pinned the drawn $key into persona.yaml: $NEW_VALUE"
done

SSH_PORT="$("$VENV/bin/python" -c 'import json,sys; print(json.load(open(sys.argv[1]))["services"]["ssh"]["listen_port"])' \
  "$INSTALL_DIR/runtime/profile.json" 2>/dev/null || echo 2222)"
BEACON_PORTS="$("$VENV/bin/python" -c \
  'import json,sys; print(",".join(str(p) for p in json.load(open(sys.argv[1]))["services"].get("beacon_ports", [])))' \
  "$INSTALL_DIR/runtime/profile.json" 2>/dev/null || true)"
# The compiler writes runtime/ports.env (VENEER_BEACON_PORTS, VENEER_BEACON_ENABLED); the
# beacon unit reads it and is skipped cleanly (ExecCondition) when no beacon port is enabled.
if [[ ! -f "$INSTALL_DIR/runtime/ports.env" ]]; then
  printf 'VENEER_SSH_PORT=%s\nVENEER_BEACON_PORTS=%s\nVENEER_BEACON_ENABLED=%s\n' \
    "$SSH_PORT" "$BEACON_PORTS" "$([[ -n "$BEACON_PORTS" ]] && echo true || echo false)" \
    > "$INSTALL_DIR/runtime/ports.env"
fi

# --------------------------------------------------------------------------- permissions
# Code + venv: root-owned, read-only to the services. Writable trees: data/ssh
# (veneer-ssh) and data/beacon (veneer-beacon) only. veneer-emu owns nothing and its unit
# does not even mount runtime/ or data/. persona.yaml: root-only.
find "$INSTALL_DIR" -path "$DATA_DIR" -prune -o -exec chown -h root:root {} +
find "$INSTALL_DIR" -path "$DATA_DIR" -prune -o ! -type l -exec chmod go-w {} +
secure_runtime
chmod 0600 "$INSTALL_DIR/persona.yaml"
chown -R veneer-ssh:veneer-ssh "$DATA_DIR/ssh"
chown -R veneer-beacon:veneer-beacon "$DATA_DIR/beacon"
chmod 0700 "$DATA_DIR/ssh" "$DATA_DIR/beacon"
chmod 0700 "$INSTALL_DIR/backups"

# --------------------------------------------------------------------------- units
# Privileged ports (< 1024) need CAP_NET_BIND_SERVICE in the *initial* user namespace, which
# PrivateUsers=true removes. Default personas use 2222 and 8000+, so isolation is the
# default; a persona that binds a low port falls back to caps without PrivateUsers.
low_port() {
  local p
  for p in "$@"; do
    [[ "$p" =~ ^[0-9]+$ ]] && (( p < 1024 )) && return 0
  done
  return 1
}
ISOLATION_ON="CapabilityBoundingSet=
AmbientCapabilities=
PrivateUsers=true"
ISOLATION_LOWPORT="CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
PrivateUsers=false"
SSH_ISOLATION="$ISOLATION_ON"
BEACON_ISOLATION="$ISOLATION_ON"
if low_port "$SSH_PORT"; then
  warn "SSH honeypot port $SSH_PORT is privileged: veneer-ssh.service runs WITHOUT PrivateUsers (prefer a port >= 1024 + the :22 redirect)."
  SSH_ISOLATION="$ISOLATION_LOWPORT"
fi
# shellcheck disable=SC2086  # intentional word splitting of the comma list
if low_port ${BEACON_PORTS//,/ }; then
  warn "A beacon port is privileged: veneer-beacon.service runs WITHOUT PrivateUsers."
  BEACON_ISOLATION="$ISOLATION_LOWPORT"
fi

# Filesystem view: an empty read-only root plus an allowlist of binds. veneer-emu gets
# only the code and the interpreter; ssh/beacon add their own state below.
PY_BIND=""
PY_REAL="$(readlink -f "$VENV/bin/python" 2>/dev/null || true)"
case "$PY_REAL" in
  /usr/*|"") ;;
  /home/*|/root/*) warn "interpreter $PY_REAL lives under /home or /root, which ProtectHome hides; use a system python." ;;
  *) PY_BIND="BindReadOnlyPaths=$(dirname "$(dirname "$PY_REAL")")" ;;
esac
BIND_BASE="BindReadOnlyPaths=/usr
BindReadOnlyPaths=-/lib
BindReadOnlyPaths=-/lib64
BindReadOnlyPaths=-/bin
BindReadOnlyPaths=-/sbin
BindReadOnlyPaths=-/etc/ld.so.cache
BindReadOnlyPaths=-/etc/ld.so.conf
BindReadOnlyPaths=-/etc/ld.so.conf.d
BindReadOnlyPaths=-/etc/alternatives
BindReadOnlyPaths=-/etc/passwd
BindReadOnlyPaths=-/etc/group
BindReadOnlyPaths=-/etc/nsswitch.conf
BindReadOnlyPaths=-/etc/localtime
$PY_BIND"
BIND_NET="BindReadOnlyPaths=-/etc/resolv.conf
BindReadOnlyPaths=-/etc/hosts
BindReadOnlyPaths=-/etc/host.conf
BindReadOnlyPaths=-/etc/gai.conf
BindReadOnlyPaths=-/etc/ssl
BindReadOnlyPaths=-/etc/ca-certificates
BindReadOnlyPaths=-/etc/pki"
BIND_CODE_EMU="BindReadOnlyPaths=$INSTALL_DIR/.venv
BindReadOnlyPaths=$INSTALL_DIR/src
BindReadOnlyPaths=$INSTALL_DIR/scripts"
BIND_CODE_SVC="$BIND_CODE_EMU
BindReadOnlyPaths=$INSTALL_DIR/etc
BindReadOnlyPaths=$INSTALL_DIR/honeyfs
BindReadOnlyPaths=$INSTALL_DIR/txtcmds
BindReadOnlyPaths=$INSTALL_DIR/presets
BindReadOnlyPaths=$INSTALL_DIR/pyproject.toml"

# Shared by all three units. Note the two SystemCallFilter lines: the first is the
# allowlist, the second subtracts from it (a "~" inside a single line is not valid).
# A stray blocked syscall returns EPERM instead of killing the sensor.
read -r -d '' HARDENING <<EOF || true
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
PrivateIPC=true
DevicePolicy=closed
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
ProtectProc=invisible
ProcSubset=pid
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
RemoveIPC=true
KeyringMode=private
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources @mount @debug
SystemCallErrorNumber=EPERM
UMask=0077
LimitCORE=0
MemorySwapMax=0
TemporaryFileSystem=/:ro
$BIND_BASE
EOF

# UID-scoped egress filter (nftables): veneer-beacon may not open outbound connections,
# veneer-ssh only reaches DNS resolvers and global-unicast addresses. See veneer-redirect.sh.
EGRESS_ON=0
EGRESS_WANTS=""
case "$EGRESS_MODE" in
  0|off|no) ;;
  *)
    if [[ "${VENEER_FW_BACKEND:-nft}" == nft ]] && command -v nft >/dev/null 2>&1 && nft list tables >/dev/null 2>&1; then
      EGRESS_ON=1
      EGRESS_WANTS="Wants=$EGRESS_UNIT"
    elif [[ "$EGRESS_MODE" == 1 ]]; then
      die "VENEER_EGRESS=1 but the nftables backend is unavailable"
    else
      warn "nftables unavailable: the UID egress filter is NOT installed. Restrict veneer-ssh/veneer-beacon egress yourself."
    fi
    ;;
esac

UNITS_STAGE=1

if (( EGRESS_ON )); then
  cat > "$SYSTEMD_DIR/$EGRESS_UNIT" <<EOF
[Unit]
Description=Veneer UID-scoped egress filter (nftables)
After=network-pre.target nftables.service
Before=veneer-ssh.service veneer-beacon.service

[Service]
Type=oneshot
RemainAfterExit=yes
${VENEER_DNS_RESOLVERS:+Environment="VENEER_DNS_RESOLVERS=$VENEER_DNS_RESOLVERS"}
ExecStart=/usr/bin/env bash $INSTALL_DIR/deploy/veneer-redirect.sh egress-up
ExecStop=/usr/bin/env bash $INSTALL_DIR/deploy/veneer-redirect.sh egress-down

[Install]
WantedBy=multi-user.target
EOF
elif [[ -f "$SYSTEMD_DIR/$EGRESS_UNIT" ]]; then
  systemctl disable "$EGRESS_UNIT" >/dev/null 2>&1 || true
  rm -f "$SYSTEMD_DIR/$EGRESS_UNIT"
fi

# veneer-emu: no network, no runtime/ or data/, no JIT restriction (Unicorn's TCG needs
# W+X pages, so MemoryDenyWriteExecute is deliberately absent). Workers lower their own
# rlimits after fork(), so setrlimit/prlimit64 are re-allowed on top of ~@resources.
cat > "$SYSTEMD_DIR/veneer-elf-emu.service" <<EOF
[Unit]
Description=Veneer isolated ELF emulator (Unicorn, no network)
Documentation=file://$INSTALL_DIR/README.md

[Service]
Type=simple
User=veneer-emu
Group=$SOCK_GROUP
WorkingDirectory=/
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=PYTHONPATH=$INSTALL_DIR/src
ExecStart=$VENV/bin/python -u $INSTALL_DIR/scripts/elf_emu_daemon.py --socket /run/cowrie-elf-emu/emu.sock
RuntimeDirectory=cowrie-elf-emu
RuntimeDirectoryMode=0750
RuntimeDirectoryPreserve=yes
Restart=always
RestartSec=3
$HARDENING
SystemCallFilter=setrlimit prlimit64
$BIND_CODE_EMU
BindPaths=/run/cowrie-elf-emu
PrivateNetwork=true
RestrictAddressFamilies=AF_UNIX
CapabilityBoundingSet=
AmbientCapabilities=
PrivateUsers=true
MemoryMax=192M
CPUQuota=50%
TasksMax=32

[Install]
WantedBy=multi-user.target
EOF

cat > "$SYSTEMD_DIR/veneer-ssh.service" <<EOF
[Unit]
Description=Veneer SSH Honeypot
Documentation=file://$INSTALL_DIR/README.md
After=network-online.target veneer-elf-emu.service $EGRESS_UNIT
Wants=network-online.target veneer-elf-emu.service
${EGRESS_WANTS:-}

[Service]
Type=simple
User=veneer-ssh
Group=$SOCK_GROUP
WorkingDirectory=/
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=PYTHONPATH=$INSTALL_DIR/src
Environment=VENEER_PROFILE=$INSTALL_DIR/runtime/profile.json
Environment=VENEER_SSH_CFG=$INSTALL_DIR/runtime/ssh.cfg
Environment=VENEER_RUNTIME_DIR=$INSTALL_DIR/runtime
Environment=VENEER_DATA_DIR=$DATA_DIR/ssh
ExecStart=$VENV/bin/python -u $INSTALL_DIR/scripts/run_cowrie.py
Restart=always
RestartSec=3
$HARDENING
# No MemoryDenyWriteExecute: pyOpenSSL's TLS callbacks (ALPN select, verify)
# are cffi closures that need W+X pages, so with it every HTTPS fetch from the
# shell (curl/wget https://...) died with MemoryError and looked like a timeout.
$BIND_NET
$BIND_CODE_SVC
BindReadOnlyPaths=$INSTALL_DIR/runtime
BindPaths=$DATA_DIR/ssh
BindPaths=-/run/cowrie-elf-emu
ReadWritePaths=$DATA_DIR/ssh
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
$SSH_ISOLATION
MemoryMax=1G
CPUQuota=200%
TasksMax=256

[Install]
WantedBy=multi-user.target
EOF

# The beacon is skipped cleanly (ExecCondition exits 1) unless runtime/ports.env says a
# beacon port is enabled. File permissions keep the SSH host keys, canaries and the full
# facts.json unreadable to it even though runtime/ is mounted.
cat > "$SYSTEMD_DIR/veneer-beacon.service" <<EOF
[Unit]
Description=Veneer Multi-Protocol AI/Infra Beacon
Documentation=file://$INSTALL_DIR/README.md
After=network-online.target $EGRESS_UNIT
Wants=network-online.target
${EGRESS_WANTS:-}

[Service]
Type=simple
User=veneer-beacon
Group=$RT_GROUP
WorkingDirectory=/
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=PYTHONPATH=$INSTALL_DIR/src
Environment=VENEER_PROFILE=$INSTALL_DIR/runtime/profile.json
EnvironmentFile=-$INSTALL_DIR/runtime/ports.env
ExecCondition=/usr/bin/test "\${VENEER_BEACON_ENABLED}" = true
ExecStart=$VENV/bin/python -u $INSTALL_DIR/scripts/gpu_ai_beacon.py --bind 0.0.0.0 --profile-file $INSTALL_DIR/runtime/profile.json --ports \${VENEER_BEACON_PORTS} --log $DATA_DIR/beacon/log/beacon.jsonl
Restart=always
RestartSec=3
$HARDENING
MemoryDenyWriteExecute=true
$BIND_NET
$BIND_CODE_SVC
BindReadOnlyPaths=$INSTALL_DIR/runtime
BindPaths=$DATA_DIR/beacon
ReadWritePaths=$DATA_DIR/beacon
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
$BEACON_ISOLATION
MemoryMax=512M
CPUQuota=100%
TasksMax=256

[Install]
WantedBy=multi-user.target
EOF

chmod 0644 "$SYSTEMD_DIR"/veneer-*.service
# Static unit check (advisory): unknown directives on old systemd, bad bind paths, ...
if command -v systemd-analyze >/dev/null 2>&1; then
  systemd-analyze verify "$SYSTEMD_DIR"/veneer-*.service 2>&1 | sed 's/^/[veneer] systemd-analyze: /' >&2 || true
fi
systemctl daemon-reload
systemctl enable "${UNITS[@]}" >/dev/null
if (( EGRESS_ON )); then
  systemctl enable "$EGRESS_UNIT" >/dev/null
  systemctl restart "$EGRESS_UNIT"  # before the sensors: they never run unfiltered
fi
# The per-role users must be able to traverse data/ before their units start. On a
# pre-split upgrade data/ is still owned by the legacy user (often 0750) until it is
# locked to root:root 0711 at the very end; without o+x here veneer-ssh/veneer-beacon
# start "active" but get EACCES on data/ssh and data/beacon and silently log nothing.
# Owner and group are left alone so a rollback to the legacy units still works.
chmod o+x "$DATA_DIR"
HEALTH_SINCE="$(date '+%Y-%m-%d %H:%M:%S')"
systemctl restart "${UNITS[@]}"

# --------------------------------------------------------------------------- optional :22 redirect
if [[ "$REDIRECT_PORT_22" == 1 ]]; then
  cat > "$SYSTEMD_DIR/$REDIRECT_UNIT" <<EOF
[Unit]
Description=Veneer TCP :22 -> :$SSH_PORT redirect
After=network-pre.target nftables.service iptables.service
Before=veneer-ssh.service

[Service]
Type=oneshot
RemainAfterExit=yes
Environment=VENEER_REDIRECT_SKIP_CHECK=1
${VENEER_FW_BACKEND:+Environment=VENEER_FW_BACKEND=$VENEER_FW_BACKEND}
ExecStart=/usr/bin/env bash $INSTALL_DIR/deploy/veneer-redirect.sh up $SSH_PORT
ExecStop=/usr/bin/env bash $INSTALL_DIR/deploy/veneer-redirect.sh down $SSH_PORT

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "$SYSTEMD_DIR/$REDIRECT_UNIT"
  systemctl daemon-reload
  systemctl enable "$REDIRECT_UNIT" >/dev/null
  systemctl restart "$REDIRECT_UNIT"
  log "TCP :22 -> :$SSH_PORT redirect enabled ($REDIRECT_UNIT); direct connections to :$SSH_PORT are reset."
elif [[ -f "$SYSTEMD_DIR/$REDIRECT_UNIT" ]]; then
  # Not re-requested: keep the existing redirect, but follow the persona's SSH port.
  sed -i -E "s/(veneer-redirect\.sh (up|down)) [0-9]+/\1 $SSH_PORT/; s/^(Description=.*-> :)[0-9]+/\1$SSH_PORT/" \
    "$SYSTEMD_DIR/$REDIRECT_UNIT"
  systemctl daemon-reload
  if was_active "$REDIRECT_UNIT"; then
    systemctl restart "$REDIRECT_UNIT"
    log "Restarted existing $REDIRECT_UNIT (TCP :22 -> :$SSH_PORT)."
  else
    log "VENEER_REDIRECT_PORT_22 not set; existing $REDIRECT_UNIT left inactive."
  fi
fi

# Health gate BEFORE the rollback is disarmed: every unit must stay active for a few
# consecutive polls (a crash-looping Restart=always unit flaps through activating).
# The beacon is skipped by its ConditionPathExists when no beacon port is enabled.
HEALTH_UNITS=(veneer-ssh.service veneer-elf-emu.service)
if [[ -n "$BEACON_PORTS" ]]; then HEALTH_UNITS+=(veneer-beacon.service); fi
HEALTH_TIMEOUT="${VENEER_HEALTH_TIMEOUT:-15}"
[[ "$HEALTH_TIMEOUT" =~ ^[0-9]+$ ]] && (( HEALTH_TIMEOUT >= 3 )) || HEALTH_TIMEOUT=15
healthy_streak=0
for (( waited = 0; waited < HEALTH_TIMEOUT; waited++ )); do
  sleep 1
  all_up=1
  for u in "${HEALTH_UNITS[@]}"; do
    systemctl is-active --quiet "$u" || { all_up=0; break; }
  done
  if (( all_up )); then
    healthy_streak=$(( healthy_streak + 1 ))
    (( healthy_streak >= 3 )) && break
  else
    healthy_streak=0
  fi
done
if (( healthy_streak < 3 )); then
  for u in "${HEALTH_UNITS[@]}"; do
    systemctl is-active --quiet "$u" || warn "  $u: NOT active -> journalctl -u $u -n 50"
  done
  die "post-restart health check failed after ${HEALTH_TIMEOUT}s; rolling back"
fi
# "active" is not enough: Cowrie keeps running when it cannot open its log or data dirs.
if journalctl --quiet --no-pager --since "$HEALTH_SINCE" -u veneer-ssh.service -u veneer-beacon.service \
     2>/dev/null | grep -q 'PermissionError'; then
  warn "  a sensor logged PermissionError since restart -> journalctl -u veneer-ssh -u veneer-beacon -n 80"
  die "post-restart health check failed: sensors cannot write their data dirs; rolling back"
fi
for u in "${HEALTH_UNITS[@]}"; do
  log "  $u: active"
done
[[ -n "$BEACON_PORTS" ]] || log "  veneer-beacon.service: skipped (no beacon port enabled in the persona)"

# The new install is live and healthy: disarm the rollback and drop its backups.
trap - EXIT HUP INT TERM
rm -rf "${INSTALL_DIR:?}/runtime.prev" "${ROLLBACK_DIR:?}"

# Only now (a rollback to the old single-user units must still find data/ writable):
# lock data/ itself and park the pre-split copy, which nothing writes to any more.
chown root:root "$DATA_DIR" && chmod 0711 "$DATA_DIR" || warn "could not lock $DATA_DIR"
if [[ "$MIGRATED_LEGACY" == 1 ]]; then
  install -d -m 0700 -o root -g root "$DATA_DIR/.legacy-pre-split"
  for sub in log downloads tty; do
    if [[ -d "$DATA_DIR/$sub" ]]; then mv "$DATA_DIR/$sub" "$DATA_DIR/.legacy-pre-split/$sub"; fi
  done
  log "Pre-split data parked in $DATA_DIR/.legacy-pre-split (safe to delete once reviewed)."
fi
touch "$DATA_DIR/.layout-split"

log "Veneer $( [[ "$UPGRADE" == 1 ]] && echo upgraded || echo installed ) at $INSTALL_DIR (SSH honeypot port $SSH_PORT)."
log "Logs: $DATA_DIR/ssh/log/cowrie.json, $DATA_DIR/beacon/log/beacon.jsonl"
if (( EGRESS_ON )); then
  log "Egress filter: $EGRESS_UNIT (veneer-beacon: none; veneer-ssh: DNS + global unicast)."
fi
