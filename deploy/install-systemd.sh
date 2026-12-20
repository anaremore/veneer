#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Bare-metal systemd installer for Veneer (Ubuntu / Debian / Rocky / Alma).
#
#   sudo deploy/install-systemd.sh [persona.yaml]      # install or upgrade (idempotent)
#   sudo deploy/install-systemd.sh --uninstall         # remove units/code, KEEP data/
#   sudo deploy/install-systemd.sh --uninstall --purge # also delete data/ and the veneer user
#
# Installs to $VENEER_DIR (default /opt/veneer), compiles persona.yaml -> runtime/,
# verifies it, and registers hardened veneer-ssh, veneer-beacon and veneer-elf-emu
# units. Upgrades never touch data/ (logs, captured payloads). If any step fails, persona,
# runtime/ (incl. SSH host keys), code, venv and units are restored and units restarted.
#
# Environment:
#   VENEER_DIR=/opt/veneer        install prefix
#   VENEER_PYTHON=python3         interpreter used to create the venv (>= 3.11)
#   VENEER_REDIRECT_PORT_22=1     redirect TCP :22 -> honeypot SSH port (with lockout pre-check)
#   VENEER_REDIRECT_FORCE=1       skip the lockout pre-check (dangerous)
#   VENEER_FW_BACKEND=nft|iptables  force firewall backend (default: auto, nft preferred)
set -euo pipefail

INSTALL_DIR="${VENEER_DIR:-/opt/veneer}"
PYTHON_BIN="${VENEER_PYTHON:-python3}"
REDIRECT_PORT_22="${VENEER_REDIRECT_PORT_22:-0}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
UNITS=(veneer-ssh.service veneer-beacon.service veneer-elf-emu.service)
REDIRECT_UNIT=veneer-redirect.service
SYSTEMD_DIR=/etc/systemd/system
CODE_ITEMS=(src scripts presets etc honeyfs txtcmds deploy pyproject.toml README.md LICENSE NOTICE)
STAMP="$(date +%Y%m%d-%H%M%S)"

log()  { echo "[veneer] $*"; }
warn() { echo "[veneer] WARNING: $*" >&2; }
die()  { echo "[veneer] ERROR: $*" >&2; exit 1; }

usage() {
  sed -n '3,19p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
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
  # Sensors first, so the :22 redirect only comes back once its target is listening.
  for u in "${UNITS[@]}" "$REDIRECT_UNIT"; do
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
  for u in "$REDIRECT_UNIT" "${UNITS[@]}"; do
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
  fi
  for u in "$REDIRECT_UNIT" "${UNITS[@]}"; do
    systemctl disable "$u" >/dev/null 2>&1 || true
    rm -f "$SYSTEMD_DIR/$u"
  done
  systemctl daemon-reload
  systemctl reset-failed "${UNITS[@]}" "$REDIRECT_UNIT" >/dev/null 2>&1 || true

  if [[ -d "$INSTALL_DIR" ]]; then
    for item in "${CODE_ITEMS[@]}" .venv runtime runtime.prev .rollback; do
      rm -rf "${INSTALL_DIR:?}/$item"
    done
  fi

  if [[ "$PURGE" == 1 ]]; then
    rm -rf "${INSTALL_DIR:?}"
    id -u veneer >/dev/null 2>&1 && userdel veneer 2>/dev/null || true
    getent group veneer >/dev/null 2>&1 && groupdel veneer 2>/dev/null || true
    log "Purged $INSTALL_DIR (including data/) and the veneer user."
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

# --------------------------------------------------------------------------- user + layout
if ! getent group veneer >/dev/null 2>&1; then
  groupadd --system veneer
fi
if ! id -u veneer >/dev/null 2>&1; then
  useradd --system --gid veneer --home-dir "$INSTALL_DIR" --no-create-home \
    --shell /usr/sbin/nologin veneer
fi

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

# runtime: readable by group veneer. canaries.json: root-only (audit/ops use).
secure_runtime() {
  chown -R root:veneer "$INSTALL_DIR/runtime"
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
    secure_runtime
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
    for u in "${UNITS[@]}" "$REDIRECT_UNIT"; do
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
for u in "${UNITS[@]}" "$REDIRECT_UNIT"; do
  if [[ -f "$SYSTEMD_DIR/$u" ]]; then cp -p "$SYSTEMD_DIR/$u" "$ROLLBACK_DIR/units/$u"; fi
done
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

mkdir -p "$INSTALL_DIR/data/log" "$INSTALL_DIR/data/downloads" "$INSTALL_DIR/data/tty"

# --------------------------------------------------------------------------- venv
if [[ ! -x "$VENV/bin/python" ]] || ! "$VENV/bin/python" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
  rm -rf "${VENV:?}"
  "$PYTHON_BIN" -m venv "$VENV"
fi
"$VENV/bin/pip" install --quiet --disable-pip-version-check --upgrade pip
"$VENV/bin/pip" install --quiet --disable-pip-version-check --upgrade "$INSTALL_DIR"
"$VENV/bin/pip" install --quiet --disable-pip-version-check "unicorn>=2.0" \
  || warn "unicorn unavailable; ELF emulation will report 'unsupported'"
# Pre-build the Twisted plugin cache: the code tree is read-only to the service user.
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
(cd "$INSTALL_DIR" && "$VENV/bin/veneer" build -c "$INSTALL_DIR/persona.yaml" \
  -o "$INSTALL_DIR/runtime" --data "$INSTALL_DIR/data")
"$VENV/bin/veneer" verify -r "$INSTALL_DIR/runtime"

# --------------------------------------------------------------------------- permissions
# Code + venv: root-owned, read-only to the service. data: the only writable tree.
# persona.yaml: root-only.
find "$INSTALL_DIR" -path "$INSTALL_DIR/data" -prune -o -exec chown -h root:root {} +
find "$INSTALL_DIR" -path "$INSTALL_DIR/data" -prune -o ! -type l -exec chmod go-w {} +
secure_runtime
chmod 0600 "$INSTALL_DIR/persona.yaml"
chown -R veneer:veneer "$INSTALL_DIR/data"
chmod 0750 "$INSTALL_DIR/data"
chmod 0700 "$INSTALL_DIR/backups"

SSH_PORT="$("$VENV/bin/python" -c 'import json,sys; print(json.load(open(sys.argv[1]))["services"]["ssh"]["listen_port"])' \
  "$INSTALL_DIR/runtime/profile.json" 2>/dev/null || echo 2222)"

# --------------------------------------------------------------------------- units
read -r -d '' HARDENING <<EOF || true
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictNamespaces=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
SystemCallArchitectures=native
UMask=0027
EOF

UNITS_STAGE=1
cat > "$SYSTEMD_DIR/veneer-elf-emu.service" <<EOF
[Unit]
Description=Veneer isolated ELF emulator (Unicorn, no network)
Documentation=file://$INSTALL_DIR/README.md

[Service]
Type=simple
User=veneer
Group=veneer
WorkingDirectory=$INSTALL_DIR
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=PYTHONPATH=$INSTALL_DIR/src
ExecStart=$VENV/bin/python -u $INSTALL_DIR/scripts/elf_emu_daemon.py --socket /run/cowrie-elf-emu/emu.sock
RuntimeDirectory=cowrie-elf-emu
RuntimeDirectoryMode=0770
Restart=always
RestartSec=3
$HARDENING
PrivateNetwork=true
RestrictAddressFamilies=AF_UNIX
CapabilityBoundingSet=
AmbientCapabilities=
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
After=network-online.target veneer-elf-emu.service
Wants=network-online.target veneer-elf-emu.service

[Service]
Type=simple
User=veneer
Group=veneer
WorkingDirectory=$INSTALL_DIR
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=PYTHONPATH=$INSTALL_DIR/src
Environment=VENEER_PROFILE=$INSTALL_DIR/runtime/profile.json
Environment=VENEER_SSH_CFG=$INSTALL_DIR/runtime/ssh.cfg
Environment=VENEER_RUNTIME_DIR=$INSTALL_DIR/runtime
Environment=VENEER_DATA_DIR=$INSTALL_DIR/data
ExecStart=$VENV/bin/python -u $INSTALL_DIR/scripts/run_cowrie.py
Restart=always
RestartSec=3
$HARDENING
ReadWritePaths=$INSTALL_DIR/data
ReadWritePaths=-/run/cowrie-elf-emu
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
MemoryMax=1G
TasksMax=256

[Install]
WantedBy=multi-user.target
EOF

cat > "$SYSTEMD_DIR/veneer-beacon.service" <<EOF
[Unit]
Description=Veneer Multi-Protocol AI/Infra Beacon
Documentation=file://$INSTALL_DIR/README.md
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=veneer
Group=veneer
WorkingDirectory=$INSTALL_DIR
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=PYTHONPATH=$INSTALL_DIR/src
Environment=VENEER_PROFILE=$INSTALL_DIR/runtime/profile.json
ExecStart=$VENV/bin/python -u $INSTALL_DIR/scripts/gpu_ai_beacon.py --bind 0.0.0.0 --profile-file $INSTALL_DIR/runtime/profile.json --log $INSTALL_DIR/data/log/beacon.jsonl
Restart=always
RestartSec=3
$HARDENING
ReadWritePaths=$INSTALL_DIR/data
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
MemoryMax=512M
TasksMax=256

[Install]
WantedBy=multi-user.target
EOF

chmod 0644 "$SYSTEMD_DIR"/veneer-*.service
systemctl daemon-reload
systemctl enable "${UNITS[@]}" >/dev/null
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
  log "TCP :22 -> :$SSH_PORT redirect enabled ($REDIRECT_UNIT)."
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
HEALTH_TIMEOUT="${VENEER_HEALTH_TIMEOUT:-15}"
[[ "$HEALTH_TIMEOUT" =~ ^[0-9]+$ ]] && (( HEALTH_TIMEOUT >= 3 )) || HEALTH_TIMEOUT=15
healthy_streak=0
for (( waited = 0; waited < HEALTH_TIMEOUT; waited++ )); do
  sleep 1
  all_up=1
  for u in "${UNITS[@]}"; do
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
  for u in "${UNITS[@]}"; do
    systemctl is-active --quiet "$u" || warn "  $u: NOT active -> journalctl -u $u -n 50"
  done
  die "post-restart health check failed after ${HEALTH_TIMEOUT}s; rolling back"
fi
for u in "${UNITS[@]}"; do
  log "  $u: active"
done

# The new install is live and healthy: disarm the rollback and drop its backups.
trap - EXIT HUP INT TERM
rm -rf "${INSTALL_DIR:?}/runtime.prev" "${ROLLBACK_DIR:?}"

log "Veneer $( [[ "$UPGRADE" == 1 ]] && echo upgraded || echo installed ) at $INSTALL_DIR (SSH honeypot port $SSH_PORT)."
log "Logs: $INSTALL_DIR/data/log/{cowrie.json,beacon.jsonl}"
