#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Veneer TCP :22 -> honeypot port redirect helper (nftables, iptables fallback).
#
#   veneer-redirect.sh check [PORT]   # lockout pre-check: real sshd must listen on a port != 22
#   veneer-redirect.sh up    [PORT]   # install redirect rules (idempotent)
#   veneer-redirect.sh down  [PORT]   # remove redirect rules (idempotent)
#   veneer-redirect.sh status
#
# PORT defaults to $VENEER_SSH_PORT or 2222. Backend: $VENEER_FW_BACKEND=nft|iptables
# (auto-detected when unset). Normally driven by veneer-redirect.service.
set -euo pipefail

ACTION="${1:-status}"
TO_PORT="${2:-${VENEER_SSH_PORT:-2222}}"
NFT_TABLE="veneer_redirect"
COMMENT="veneer-redirect"

die() { echo "[veneer-redirect] ERROR: $*" >&2; exit 1; }
log() { echo "[veneer-redirect] $*"; }

[[ "$TO_PORT" =~ ^[0-9]+$ ]] && (( TO_PORT > 0 && TO_PORT < 65536 && TO_PORT != 22 )) \
  || die "invalid honeypot port: $TO_PORT"

backend() {
  if [[ -n "${VENEER_FW_BACKEND:-}" ]]; then
    echo "$VENEER_FW_BACKEND"
  elif command -v nft >/dev/null 2>&1 && nft list tables >/dev/null 2>&1; then
    echo nft
  elif command -v iptables >/dev/null 2>&1; then
    echo iptables
  else
    die "neither nftables (nft) nor iptables is available"
  fi
}

# Ports the *real* OpenSSH daemon listens on (process sshd, or systemd ssh.socket activation).
sshd_ports() {
  {
    if command -v ss >/dev/null 2>&1; then
      ss -Hltnp 2>/dev/null | awk '/users:\(\("sshd"/ {print $4}' | sed -E 's/.*:([0-9]+)$/\1/'
    fi
    local unit
    for unit in ssh.socket sshd.socket; do
      if systemctl is-active --quiet "$unit" 2>/dev/null; then
        systemctl show "$unit" -p Listen --value 2>/dev/null \
          | grep -oE '[0-9]+ \(Stream\)' | awk '{print $1}'
      fi
    done
  } | grep -E '^[0-9]+$' | sort -un
}

check() {
  local ports
  ports="$(sshd_ports | tr '\n' ' ' | sed 's/ *$//')"
  if [[ -z "$ports" ]]; then
    log "WARNING: no listening OpenSSH daemon detected. Make sure you have console/out-of-band"
    log "         access before redirecting :22, or you may be unable to administer this host."
    return 0
  fi
  local p alt=""
  for p in $ports; do
    [[ "$p" != "22" ]] && alt+="$p "
  done
  if [[ -z "$alt" ]]; then
    die "real sshd listens ONLY on port 22 (detected: $ports). Redirecting :22 -> :$TO_PORT would lock
       you out. Move admin sshd first (e.g. 'Port 22022' in /etc/ssh/sshd_config, open it in your
       firewall, reconnect on it), then re-run. Override at your own risk: VENEER_REDIRECT_FORCE=1"
  fi
  log "OK: admin sshd reachable on port(s): ${alt% }(sshd ports: $ports)."
}

nft_up() {
  # Recreate our private table atomically; never touches other tables/rulesets.
  nft list table inet "$NFT_TABLE" >/dev/null 2>&1 && nft delete table inet "$NFT_TABLE"
  nft -f - <<EOF
table inet $NFT_TABLE {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    tcp dport 22 redirect to :$TO_PORT comment "$COMMENT"
  }
}
EOF
}

nft_down() {
  if nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
    nft delete table inet "$NFT_TABLE"
  fi
}

IPT_RULE=(PREROUTING -p tcp --dport 22 -m comment --comment "$COMMENT" -j REDIRECT --to-ports "$TO_PORT")

ipt_up() {
  local bin
  for bin in iptables ip6tables; do
    command -v "$bin" >/dev/null 2>&1 || continue
    "$bin" -t nat -C "${IPT_RULE[@]}" 2>/dev/null || "$bin" -t nat -A "${IPT_RULE[@]}" || {
      [[ "$bin" == ip6tables ]] && { log "ip6tables nat unavailable; IPv4 only"; continue; }
      die "failed to add $bin rule"
    }
  done
}

ipt_down() {
  local bin
  for bin in iptables ip6tables; do
    command -v "$bin" >/dev/null 2>&1 || continue
    while "$bin" -t nat -C "${IPT_RULE[@]}" 2>/dev/null; do
      "$bin" -t nat -D "${IPT_RULE[@]}"
    done
  done
}

[[ $EUID -eq 0 || "$ACTION" == "status" ]] || die "must run as root"

case "$ACTION" in
  check)
    check
    ;;
  up)
    if [[ "${VENEER_REDIRECT_FORCE:-0}" != "1" && "${VENEER_REDIRECT_SKIP_CHECK:-0}" != "1" ]]; then
      check
    fi
    b="$(backend)"
    case "$b" in
      nft) nft_up ;;
      iptables) ipt_up ;;
      *) die "unknown backend: $b" ;;
    esac
    log "TCP :22 -> :$TO_PORT redirect active ($b)."
    ;;
  down)
    # Remove from both backends so switching backends never leaves stale rules.
    if command -v nft >/dev/null 2>&1; then nft_down || true; fi
    if command -v iptables >/dev/null 2>&1; then ipt_down || true; fi
    log "TCP :22 redirect removed."
    ;;
  status)
    if command -v nft >/dev/null 2>&1 && nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
      log "active (nftables table inet $NFT_TABLE)"
    elif command -v iptables >/dev/null 2>&1 && iptables -t nat -S PREROUTING 2>/dev/null | grep -q "$COMMENT"; then
      log "active (iptables)"
    else
      log "inactive"
    fi
    ;;
  *)
    die "usage: $0 {check|up|down|status} [PORT]"
    ;;
esac
