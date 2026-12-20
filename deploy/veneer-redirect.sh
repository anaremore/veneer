#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Veneer TCP :22 -> honeypot port redirect helper (nftables, iptables fallback).
#
#   veneer-redirect.sh check [PORT]   # lockout pre-check: real sshd must listen on a port != 22
#   veneer-redirect.sh up    [PORT]   # install redirect rules (idempotent)
#   veneer-redirect.sh down  [PORT]   # remove redirect rules (idempotent)
#   veneer-redirect.sh status
#
# PORT defaults to $VENEER_SSH_PORT or 2222 (the HONEYPOT port; never the admin sshd port).
# Backend: $VENEER_FW_BACKEND=nft|iptables (auto-detected when unset). Only traffic
# addressed to this host is redirected (routed/forwarded :22 traffic is untouched).
# Normally driven by veneer-redirect.service.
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

# host:port -> port, dropping loopback binds: ssh -X / ssh -R forwards are sshd-owned
# loopback listeners and cannot be used to administer the host from outside.
public_ports() {
  awk '$1 !~ /^(127\.|\[::1\]|::1:|\[::ffff:127\.|localhost:)/ && $1 !~ /%lo\]?:[0-9]+$/' \
    | sed -nE 's/^.*:([0-9]+)$/\1/p' | sort -un
}

# Ports on which a process named sshd has a non-loopback listener right now.
sshd_listening() {
  ss -Hltnp 2>/dev/null | awk '/users:\(.*\("sshd"/ {print $4}' | public_ports || true
}

# Ports sshd is configured for. The listenaddress lines are authoritative; the bare
# port lines ignore ListenAddress, so use them only when no listenaddress is printed.
sshd_configured() {
  local bin cfg
  bin="$(command -v sshd || true)"
  [[ -n "$bin" ]] || bin=/usr/sbin/sshd
  [[ -x "$bin" ]] || return 0
  cfg="$("$bin" -T 2>/dev/null || true)"
  if grep -q '^listenaddress ' <<<"$cfg"; then
    awk '$1 == "listenaddress" {print $2}' <<<"$cfg" | public_ports || true
  else
    awk '$1 == "port" {print $2}' <<<"$cfg" | sort -un || true
  fi
}

# Ports owned by systemd socket activation (ssh.socket / sshd.socket).
socket_ports() {
  local unit
  for unit in ssh.socket sshd.socket; do
    if systemctl is-active --quiet "$unit" 2>/dev/null; then
      systemctl show "$unit" -p Listen --value 2>/dev/null \
        | grep -oE '[^ =]+ \(Stream\)' | awk '{print $1}' | public_ports || true
    fi
  done
}

# Ports the *real* OpenSSH daemon accepts admin logins on: configured AND listening (an
# edited sshd_config does nothing until sshd restarts), plus active socket units.
sshd_ports() {
  {
    socket_ports
    if command -v ss >/dev/null 2>&1; then
      comm -12 <(sshd_configured | sort) <(sshd_listening | sort)
    else
      sshd_configured
    fi
  } | sort -un
}

check() {
  local ports listening=""
  ports="$(sshd_ports | tr '\n' ' ' | sed 's/ *$//' || true)"
  if [[ -z "$ports" ]]; then
    if command -v ss >/dev/null 2>&1; then
      listening="$(sshd_listening | tr '\n' ' ' | sed 's/ *$//' || true)"
    fi
    if [[ -n "$listening" ]]; then
      die "sshd is listening on port(s) $listening, but 'sshd -T' does not confirm any of them
       (restart pending, or an unreadable config?). Fix or restart sshd, then re-run.
       Override at your own risk: VENEER_REDIRECT_FORCE=1"
    fi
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
    fib daddr type local tcp dport 22 redirect to :$TO_PORT comment "$COMMENT"
  }
}
EOF
}

nft_down() {
  if nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
    nft delete table inet "$NFT_TABLE"
  fi
}

IPT_RULE=(PREROUTING -p tcp --dport 22 -m addrtype --dst-type LOCAL
          -m comment --comment "$COMMENT" -j REDIRECT --to-ports "$TO_PORT")
# Pre-addrtype rule shape from older releases; removed on 'down' so upgrades leave no strays.
IPT_RULE_LEGACY=(PREROUTING -p tcp --dport 22 -m comment --comment "$COMMENT" -j REDIRECT --to-ports "$TO_PORT")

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
    while "$bin" -t nat -C "${IPT_RULE_LEGACY[@]}" 2>/dev/null; do
      "$bin" -t nat -D "${IPT_RULE_LEGACY[@]}"
    done
  done
}

[[ $EUID -eq 0 || "$ACTION" == "status" ]] || die "must run as root"

case "$ACTION" in
  check)
    check
    ;;
  up)
    # Redirecting :22 onto the REAL sshd would expose the admin daemon to every scanner
    # (and the honeypot would never see a session). Never allowed, not even with FORCE.
    if grep -qx "$TO_PORT" <<<"$(sshd_ports || true)"; then
      die "honeypot port $TO_PORT is a real sshd port; refusing to redirect :22 onto admin sshd.
       Set VENEER_SSH_PORT to the honeypot's listen port (e.g. 2222)."
    fi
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
