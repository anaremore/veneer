#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause
# Veneer TCP :22 -> honeypot port redirect helper (nftables, iptables fallback).
#
#   veneer-redirect.sh check [PORT]   # lockout pre-check: real sshd must listen on a port != 22
#   veneer-redirect.sh up    [PORT]   # install redirect rules (idempotent)
#   veneer-redirect.sh down  [PORT]   # remove redirect rules (idempotent)
#   veneer-redirect.sh egress-up      # install UID-scoped egress filter (nftables only)
#   veneer-redirect.sh egress-down    # remove the egress filter (idempotent)
#   veneer-redirect.sh status
#
# PORT defaults to $VENEER_SSH_PORT or 2222 (the HONEYPOT port; never the admin sshd port).
# Backend: $VENEER_FW_BACKEND=nft|iptables (auto-detected when unset). Only traffic
# addressed to this host is redirected (routed/forwarded :22 traffic is untouched).
#
# While the redirect is up, direct connections to the honeypot port that were NOT
# redirected from :22 (ct status & dnat == 0, arriving on a non-loopback interface) are
# rejected with a TCP reset. Otherwise the same host key answers on :22 and :2222,
# which fingerprints the sensor. nftables backend only (see "iptables" below).
#
# egress-up (automatic when the veneer-ssh / veneer-beacon users exist; skipped
# otherwise) installs table "inet veneer_egress" matching on socket owner:
#   veneer-beacon  no new outbound TCP/UDP at all (replies to inbound traffic are fine)
#   veneer-ssh     DNS (:53) to the configured resolvers, then global-unicast
#                  destinations only: loopback, RFC1918, link-local (incl. 169.254.169.254),
#                  CGNAT 100.64/10 (incl. 100.100.100.200), multicast, reserved, IPv6
#                  ULA/link-local/NAT64 (64:ff9b::/96)/v4-mapped (::ffff:0:0/96)/6to4
#                  are dropped.
# Resolvers: $VENEER_DNS_RESOLVERS (space/comma separated) or the nameservers in
# /etc/resolv.conf at the time egress-up runs. Disable with VENEER_EGRESS=0.
# Normally driven by veneer-redirect.service and veneer-egress.service.
set -euo pipefail

ACTION="${1:-status}"
TO_PORT="${2:-${VENEER_SSH_PORT:-2222}}"
NFT_TABLE="veneer_redirect"
EGRESS_TABLE="veneer_egress"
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
  chain input {
    type filter hook input priority -10; policy accept;
    iifname != "lo" tcp dport $TO_PORT ct status & dnat == 0 reject with tcp reset comment "$COMMENT direct-drop"
  }
}
EOF
}

nft_down() {
  if nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
    nft delete table inet "$NFT_TABLE"
  fi
}

# --------------------------------------------------------------------------- egress filter
# Configured DNS resolvers, one address per line. %scope suffixes are stripped.
dns_resolvers() {
  if [[ -n "${VENEER_DNS_RESOLVERS:-}" ]]; then
    tr -s ', ' '\n\n' <<<"$VENEER_DNS_RESOLVERS"
  else
    awk '$1 == "nameserver" {print $2}' /etc/resolv.conf 2>/dev/null || true
  fi | sed 's/%.*$//' | grep -E '^[0-9A-Fa-f:.]+$' | sort -u || true
}

nft_egress_up() {
  local ssh_uid beacon_uid r d4="" d6="" ssh_rule="" beacon_rule="" dns_rules=""
  ssh_uid="$(id -u veneer-ssh 2>/dev/null || true)"
  beacon_uid="$(id -u veneer-beacon 2>/dev/null || true)"
  if [[ -z "$ssh_uid" && -z "$beacon_uid" ]]; then
    log "no veneer-ssh / veneer-beacon user; egress filter skipped."
    return 0
  fi
  while read -r r; do
    [[ -n "$r" ]] || continue
    if [[ "$r" == *:* ]]; then d6+="${d6:+, }$r"; else d4+="${d4:+, }$r"; fi
  done < <(dns_resolvers)
  if [[ -n "$d4" ]]; then
    dns_rules+="    ip daddr { $d4 } udp dport 53 accept"$'\n'
    dns_rules+="    ip daddr { $d4 } tcp dport 53 accept"$'\n'
  fi
  if [[ -n "$d6" ]]; then
    dns_rules+="    ip6 daddr { $d6 } udp dport 53 accept"$'\n'
    dns_rules+="    ip6 daddr { $d6 } tcp dport 53 accept"$'\n'
  fi
  [[ -n "$dns_rules" ]] || log "WARNING: no DNS resolvers found; veneer-ssh will have no name resolution."
  if [[ -n "$beacon_uid" ]]; then
    beacon_rule="    meta skuid $beacon_uid ct state new meta l4proto { tcp, udp } counter drop comment \"veneer-beacon: no new egress\""
  fi
  if [[ -n "$ssh_uid" ]]; then
    ssh_rule="    meta skuid $ssh_uid ct state new meta l4proto { tcp, udp } jump ssh_egress"
  fi
  nft list table inet "$EGRESS_TABLE" >/dev/null 2>&1 && nft delete table inet "$EGRESS_TABLE"
  # 169.254.169.254 (cloud metadata) and 100.100.100.200 sit inside 169.254/16 and
  # 100.64/10; overlapping elements would make nft reject the set, so they are not repeated.
  nft -f - <<EOF
table inet $EGRESS_TABLE {
  chain ssh_egress {
$dns_rules    ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4 } counter drop comment "non-global IPv4"
    ip6 daddr { ::/128, ::1/128, ::ffff:0:0/96, 64:ff9b::/96, 100::/64, 2001::/32, 2001:db8::/32, 2002::/16, fc00::/7, fe80::/10, ff00::/8 } counter drop comment "non-global IPv6"
    ip6 daddr != 2000::/3 counter drop comment "IPv6 global unicast only"
  }
  chain output {
    type filter hook output priority 0; policy accept;
$beacon_rule
$ssh_rule
  }
}
EOF
}

nft_egress_down() {
  if nft list table inet "$EGRESS_TABLE" >/dev/null 2>&1; then
    nft delete table inet "$EGRESS_TABLE"
  fi
}

IPT_RULE=(PREROUTING -p tcp --dport 22 -m addrtype --dst-type LOCAL
          -m comment --comment "$COMMENT" -j REDIRECT --to-ports "$TO_PORT")
# Pre-addrtype rule shape from older releases; removed on 'down' so upgrades leave no strays.
IPT_RULE_LEGACY=(PREROUTING -p tcp --dport 22 -m comment --comment "$COMMENT" -j REDIRECT --to-ports "$TO_PORT")

# Direct (non-redirected) connections to the honeypot port: see the header comment.
IPT_DROP_RULE=(INPUT ! -i lo -p tcp --dport "$TO_PORT" -m conntrack ! --ctstate DNAT
               -m comment --comment "$COMMENT direct-drop" -j REJECT --reject-with tcp-reset)

ipt_up() {
  local bin
  for bin in iptables ip6tables; do
    command -v "$bin" >/dev/null 2>&1 || continue
    "$bin" -t nat -C "${IPT_RULE[@]}" 2>/dev/null || "$bin" -t nat -A "${IPT_RULE[@]}" || {
      [[ "$bin" == ip6tables ]] && { log "ip6tables nat unavailable; IPv4 only"; continue; }
      die "failed to add $bin rule"
    }
    "$bin" -C "${IPT_DROP_RULE[@]}" 2>/dev/null || "$bin" -I "${IPT_DROP_RULE[@]:0:1}" 1 "${IPT_DROP_RULE[@]:1}" \
      || log "$bin: could not add the direct-connection reject rule"
  done
}

ipt_down() {
  local bin
  for bin in iptables ip6tables; do
    command -v "$bin" >/dev/null 2>&1 || continue
    while "$bin" -C "${IPT_DROP_RULE[@]}" 2>/dev/null; do
      "$bin" -D "${IPT_DROP_RULE[@]}"
    done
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
  egress-up)
    if [[ "${VENEER_EGRESS:-auto}" =~ ^(0|off|no)$ ]]; then
      log "VENEER_EGRESS=${VENEER_EGRESS}; egress filter skipped."
    elif [[ "${VENEER_FW_BACKEND:-nft}" != nft ]] || ! command -v nft >/dev/null 2>&1; then
      die "egress filter needs the nftables backend (nft); not installed or VENEER_FW_BACKEND=${VENEER_FW_BACKEND:-}"
    else
      nft_egress_up
      log "UID-scoped egress filter active (nftables table inet $EGRESS_TABLE)."
    fi
    ;;
  egress-down)
    if command -v nft >/dev/null 2>&1; then nft_egress_down || true; fi
    log "egress filter removed."
    ;;
  status)
    if command -v nft >/dev/null 2>&1 && nft list table inet "$NFT_TABLE" >/dev/null 2>&1; then
      log "active (nftables table inet $NFT_TABLE)"
    elif command -v iptables >/dev/null 2>&1 && iptables -t nat -S PREROUTING 2>/dev/null | grep -q "$COMMENT"; then
      log "active (iptables)"
    else
      log "inactive"
    fi
    if command -v nft >/dev/null 2>&1 && nft list table inet "$EGRESS_TABLE" >/dev/null 2>&1; then
      log "egress filter active (nftables table inet $EGRESS_TABLE)"
    else
      log "egress filter inactive"
    fi
    ;;
  *)
    die "usage: $0 {check|up|down|egress-up|egress-down|status} [PORT]"
    ;;
esac
