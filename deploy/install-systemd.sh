#!/usr/bin/env bash
# Bare-metal systemd installer for Veneer (Ubuntu / Debian / Rocky).
# Installs to /opt/veneer, builds persona.yaml -> /opt/veneer/runtime,
# and registers hardened veneer-ssh, veneer-beacon, and veneer-elf-emu units.
set -euo pipefail

INSTALL_DIR="${VENEER_DIR:-/opt/veneer}"
PERSONA_FILE="${1:-persona.yaml}"
REDIRECT_PORT_22="${VENEER_REDIRECT_PORT_22:-0}"

if [[ $EUID -ne 0 ]]; then
  echo "Run as root (sudo $0 [persona.yaml])." >&2
  exit 1
fi

if [[ ! -f "$PERSONA_FILE" ]]; then
  echo "Persona file not found: $PERSONA_FILE" >&2
  echo "Create one first with: veneer init --preset dgx-h100-8x" >&2
  exit 1
fi

id -u veneer &>/dev/null || useradd --system --home-dir "$INSTALL_DIR" --shell /usr/sbin/nologin veneer
mkdir -p "$INSTALL_DIR" "$INSTALL_DIR/data/log" "$INSTALL_DIR/data/downloads" "$INSTALL_DIR/data/tty"

cp -r src scripts presets etc honeyfs txtcmds pyproject.toml LICENSE NOTICE "$INSTALL_DIR/"
cp "$PERSONA_FILE" "$INSTALL_DIR/persona.yaml"

python3 -m venv "$INSTALL_DIR/.venv"
"$INSTALL_DIR/.venv/bin/pip" install --quiet --upgrade pip
"$INSTALL_DIR/.venv/bin/pip" install --quiet "$INSTALL_DIR"

"$INSTALL_DIR/.venv/bin/veneer" build -c "$INSTALL_DIR/persona.yaml" -o "$INSTALL_DIR/runtime" --data "$INSTALL_DIR/data"
"$INSTALL_DIR/.venv/bin/veneer" verify -r "$INSTALL_DIR/runtime"

chown -R veneer:veneer "$INSTALL_DIR"
chmod 600 "$INSTALL_DIR/runtime/canaries.json" "$INSTALL_DIR/persona.yaml"

cat > /etc/systemd/system/veneer-ssh.service <<EOF
[Unit]
Description=Veneer SSH Honeypot
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=veneer
Group=veneer
WorkingDirectory=$INSTALL_DIR
Environment=VENEER_PROFILE=$INSTALL_DIR/runtime/profile.json
Environment=COWRIE_CFG=$INSTALL_DIR/runtime/cowrie.cfg
ExecStart=$INSTALL_DIR/.venv/bin/python -u $INSTALL_DIR/scripts/run_cowrie.py
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=$INSTALL_DIR/data
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/veneer-beacon.service <<EOF
[Unit]
Description=Veneer Multi-Protocol AI/Infra Beacon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=veneer
Group=veneer
WorkingDirectory=$INSTALL_DIR
Environment=VENEER_PROFILE=$INSTALL_DIR/runtime/profile.json
ExecStart=$INSTALL_DIR/.venv/bin/python -u $INSTALL_DIR/scripts/gpu_ai_beacon.py --bind 0.0.0.0 --profile-file $INSTALL_DIR/runtime/profile.json --log $INSTALL_DIR/data/log/beacon.jsonl
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=$INSTALL_DIR/data
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now veneer-ssh.service veneer-beacon.service

if [[ "$REDIRECT_PORT_22" == "1" ]]; then
  echo "[!] Enabling TCP :22 -> :2222 redirect. Ensure admin sshd is on another port!"
  iptables -t nat -C PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222 2>/dev/null \
    || iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
fi

echo "Veneer installed and running. Inspect logs under $INSTALL_DIR/data/log/."
