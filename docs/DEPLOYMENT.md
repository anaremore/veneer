# Deployment & Operations Guide

Veneer supports two first-class deployment modes: **Docker Compose** (ideal for local testing, CI, and containerized labs) and **Bare-Metal `systemd`** (recommended for internet-facing VPS sensors).

---

## Docker Compose vs. Bare-Metal `systemd`

| Dimension | Docker Compose (`docker/docker-compose.yml`) | Bare-Metal `systemd` (`deploy/install-systemd.sh`) |
| :--- | :--- | :--- |
| **Best For** | Local development, rapid evaluation, isolated lab VLANs | Production internet-facing VPS sensors |
| **Network Fingerprint** | Traffic traverses `docker0` bridge / NAT | Native host TCP stack with `iptables` `:22 -> :2222` redirect |
| **Services Included** | `ssh`, `beacon`, `elf-emu` (3 isolated containers) | `veneer-ssh.service`, `veneer-beacon.service` |
| **Sandboxing** | `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `tmpfs` `/tmp`, non-root `veneer` user | `User=veneer`, `ProtectSystem=strict`, `NoNewPrivileges=true`, `PrivateTmp=true`, `ReadWritePaths=/opt/veneer/data` |
| **Port Publishing** | Auto-generated `runtime/docker-compose.override.yml` exposes only enabled ports | Binds `0.0.0.0` directly for enabled ports; optional `VENEER_REDIRECT_PORT_22=1` |
| **Install Footprint** | Docker Engine + Compose v2 | Python 3.11+, `venv`, `systemd`, `iptables` |

---

## Option A: Docker Compose Deployment

### 1. Initialize, Build, and Verify

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e .

veneer init --preset dgx-h100-8x -o persona.yaml
veneer build -c persona.yaml -o runtime
veneer verify -r runtime
```

`veneer build` writes `runtime/docker-compose.override.yml` containing the exact port mappings for your persona's enabled SSH and beacon services.

### 2. Launch the Stack

```bash
docker compose -f docker/docker-compose.yml -f runtime/docker-compose.override.yml up -d --build
```

### 3. Inspect Container Health & Logs

```bash
docker compose -f docker/docker-compose.yml -f runtime/docker-compose.override.yml ps
docker compose -f docker/docker-compose.yml -f runtime/docker-compose.override.yml logs -f ssh beacon
```

### Container Hardening Details

Every service in `docker/docker-compose.yml` enforces:
- Non-root UID/GID (`veneer:veneer` created in `docker/Dockerfile`).
- Read-only root filesystem (`read_only: true`) with `noexec,nosuid` `tmpfs` mounts for `/tmp`.
- Compiled `../runtime` mounted read-only (`:ro`); only `../data` is mounted writable (`:rw`).
- `cap_drop: [ALL]` and `security_opt: [no-new-privileges:true]`.

---

## Option B: Bare-Metal `systemd` Deployment (Recommended for VPS)

### 1. Prepare the Host & Move Admin SSH

Before redirecting port `22`, move your real administrative `sshd` to an alternate port (e.g. `22022`), enforce SSH key-only authentication, and verify access in a second terminal. See [Port-22 Redirection Without Self-Lockout](ANTI_FINGERPRINTING.md#5-port-22-redirection-without-self-lockout).

### 2. Generate `persona.yaml`

You can generate `persona.yaml` locally or directly on the VPS:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
veneer init --preset dgx-h100-8x -o persona.yaml
```

### 3. Run the Installer

```bash
sudo ./deploy/install-systemd.sh persona.yaml
```

Optional environment variables:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `VENEER_DIR` | `/opt/veneer` | Target installation directory. |
| `VENEER_REDIRECT_PORT_22` | `0` | Set to `1` to add `iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222`. |

The installer automatically:
1. Creates a system user `veneer` with `/usr/sbin/nologin`.
2. Copies Veneer source, presets, honeyfs templates, and your `persona.yaml` into `/opt/veneer`.
3. Creates `/opt/veneer/.venv`, installs the package, compiles `/opt/veneer/runtime`, and runs `veneer verify`.
4. Locks permissions on `/opt/veneer/runtime/canaries.json` and `/opt/veneer/persona.yaml` (`chmod 600`).
5. Installs and starts `veneer-ssh.service` and `veneer-beacon.service`.

### 4. Verify Running Units

```bash
systemctl status veneer-ssh.service veneer-beacon.service
journalctl -u veneer-ssh.service -u veneer-beacon.service -n 50 --no-pager
```

---

## Host Hardening Checklist

- **Dedicated, isolated VPS**: Never deploy Veneer on a corporate host, jump box, or machine with access to internal networks or cloud IAM metadata credentials.
- **Egress filtering**: Block unnecessary outbound traffic from the `veneer` user or sensor host (only allow outbound DNS/HTTPS if you explicitly need package updates, and never allow egress to RFC1918 or cloud metadata `169.254.169.254`).
- **Admin SSH isolation**: Restrict your real admin SSH port (`22022`) via firewall (`ufw`/`nftables`) to your management IP or WireGuard tunnel, and disable `PasswordAuthentication`.
- **Protect canary manifests**: Keep `runtime/canaries.json` and `persona.yaml` at `chmod 600` and never ship them to public storage.
- **Persist `iptables` rules**: On Debian/Ubuntu, install `iptables-persistent` (`netfilter-persistent save`) so the `:22 -> :2222` redirect survives reboots.

---

## Log & Telemetry Collection

All runtime telemetry is written under `data/` (or `/opt/veneer/data/` on bare-metal):

| Path | Contents |
| :--- | :--- |
| `data/log/cowrie.json` | Structured JSONL events for SSH/SFTP connections, logins, commands, and file transfers. |
| `data/log/beacon.jsonl` | Structured JSONL events for all enabled HTTP beacons (vLLM prompts, Docker containers, Ray jobs, Jupyter requests, Ollama, DCGM, MCP). |
| `data/downloads/` | Captured attacker payloads and uploaded/downloaded files (stored by SHA-256). |
| `data/tty/` | Interactive SSH session recordings for full terminal replay. |

### Single-Node Auditing (`veneer audit`)

```bash
veneer audit \
  --log /opt/veneer/data/log/cowrie.json /opt/veneer/data/log/beacon.jsonl \
  --canaries /opt/veneer/runtime/canaries.json
```

### Multi-Node Fleet Monitoring (`scripts/fleet_digest.py`)

For operators managing multiple sensors, `scripts/fleet_digest.py` queries your fleet in parallel over SSH, tracks per-sensor watermarks and seen payload SHA-256 hashes, separates high-signal findings from background scanner noise, and can post formatted embeds to Discord.

1. Create `var/fleet_nodes.json` (gitignored):

   ```json
   {
     "ssh_key": "/path/to/your/admin_key",
     "ssh_port": 22022,
     "skip_ips": ["127.0.0.1", "YOUR_MANAGEMENT_IP"],
     "nodes": [
       {
         "name": "SENSOR-US-1",
         "ssh_host": "203.0.113.10",
         "public_ips": ["203.0.113.10"]
       }
     ]
   }
   ```

2. Run digests on demand or via cron:

   ```bash
   python scripts/fleet_digest.py                # New activity since last watermark
   python scripts/fleet_digest.py --since 24h    # Last 24 hours
   python scripts/fleet_digest.py --report       # Cumulative sanitized stats
   python scripts/fleet_digest.py --discord --alerts-only
   ```

---

## Upgrading Safely

When pulling a new version of Veneer, **preserve your `persona.yaml` (and its `seed`) and `data/` directory** so your sensor keeps its established identity and telemetry history:

### Bare-Metal `systemd` Upgrade

```bash
# 1. Pull latest code in your checkout
git pull --ff-only

# 2. Re-run the installer using the EXISTING /opt/veneer/persona.yaml
#    (preserves the same seed, hostname, GPU UUIDs, and /opt/veneer/data/)
sudo ./deploy/install-systemd.sh /opt/veneer/persona.yaml

# 3. Confirm clean verification and active services
sudo /opt/veneer/.venv/bin/veneer verify -r /opt/veneer/runtime
systemctl status veneer-ssh.service veneer-beacon.service
```

### Docker Compose Upgrade

```bash
git pull --ff-only
veneer build -c persona.yaml -o runtime
veneer verify -r runtime
docker compose -f docker/docker-compose.yml -f runtime/docker-compose.override.yml up -d --build
```

> **Tip:** Only run `veneer init --force` if you *intentionally* want to mint a brand-new 128-bit seed and rotate the sensor's entire persona.
