# Deployment & Operations Guide

Veneer supports two first-class deployment modes: **Docker Compose** (ideal for local testing, CI, and containerized labs) and **Bare-Metal `systemd`** (recommended for internet-facing VPS sensors).

---

## Docker Compose vs. Bare-Metal `systemd`

| Dimension | Docker Compose (`docker/docker-compose.yml`) | Bare-Metal `systemd` (`deploy/install-systemd.sh`) |
| :--- | :--- | :--- |
| **Best For** | Local development, rapid evaluation, isolated lab VLANs | Production internet-facing VPS sensors |
| **Network Fingerprint** | Traffic traverses `docker0` bridge / NAT | Native host TCP stack with `veneer-redirect.service` (`nftables`/`iptables`) `:22 -> :2222` redirect |
| **Services Included** | `data-init` (one-shot), `ssh`, `beacon`, `elf-emu` | `veneer-ssh.service`, `veneer-beacon.service`, `veneer-elf-emu.service`, `veneer-egress.service`, optional `veneer-redirect.service` |
| **Sandboxing** | `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, per-role UIDs (`10001`/`10002`/`10003`), scoped `data/{ssh,beacon}`, `network_mode: none` on `elf-emu`, named bridges `br-veneer-ssh` & `br-veneer-bcn` | Per-role users (`veneer-ssh`, `veneer-beacon`, `veneer-emu`), `TemporaryFileSystem=/:ro` allowlist, `ProtectProc=invisible`, `PrivateUsers=true`, `SystemCallFilter`, `MemoryDenyWriteExecute=true` (ssh/beacon), UID-scoped `nftables` egress |
| **Port Publishing** | Auto-generated `runtime/docker-compose.override.yml` exposes only enabled ports | Binds `0.0.0.0` directly for enabled ports; optional `VENEER_REDIRECT_PORT_22=1` (with lockout pre-check) |
| **Install Footprint** | Docker Engine + Compose v2 | Python 3.11+, `venv`, `systemd`, `nftables` or `iptables` |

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

### Container Hardening, Per-Role UIDs, & Scoped Mounts

Every runtime service in `docker/docker-compose.yml` (`ssh`, `beacon`, `elf-emu`) enforces strict role isolation:
- **Per-role non-root UIDs**: `veneer-ssh` (`VENEER_SSH_UID`, default `10001`), `veneer-beacon` (`VENEER_BEACON_UID`, default `10002`), and `veneer-emu` (`VENEER_EMU_UID`, default `10003`), plus a shared `veneer-sock` GID (`VENEER_SOCK_GID`, default `10010`) used only for the `/run/cowrie-elf-emu` Unix socket between `ssh` and `elf-emu`. Override them in your shell or `docker/.env` (never commit `.env`) if needed.
- **One-shot `data-init` & role-scoped `data/`**: `data-init` (`network_mode: none`, minimal caps `CHOWN`, `DAC_OVERRIDE`, `FOWNER`) prepares `data/ssh/{log,downloads,tty,.hostkeys}` owned by `veneer-ssh` and `data/beacon/{log,downloads}` owned by `veneer-beacon`, copying `runtime/ssh_host_*` (`0600`) only into `data/ssh/.hostkeys/`. `ssh` mounts only `data/ssh`, `beacon` mounts only `data/beacon` (never seeing SSH host keys), and `elf-emu` mounts neither `runtime/` nor `data/`.
- **Read-only root, CPU/RAM/PID caps, & bridge egress**: `read_only: true`, `noexec,nosuid,nodev` `tmpfs` `/tmp`, `cap_drop: [ALL]`, `no-new-privileges:true`, `cpus:`/`mem_limit`/`pids_limit`, `network_mode: none` on `elf-emu`, and dedicated bridges `br-veneer-ssh` and `br-veneer-bcn` for `DOCKER-USER` egress rules (see header comments in `docker/docker-compose.yml`).
- **Host path overrides**: Set `VENEER_HOST_RUNTIME` (default `../runtime`) and `VENEER_HOST_DATA` (default `../data`) if your compiled bundle or telemetry lives elsewhere.

---

## Option B: Bare-Metal `systemd` Deployment (Recommended for VPS)

### 1. Prepare the Host & Move Admin SSH

Before redirecting port `22`, **open the alternate port in your host firewall first** (e.g. `sudo ufw allow 22022/tcp` on Ubuntu/Debian VPS images where `ufw` is enabled by default), move your real administrative `sshd` to that port, enforce SSH key-only authentication, and verify access in a second terminal before closing your existing session. See [Port-22 Redirection Without Self-Lockout](ANTI_FINGERPRINTING.md#6-port-22-redirection-without-self-lockout).

### 2. Generate `persona.yaml`

You can generate `persona.yaml` locally or directly on the VPS:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
veneer init --preset dgx-h100-8x -o persona.yaml
# Optional: enable passive per-sensor canary callback URLs under a domain you control:
# veneer init --preset dgx-h100-8x --canary-domain canary.example.net -o persona.yaml
```

### 3. Run the Installer

```bash
sudo ./deploy/install-systemd.sh persona.yaml
```

Optional environment variables:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `VENEER_DIR` | `/opt/veneer` | Target installation directory. |
| `VENEER_PYTHON` | `python3` | Python `>= 3.11` interpreter used to create `/opt/veneer/.venv`. |
| `VENEER_REDIRECT_PORT_22` | `0` | Set to `1` to install and enable `veneer-redirect.service` (TCP `:22 ->` honeypot SSH port) after running the lockout pre-check. |
| `VENEER_REDIRECT_FORCE` | `0` | Set to `1` to bypass the lockout pre-check (dangerous—only if you have out-of-band console access). |
| `VENEER_FW_BACKEND` | auto (`nft` preferred) | Force `nft` or `iptables` for `veneer-redirect.service`. |
| `VENEER_DNS_RESOLVERS` | `/etc/resolv.conf` | Space-separated DNS resolver IPs that `veneer-ssh` is allowed to query under `veneer-egress.service`. |
| `VENEER_HEALTH_TIMEOUT` | `15` | Seconds to poll post-restart unit health before disarming the upgrade rollback trap. |

The installer automatically:
1. Runs the lockout pre-check (`deploy/veneer-redirect.sh check`) *before* modifying anything when `VENEER_REDIRECT_PORT_22=1`.
2. Creates three role-separated system users (`veneer-ssh`, `veneer-beacon`, `veneer-emu`) and two scoped groups (`veneer-sock` for the emulator Unix socket; `veneer-runtime` for non-secret `runtime/` reads by `veneer-beacon`).
3. Copies Veneer source, presets, honeyfs templates, and your `persona.yaml` into `/opt/veneer` (backing up `persona.yaml` and carrying forward `runtime/ssh_host_*` keys on upgrades, and migrating legacy `data/{log,downloads,tty}` into `data/ssh/`).
4. Creates `/opt/veneer/.venv`, installs the package + optional `unicorn` ELF emulator, compiles `/opt/veneer/runtime` (`facts.json`, `persona.sqlite`, `ports.env`, `ssh.cfg`), and runs `veneer verify` (including cross-surface SSH-vs-beacon parity checks). On upgrades, an `ERR`/`EXIT` rollback trap stays armed until all active units pass consecutive post-restart health polls.
5. Scopes permissions: `/opt/veneer/runtime/canaries.json` and `/opt/veneer/persona.yaml` are `root:root 0600`; SSH host keys, `ssh.cfg`, `userdb.txt`, and `runtime/ssh/` are `veneer-ssh 0600/0700`; `data/ssh/` is owned by `veneer-ssh`; `data/beacon/` is owned by `veneer-beacon`; `veneer-emu` has no access to `runtime/` or `data/`.
6. Installs and starts `veneer-elf-emu.service` (`PrivateNetwork=true`, fork-per-job workers), `veneer-ssh.service`, `veneer-beacon.service` (skipped automatically when `VENEER_BEACON_ENABLED=0` in `runtime/ports.env`), `veneer-egress.service` (UID-scoped `nftables` egress policy), and—when requested or already active prior to an upgrade—`veneer-redirect.service` (local-only `:22` DNAT + direct non-DNAT `:2222` TCP reset).

### Attacker State Across Restarts

Each shared instance (one per client /24) keeps the attacker's view of the machine in memory. With `persist_instances = true` (set by the compiler), `veneer-ssh` saves each instance a few seconds after its last connection ends, again when an idle instance is evicted from memory, and for every instance at shutdown. The instance is restored the next time its clients connect, so files, planted `authorized_keys` entries (public-key logins work straight after a restart), installed units, `chmod`/`chattr` changes, password changes and running simulated jobs all survive an upgrade or reboot.

- Snapshots are JSON diffs against the base filesystem in `data/ssh/instances/`. File bytes are never inlined: they are referenced by SHA-256 in `data/ssh/downloads/`, which now also receives in-memory contents such as tar members and `dd` output.
- Snapshots expire after `persist_ttl_days` (default 30), and only the newest `persist_max_instances` (default 2048) are kept. An instance with more than 20,000 changes or a 16 MiB snapshot is not saved. A snapshot that fails validation is ignored and the instance starts fresh.
- A process killed outright (`SIGKILL`, OOM) loses only changes made since its last save.

### Lockout-Safe Port-22 Redirect (`veneer-redirect.service`)

When `VENEER_REDIRECT_PORT_22=1` is passed to `deploy/install-systemd.sh`, Veneer installs a persistent oneshot unit (`veneer-redirect.service`, ordered `Before=veneer-ssh.service`) backed by `deploy/veneer-redirect.sh`:

- **Lockout pre-check**: Cross-checks `sshd -T` (`port`/`listenaddress`) against non-loopback listening `sshd` sockets (plus `ssh.socket` / `sshd.socket`) so `ssh -X` / `ssh -R` loopback listeners or un-reloaded `sshd_config` edits cannot fool the check, and **aborts** if real `sshd` is only reachable on port `22`.
- **Preserved across upgrades**: If `veneer-redirect.service` was active before an upgrade, `install-systemd.sh` automatically restarts it (following any SSH port change in `persona.yaml`) without needing `VENEER_REDIRECT_PORT_22=1` again.
- **Clean firewall management**: Uses an isolated `nftables` table (`inet veneer_redirect`) by default, with automatic `iptables`/`ip6tables` fallback—never clobbering your existing firewall rules and persisting cleanly across reboots without manual `iptables-persistent` saves.
- **Easy management & removal**:
  ```bash
  sudo /opt/veneer/deploy/veneer-redirect.sh status
  sudo systemctl stop veneer-redirect.service     # removes the :22 redirect immediately
  ```

### 4. Verify Running Units & Uninstall

```bash
systemctl status veneer-ssh.service veneer-beacon.service veneer-elf-emu.service
journalctl -u veneer-ssh.service -u veneer-beacon.service -n 50 --no-pager
```

To remove units and code while preserving `data/`, `persona.yaml`, and `backups/` (`INSTALL_DIR` is normalized with `realpath -m`, refuses unsafe system paths, and requires a Veneer install marker before removing anything):
```bash
sudo ./deploy/install-systemd.sh --uninstall
# Add --purge to also delete data/ and the veneer system user
```

---

## Host Hardening Checklist

- **Dedicated, isolated VPS**: Never deploy Veneer on a corporate host, jump box, or machine with access to internal networks or cloud IAM metadata credentials.
- **Egress filtering**: Block unnecessary outbound traffic from the `veneer` user or sensor host (only allow outbound DNS/HTTPS if you explicitly need package updates, and never allow egress to RFC1918 or cloud metadata `169.254.169.254`).
- **Admin SSH isolation**: Restrict your real admin SSH port (`22022`) via firewall (`ufw`/`nftables`) to your management IP or WireGuard tunnel, and disable `PasswordAuthentication`.
- **Protect canary manifests**: Keep `runtime/canaries.json` and `persona.yaml` at `chmod 600` and never ship them to public storage.
- **Persist `:22` redirect via `veneer-redirect.service`**: Using `VENEER_REDIRECT_PORT_22=1` with `deploy/install-systemd.sh` registers `veneer-redirect.service` so the `nftables`/`iptables` redirect is automatically reapplied on reboot and torn down cleanly on stop/uninstall.

---

## Log & Telemetry Collection

All runtime telemetry is written under `data/` (or `/opt/veneer/data/` on bare-metal):

| Path | Contents |
| :--- | :--- |
| `data/ssh/log/cowrie.json` | Structured JSONL events for SSH/SFTP connections, logins, commands, and file transfers. |
| `data/beacon/log/beacon.jsonl` | Structured JSONL events for all enabled HTTP beacons (vLLM prompts, Docker containers, Ray jobs, Jupyter requests, Ollama, DCGM, MCP). |
| `data/ssh/downloads/` & `data/beacon/downloads/` | Captured attacker payloads and uploaded/downloaded files (stored by SHA-256, per role). |
| `data/ssh/tty/` | Interactive SSH session recordings for full terminal replay. |

### Single-Node Auditing (`veneer audit`)

```bash
veneer audit \
  --log /opt/veneer/data/ssh/log/cowrie.json /opt/veneer/data/beacon/log/beacon.jsonl \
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
