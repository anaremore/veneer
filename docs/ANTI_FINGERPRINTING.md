# Anti-Fingerprinting Operator Guide

Open-source honeypots get detected for two reasons: **shared static defaults** across public deployments, and **contradictory signals** between network, OS, hardware, and application layers.

Veneer's compiler eliminates static tells automatically, but maintaining stealth in production still requires disciplined operator practices. Follow this guide before exposing any sensor to the internet.

---

## 1. Seed Entropy & Per-Deployment Canaries

Every sensor must have its own unique 128-bit seed generated via `veneer init`. Never copy `persona.yaml`, `runtime/`, or `runtime/canaries.json` from one VPS to another.

### What the Seed Randomizes

When `veneer build` runs, `src/veneer/entropy.py` derives four independent SHA-256 domain-separated RNG streams (`veneer:<seed>:identity`, `hardware`, `os`, `canaries`) to synthesize:

| Domain | Procedurally Generated Artifacts |
| :--- | :--- |
| **Identity** | Hostname, internal domain & FQDN, admin username, RFC1918 `/16` prefix, internal IP, bastion IPs, `/etc/machine-id`, primary NIC MAC address (realistic OUI) |
| **Hardware** | Chassis serial number, per-GPU UUIDs (`GPU-<uuid4>`), PCIe bus slot assignments (`0000:<bus>:00.0`), GPU serial numbers |
| **OS & Timing** | Patch-level kernel version & build string, matched OpenSSH banner & OpenSSL version, jittered boot uptime (11–97 days), filesystem creation timestamps (90–420 days ago) |
| **Canaries** | Unique `aws_access_key` (`AKIA...`), `aws_secret_key`, `hf_token` (`hf_...`), `wandb_key`, and `vllm_api_key` (`sk-<host>-...`) |

### OpSec Rules for Seeds & Canaries

- **Never commit `persona.yaml`, `runtime/`, or `data/`** to git (`.gitignore` excludes them by default).
- **Restrict permissions on `runtime/canaries.json` and `persona.yaml`** to `chmod 600` (handled automatically by `deploy/install-systemd.sh`).
- **`veneer verify` actively checks for banned static canaries** and unrendered `{{PLACEHOLDER}}` tokens across the entire compiled `honeyfs/` and `txtcmds/` trees. Always treat a `verify` failure as a deployment blocker.
- **Rotate seeds if a sensor is burned**: If an adversary fingerprints a node or publishes its IP on a threat feed, destroy the VPS or rotate its IP and run `veneer init --force` to mint a fresh seed.

---

## 2. SSH Banner, KEX, & Auth Parity

Scanners (Shodan, Censys, Masscan, and botnet pre-checks) classify SSH honeypots within milliseconds of the TCP handshake using banner-to-OS consistency, KEX/HASSH fingerprints, and authentication behavior.

### Banner & OS Alignment

Veneer locks the SSH banner (`cowrie.cfg` `version`), kernel version (`uname -a`, `/proc/version`), and `/etc/os-release` to the same `os_profile`:

- `ubuntu-22.04` → OpenSSH `8.9p1 Ubuntu-3ubuntu0.10` or `.11` + Linux `5.15.0-*` / `6.8.0-45-generic`
- `ubuntu-24.04` → OpenSSH `9.6p1 Ubuntu-3ubuntu13.5` or `.8` + Linux `6.8.0-*`
- `debian-12` → OpenSSH `9.2p1 Debian-2+deb12u3` or `u4` + Linux `6.1.0-*`
- `rocky-9` → OpenSSH `8.7` + Linux `5.14.0-427.*.el9_4.x86_64`

Never manually edit `runtime/cowrie.cfg` to put an Ubuntu SSH banner on a `debian-12` or `rocky-9` persona. Always change `os_profile` in `persona.yaml` and re-run `veneer build && veneer verify`.

### Cipher, MAC & HASSH Awareness

- Veneer pairs each `os_profile` with realistic CTR-mode ciphers (`aes128-ctr,aes192-ctr,aes256-ctr`) and SHA-2 MACs (`hmac-sha2-256,hmac-sha2-512`) rather than legacy Cowrie defaults.
- Twisted Conch's underlying KEX/algorithm ordering still produces a distinct HASSH signature compared to stock OpenSSH. While most opportunistic botnets and human operators do not block on HASSH alone, avoid pairing a known Twisted HASSH with an implausible banner or non-standard port.

### Defeating Credential Canary Probes

Many modern SSH scanners send a deliberately bogus password (e.g., a random 24-character string) on their first connection attempt. Any server that accepts it is immediately flagged as a honeypot.

- Keep `services.ssh.auth_mode: random` with `auth_min_failures: 2` and `auth_max_failures: 4` (the default across all presets).
- `veneer build` warns if `auth_min_failures < 1`.
- Keep `share_instance_scope: subnet24` so repeat logins from the same attacker `/24` land on a consistent filesystem state (files they dropped or modified remain visible across reconnects).

---

## 3. HTTP Beacon Header & Error Parity

When AI/infrastructure beacons are enabled (`scripts/gpu_ai_beacon.py`), they load `runtime/profile.json` directly so that every HTTP response agrees with the SSH shell:

- **Identity parity**: Hostnames, internal IPs, admin usernames, and container names match `/etc/hostname`, `/etc/hosts`, `ss`, and `docker ps` inside SSH.
- **Hardware parity**: NVIDIA DCGM Exporter (`/metrics` on `:9400`) emits the exact same GPU count, model names, PCIe bus IDs, and `GPU-<uuid4>` strings found in `/proc/driver/nvidia/gpus/*/information` and `nvidia-smi`.
- **Model parity**: vLLM (`:8000`) advertises the exact `primary_model`, `secondary_model`, and `model_path` present in the SSH honeyfs.
- **Capture-only safety**: Beacons never execute submitted Ray jobs, Docker images, Jupyter code cells, or shell payloads, and never make outbound network requests—eliminating SSRF-based honeypot detection probes (e.g., callback verification to an attacker-controlled Burp Collaborator or OAST domain). Note: if an attacker specifically tests outbound DNS/HTTP callback from a submitted job, they may infer a sandboxed or firewalled host, which is an intentional safety boundary.

---

## 4. Avoid the "Kitchen Sink" Port Signature

One of the fastest ways to get tagged as a honeypot on Shodan or Censys is exposing an unrealistic combination of services on a single public IP.

Real production hosts almost never expose Docker (`2375`), Ray (`8265`), vLLM (`8000`), Ollama (`11434`), Jupyter (`8888`), DCGM (`9400`), and MCP (`8080`) simultaneously.

**Best practice:**
- Enable **1 to 3 cohesive services** per IP that match the machine's story:
  - *Enterprise inference node*: SSH + vLLM (`8000`) + Docker (`2375`) + DCGM (`9400`)
  - *ML training cluster worker*: SSH + Ray (`8265`) + Jupyter (`8888`)
  - *Research workstation*: SSH + Ollama (`11434`) + Jupyter (`8888`)
  - *Generic Linux server*: SSH-only (or SSH + Docker)
- Both `PersonaSpec.validate()` and `veneer verify` emit a warning if **5 or more** beacon ports are enabled on a single host.
- If you want coverage across all 7 protocols, spread them across **multiple sensors on separate IPs** rather than stacking them on one box.

---

## 5. Port-22 Redirection Without Self-Lockout

Running SSH honeypots on `:2222` publicly is a textbook honeypot tell—real production servers serve SSH on TCP `:22`. However, redirecting `:22` carelessly can lock you out of your own VPS.

Follow this exact sequence on bare-metal Linux:

1. **Move real `sshd` to a high administrative port** (e.g., `22022`) and disable password authentication:
   ```bash
   sudo sed -i 's/^#\?Port .*/Port 22022/' /etc/ssh/sshd_config
   sudo sed -i 's/^#\?PasswordAuthentication .*/PasswordAuthentication no/' /etc/ssh/sshd_config
   sudo sshd -t && sudo systemctl reload sshd   # or `ssh` on Ubuntu/Debian
   ```
2. **Allow the new admin port in your firewall** (ideally restricted to your management IP or WireGuard VPN):
   ```bash
   sudo ufw allow from YOUR_ADMIN_IP to any port 22022 proto tcp
   ```
3. **Verify the new port in a SECOND terminal before closing your current session**:
   ```bash
   ssh -p 22022 root@YOUR_SENSOR_IP
   ```
4. **Only after confirming access on `:22022`**, enable TCP `:22 -> :2222` redirection:
   ```bash
   sudo VENEER_REDIRECT_PORT_22=1 ./deploy/install-systemd.sh persona.yaml
   ```
   Or apply the NAT rule directly and persist it with `iptables-persistent` / `nftables`:
   ```bash
   sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
   ```

> **Note:** `PREROUTING` rules only rewrite external inbound packets; local loopback connections (`ssh -p 22 localhost`) are unaffected unless you also add an `OUTPUT` rule.

---

## 6. ASN, Cloud Provider, & Reverse DNS Alignment

Sophisticated adversaries check WHOIS, ASN, and reverse DNS (`PTR`) before investing effort in a target:

- **Match hosting tier to hardware**: Don't run `dgx-h100-8x` (8x H100, 2 TB RAM) on a residential ISP IP or a $2/month budget VPS ASN known for consumer VPNs. Use cloud/bare-metal GPU-plausible providers for GPU presets, and standard cloud/VPS providers for `linux-server-cpu` or `workstation-rtx4090`.
- **Set plausible reverse DNS (PTR)** if your provider allows it—avoid leaving default hostnames that contain `honeypot`, `cowrie`, `veneer`, or `sensor`.
- **Prefer bare-metal `systemd` over Docker Compose on public VPSes**: Docker's `docker0` bridge and NAT behavior can subtly alter TCP window/TTL characteristics or expose extra host-side metadata if misconfigured. Use Docker Compose for local testing or isolated lab networks, and `deploy/install-systemd.sh` for internet-facing sensors.

---

## 7. Continuous `veneer audit` Feedback Loops

Stealth is not a one-time setup—attackers constantly probe new commands, flags, and `/proc` paths.

Run `veneer audit` weekly (or automate it alongside `scripts/fleet_digest.py`):

```bash
veneer audit \
  --log /opt/veneer/data/log/cowrie.json /opt/veneer/data/log/beacon.jsonl \
  --canaries /opt/veneer/runtime/canaries.json
```

### What to Act On

1. **Canary Hits (`! CANARY ... triggered`)**:
   - Indicates an attacker read a decoy credential file (`.aws/credentials`, `.env`, etc.) and actively referenced or exfiltrated the token. Prioritize full session replay (`data/tty/`) and payload triage (`data/downloads/`).
2. **Top Failed Commands (`cowrie.command.failed`)**:
   - Repeated `command not found` errors for standard Linux or GPU utilities (e.g., `lshw`, `numactl`, `ibstat`, `nvcc`) reveal where attackers hit the boundary of emulation. Add realistic static outputs to `txtcmds/` or open a PR to improve command coverage.
3. **Session Drop-Off Patterns**:
   - If human operators consistently disconnect immediately after running a specific enumeration one-liner, inspect that command's output against a real machine running the same `os_profile`.
