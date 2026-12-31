# Anti-Fingerprinting Operator Guide

Open-source honeypots get detected for two reasons: **shared static defaults** across public deployments, and **contradictory signals** between network, OS, hardware, and application layers.

Veneer's compiler eliminates static tells automatically, but maintaining stealth in production still requires disciplined operator practices. Follow this guide before exposing any sensor to the internet.

---

## 1. Seed Entropy & Per-Deployment Canaries

Every sensor must have its own unique 128-bit seed generated via `veneer init`. Never copy `persona.yaml`, `runtime/`, or `runtime/canaries.json` from one VPS to another.

### What the Seed Randomizes

When `veneer build` runs, `src/veneer/entropy.py`, `src/veneer/procs.py`, and `src/veneer/decoys.py` derive independent SHA-256 domain-separated RNG streams (`veneer:<seed>:<domain>`) to synthesize:

| Domain | Procedurally Generated Artifacts |
| :--- | :--- |
| **Identity** | Hostname (40+ prefixes across 8 layouts), internal domain & FQDN, admin username, RFC1918 `/16` prefix, internal IP, bastion IPs, `/etc/machine-id`, primary NIC MAC address (realistic OUI) |
| **Hardware & Models** | Chassis serial number, per-GPU UUIDs (`GPU-<uuid4>`), PCIe bus slot assignments (`0000:<bus>:00.0`), GPU serial numbers, VRAM-appropriate Hugging Face / Ollama models, model paths, container names, and TP/context settings |
| **OS & Timing** | Patch-level kernel version & build string, matched OpenSSH banner & OpenSSL version, jittered boot uptime (11–97 days), filesystem creation timestamps (90–420 days ago) |
| **Processes (`ps`)** | Full `runtime/cmdoutput.json` process table with vCPU-scaled PIDs, boot-relative `START` dates, lifetime-proportional `TIME`, and OS/service-gated daemons |
| **Honeyfs Decoys** | Per-seed `/etc/{passwd,group,shadow}`, histories, `.env`, `~/.aws/*`, `~/.ssh/*`, model configs, datasets, launch scripts, inventories, notes, `slurm.conf`, `/proc/*`, and `auth.log`/`secure` |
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

Veneer locks the SSH banner (`ssh.cfg` `version`), kernel version (`uname -a`, `/proc/version`), and `/etc/os-release` to the same `os_profile`:

- `ubuntu-22.04`, `ubuntu-24.04`, `debian-12` → a recent distro OpenSSH build and kernel drawn per seed from `src/veneer/os_versions.py` (refreshed weekly by `.github/workflows/refresh-os-versions.yml`), with the real `uname -v` builder/compiler strings; `deploy/install-systemd.sh` pins both in `persona.yaml` so a running sensor never changes them on upgrade
- `rocky-9` → OpenSSH `8.7` + Linux `5.14.0-427.*.el9_4.x86_64`

**No pre-auth banner.** Stock OpenSSH ships `Banner none`, so Veneer sends `SSH_MSG_USERAUTH_BANNER` only when the decoy `/etc/ssh/sshd_config` has a `Banner <path>` directive (the generated one does not). An unconditional `/etc/issue.net` marked every sensor to banner grabbers.

Never manually edit `runtime/ssh.cfg` to put an Ubuntu SSH banner on a `debian-12` or `rocky-9` persona. Always change `os_profile` in `persona.yaml` and re-run `veneer build && veneer verify`.

### OpenSSH-Aligned KEX, Cipher, MAC & HASSH Ordering

Stock Twisted Conch / Cowrie advertises a well-known HASSH-server fingerprint (legacy SHA-1 KEX, CBC/3DES/blowfish/cast ciphers, `hmac-md5`, `ssh-rsa` SHA-1 host signatures, and Twisted's default algorithm ordering). Veneer eliminates this signature in `src/cowrie/ssh/transport.py` and `src/cowrie/ssh/factory.py`:

- **OpenSSH 8.9p1–9.6p1 proposal ordering**: KEX (`OPENSSH_KEX_ORDER`), host-key algorithms (`OPENSSH_HOSTKEY_ORDER`), ciphers (`OPENSSH_CIPHER_ORDER`), MACs (`OPENSSH_MAC_ORDER`), and delayed compression (`none,zlib@openssh.com`) are ordered to match stock `sshd` defaults.
- **Negotiable-only filtering**: Every list is filtered at import/runtime (`_implemented()` / `filter_implemented()`) to algorithms Twisted Conch actually implements. Advertising an unimplemented name would both break clients that select it and create a tell.
- **No legacy or stock-Cowrie lists**: Legacy SHA-1 KEX, CBC/3DES/blowfish/cast ciphers, `hmac-md5`, `ssh-rsa`/`ssh-dss` signatures, and OpenSSH 9.9 ML-KEM are never advertised. If an `ssh.cfg` contains upstream Cowrie's default cipher/MAC/compression lists (`_STOCK_COWRIE_LISTS`), `CowrieSSHFactory` automatically ignores them and falls back to the OpenSSH-aligned defaults.
- **Residual caveat**: Twisted Conch does not implement AEAD/ETM algorithms (`chacha20-poly1305@openssh.com`, AES-GCM, `*-etm`, `umac-*`, `sntrup761`), so the resulting HASSH represents the Twisted-implemented subset of OpenSSH rather than being byte-identical to stock OpenSSH. Always pair it with a realistic `os_profile` banner and TCP `:22` redirection.

### Defeating Credential Canary Probes

Many modern SSH scanners send a deliberately bogus password (e.g., a random 24-character string) on their first connection attempt. Any server that accepts it is immediately flagged as a honeypot.

- Keep `services.ssh.auth_mode: random` with `auth_min_failures: 2` and `auth_max_failures: 4` (the default across all presets).
- `veneer build` warns if `auth_min_failures < 1`.
- Keep `share_instance_scope: subnet24` so repeat logins from the same attacker `/24` land on a consistent filesystem state (files they dropped or modified remain visible across reconnects).

---

## 3. Procedural `ps` Tables, Decoys & Private Overlays

Static process tables and shared decoy files in an open-source repo are easy post-login fingerprints. Veneer replaces both at compile time:

### Procedural `cmdoutput.json` (`src/veneer/procs.py`)

`veneer build` synthesizes `runtime/cmdoutput.json` directly from the resolved profile instead of copying a static template:
- **CPU-scaled PIDs**: User-space daemon PIDs begin above the kernel-thread PID range for the persona's `total_vcpus` and advance with per-seed jitter so no two sensors share PID layouts.
- **Boot-relative `START` & lifetime `TIME`**: Boot daemons derive their `START` column (`HH:MM`, `MmmDD`, or `YYYY`) from `os.boot_offset`; user-started workloads (vLLM, Ray, Jupyter, Ollama, MCP, `tmux`) start later than boot; cumulative `TIME` scales with each process's CPU% and elapsed lifetime.
- **OS & hardware gating**: Daemons match `os_profile` (`systemd-resolved`/`snapd`/`unattended-upgrades` on Ubuntu, `chronyd`/`auditd`/`firewalld`/`tuned` on Rocky 9, minimal set on Debian 12). GPU and AI processes (`nvidia-persistenced`, `nv-fabricmanager`, `nv-hostengine`, `dcgm-exporter`, `dockerd`, vLLM workers, Ray, Ollama) appear *only* when the corresponding hardware or service is enabled.

### One Answer per Fact, Different on Every Sensor

Tell-hunting operators cross-check tools against each other and compare sensors. Every value below has a single source and is seeded per sensor:

- **Daemon PIDs and listeners** (`src/cowrie/shell/daemons.py`): `ps`, `netstat`, `lsof`, `systemctl status`, `/run/*.pid` and the beacon's `ps` read the same process table. A listener appears only while its daemon runs, so killing vLLM drops `:8000`.
- **Network identity** (`src/cowrie/commands/netmodel.py`): `ip`, `ifconfig`, `ibstat`, `netstat -r` and the beacon share one NIC list; the MAC, docker0 MAC, IB GUIDs and IB address, and interface counters (which grow with uptime) are seeded.
- **Content and timing**: synthesized ELF bytes (sizes stay real), dmesg timings (per sensor and per boot), `docker images` build dates, `docker logs dcgm-exporter`, `last` history, the dpkg file count, `ulimit -u` and `/proc/self/limits` (from RAM), Jupyter file names and sizes, and the MCP training run id. The emulator's `/dev/urandom`, `AT_RANDOM` and `getrandom` return fresh random bytes.
- **Container-escape checks**: `/proc/1/cgroup` is `0::/init.scope`, `/proc/{self,1}/ns/*` link to the initial namespaces, `/proc/self/{maps,environ,limits,fd}` are populated, `/proc/self/exe` is `/usr/bin/bash`, and `boot_id` changes when the instance reboots.

### Seed-Generated Decoys (`src/veneer/decoys.py`) & `--decoys` Overlay

During compilation, Veneer purges all static template decoys (`STATIC_DECOY_PATHS`) and synthesizes unique replacements per seed:
- **OS-consistent accounts & logs**: Per-seed `/etc/passwd`, `/etc/group`, and `/etc/shadow` (yescrypt/sha512crypt hashes and optional extra users), OS-matched `/etc/motd`, `/etc/apt` or `/etc/rocky-release`, `/proc/{version,cmdline,mounts,partitions,loadavg,net/tcp}`, DMI sysfs, `sshd_config`, and `var/log/auth.log` (or `var/log/secure` on Rocky 9; omitted on Debian 12) referencing the exact `systemd-logind` PID from `cmdoutput.json`.
- **Varied operator artifacts**: Randomized filenames and contents for bash histories, `.env`/`.env.local`/`.env.prod`, `~/.aws/{credentials,config}`, `~/.ssh/{config,known_hosts,authorized_keys,id_ed25519*}`, model `config.json` & `model.safetensors.index.json`, datasets, launch/training scripts, Ansible inventories, runbook notes, and `slurm.conf`.
- **Private operator overlay (`veneer build --decoys <dir>`)**: Layer your own private, non-public decoy files on top of the generated `honeyfs/` before `fs.pickle` is built. Known `{{TOKEN}}` placeholders (such as `{{ADMIN_USER}}`, `{{HOSTNAME}}`, and `{{CANARY_*}}`) are expanded in paths and text files while binaries are copied verbatim. See [PRESETS.md](PRESETS.md#private-operator-decoy-overlays---decoys).

---

## 4. HTTP Beacon Header & Error Parity

When AI/infrastructure beacons are enabled (`scripts/gpu_ai_beacon.py`, implemented in `src/veneer/beacon/`), they load `runtime/profile.json` directly so that every HTTP response agrees with the SSH shell:

- **Identity parity**: Hostnames, internal IPs, admin usernames, and container names match `/etc/hostname`, `/etc/hosts`, `ss`, and `docker ps` inside SSH.
- **Hardware parity**: NVIDIA DCGM Exporter (`/metrics` on `:9400`) emits the exact same GPU count, model names, PCIe bus IDs, and `GPU-<uuid4>` strings found in `/proc/driver/nvidia/gpus/*/information` and `nvidia-smi`.
- **Model parity**: vLLM (`:8000`) advertises the exact `primary_model`, `secondary_model`, and `model_path` present in the SSH honeyfs.
- **Capture-only safety**: Beacons never execute submitted Ray jobs, Docker images, Jupyter code cells, or shell payloads, and never make outbound network requests—eliminating SSRF-based honeypot detection probes (e.g., callback verification to an attacker-controlled Burp Collaborator or OAST domain). Note: if an attacker specifically tests outbound DNS/HTTP callback from a submitted job, they may infer a sandboxed or firewalled host, which is an intentional safety boundary.

---

## 5. Avoid the "Kitchen Sink" Port Signature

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

## 6. Port-22 Redirection Without Self-Lockout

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

## 7. ASN, Cloud Provider, & Reverse DNS Alignment

Sophisticated adversaries check WHOIS, ASN, and reverse DNS (`PTR`) before investing effort in a target:

- **Match hosting tier to hardware**: Don't run `dgx-h100-8x` (8x H100, 2 TB RAM) on a residential ISP IP or a $2/month budget VPS ASN known for consumer VPNs. Use cloud/bare-metal GPU-plausible providers for GPU presets, and standard cloud/VPS providers for `linux-server-cpu` or `workstation-rtx4090`.
- **Set plausible reverse DNS (PTR)** if your provider allows it—avoid leaving default hostnames that contain `honeypot`, `cowrie`, `veneer`, or `sensor`.
- **Prefer bare-metal `systemd` over Docker Compose on public VPSes**: Docker's `docker0` bridge and NAT behavior can subtly alter TCP window/TTL characteristics or expose extra host-side metadata if misconfigured. Use Docker Compose for local testing or isolated lab networks, and `deploy/install-systemd.sh` for internet-facing sensors.

---

## 8. Continuous `veneer audit` Feedback Loops

Stealth is not a one-time setup—attackers constantly probe new commands, flags, and `/proc` paths.

Run `veneer audit` weekly (or automate it alongside `scripts/fleet_digest.py`):

```bash
veneer audit \
  --log /opt/veneer/data/ssh/log/cowrie.json /opt/veneer/data/beacon/log/beacon.jsonl \
  --canaries /opt/veneer/runtime/canaries.json
```

### What to Act On

1. **Canary Hits (`! CANARY ... triggered`)**:
   - Indicates an attacker read a decoy credential file (`.aws/credentials`, `.env`, etc.) and actively referenced or exfiltrated the token. Prioritize full session replay (`data/tty/`) and payload triage (`data/downloads/`).
2. **Top Failed Commands (`cowrie.command.failed`)**:
   - Repeated `command not found` errors for standard Linux or GPU utilities (e.g., `lshw`, `numactl`, `ibstat`, `nvcc`) reveal where attackers hit the boundary of emulation. Add realistic static outputs to `txtcmds/` or open a PR to improve command coverage.
3. **Python emulation stopped at (`cowrie.python.unsupported`)**:
   - The in-process Python emulator stops quietly (exit 0, output so far kept) when a script needs something it does not implement; each stop is logged with the reason, line and source line. The most common reasons are what to implement next. Stops over and over at the same line of one script mean one actor is hitting that wall.
4. **ELF emulation (`cowrie.elf.emulated` / `cowrie.elf.skipped`)**:
   - Emulation outcomes by status, and why uploaded binaries were not emulated (`dynamic_elf`, `too_large`, `heavy_runtime`, ...). Skipped binaries run as simulated jobs; their samples are in `data/ssh/downloads/` for offline analysis.
   - **Indicators in binaries not emulated (`cowrie.elf.analyzed`)**: a skipped or foreign-architecture binary is read, never run, for its stratum pools, wallets, miner family and version, algorithms, GPU libraries, C2 URLs and `ip:port` literals, and UPX packing. `veneer audit` ranks the pools, wallets, families and endpoints it saw. The scan works on the file's printable strings (first 8 MiB), one file at a time off the reactor thread. An ETH-looking `0x…` string counts as a wallet only next to a pool or a known miner, because hash constants look the same.
   - The binary's kind also decides how its job looks: a dropped T-Rex started with no flags shows as a GPU miner in `ps`/`nvidia-smi`, holding the GPUs that are actually free (or the ones it names with `-d`/`--devices`), never GPUs the host does not have.
5. **Human-paced sessions: last command before leaving**:
   - Sessions with at least three commands and a median gap of 1.5 s or more between them (bots fire back to back), ranked by the command they ended on, with the last three commands as an example. If people keep leaving right after one command, compare its output with a real machine running the same `os_profile`.
