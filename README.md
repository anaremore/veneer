![Veneer Banner](docs/assets/veneer-banner.png)

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-BSD_3--Clause-blue.svg" alt="License: BSD-3-Clause"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.11+-3776AB.svg?logo=python&logoColor=white" alt="Python 3.11+"></a>
  <a href="https://github.com/anaremore/veneer/actions/workflows/ci.yml"><img src="https://github.com/anaremore/veneer/actions/workflows/ci.yml/badge.svg" alt="CI Status"></a>
</p>

# Veneer

**Procedural, anti-fingerprinting multi-protocol SSH and AI/infrastructure honeypot.**

Veneer compiles a declarative `persona.yaml` and a fresh per-deployment **128-bit cryptographic seed** into a self-consistent, zero-static-tell runtime bundle covering high-realism SSH/SFTP shell emulation and capture-only AI/infrastructure HTTP beacons.

---

## The Open-Source Honeypot Paradox

Traditional open-source honeypots suffer from a fundamental flaw: **the moment a realistic persona is published on GitHub, every static artifact inside it becomes a global fingerprint.**

Threat actors, botnet operators, and internet scanners like Shodan and Censys harvest default hostnames, `/proc/cpuinfo` strings, GPU UUIDs, MAC addresses, SSH banners, uptime patterns, and decoy API keys within days. Two operators running the same open-source honeypot immediately share a cluster of identical tells.

**Veneer breaks this cycle with a procedural persona compiler:**

- **One `persona.yaml`, infinite unique sensors**: Each deployment starts with `veneer init`, which mints a unique 128-bit hex seed. SHA-256 domain-separated RNG streams deterministically derive the sensor's hostname, internal RFC1918 subnet, bastion IPs, admin username, `/etc/machine-id`, MAC address, chassis serial, GPU UUIDs, PCI bus topology, jittered boot uptime, filesystem timestamps, and private canary tokens.
- **Cross-surface parity**: The compiled `runtime/profile.json` drives *every* protocol surface simultaneously—SSH/SFTP (`ssh.cfg`, `/etc/*`, `/proc/*`, `txtcmds/*`) and all enabled HTTP beacons (vLLM, Docker Engine, Ray, JupyterLab, Ollama, NVIDIA DCGM Exporter, MCP). An attacker who enumerates Docker on `:2375` or vLLM on `:8000` sees the exact same hostname, GPU UUIDs, container name, and model paths when they pivot into SSH.
- **Built-in pre-flight & post-deployment auditing**: `veneer verify` catches cross-surface mismatches, unrendered placeholders, leaked public canaries, and "kitchen sink" port signatures *before* a sensor touches the internet. `veneer audit` analyzes live JSONL telemetry for `command not found` tells and canary exfiltration.

---

## Architecture

![Veneer Architecture](docs/assets/veneer-architecture.png)

*`veneer init` pairs a hardware/OS preset with a fresh 128-bit seed, and `veneer build` compiles it into a read-only `runtime/` bundle (verified by `veneer verify`) with cross-surface parity across SSH/SFTP, capture-only AI/infra beacons, and optional ELF emulation. Live JSONL telemetry and captured payloads write to `data/` for `veneer audit` and `fleet_digest.py`.*

### Key Capabilities

- **High-Realism SSH & SFTP Emulation**: Derived from [Cowrie](https://github.com/cowrie/cowrie) (BSD-3-Clause) with `/24`-scoped instance persistence (`share_instance_scope: subnet24`), realistic `AuthRandom` credential rejection and caching (defeating first-attempt bogus-password botnet canaries), and optional capture-only ELF execution emulation.
- **Capture-Only AI & Infrastructure Beacons**: Zero outbound network calls and zero real command/container execution across 7 optional endpoints:
  - **vLLM** (`:8000`) — OpenAI-compatible inference API & LLMjacking prompt capture
  - **Docker Engine** (`:2375`) — NVIDIA runtime container/payload capture
  - **Anyscale Ray** (`:8265`) — Dashboard & Jobs API (ShadowRay / PyLoose RCE capture)
  - **JupyterLab** (`:8888`) — Notebook server API & interactive hunter capture
  - **NVIDIA DCGM Exporter** (`:9400`) — Prometheus `/metrics` GPU telemetry beacon
  - **Ollama** (`:11434`) — Local LLM API capture
  - **MCP** (`:8080`) — Model Context Protocol endpoint capture
- **Private Per-Deployment Canaries**: Every build synthesizes unique AWS access/secret keys, Hugging Face tokens, Weights & Biases keys, and internal vLLM API keys stored in `runtime/canaries.json` (`chmod 600`) for automated alerting.

---

## 5-Minute Quickstart

### 1. Install & Compile a Unique Persona

```bash
git clone https://github.com/anaremore/veneer.git
cd veneer

# Install Veneer (Python 3.11+ required)
python3 -m venv .venv && source .venv/bin/activate
pip install -e .

# Inspect built-in presets
veneer presets

# Generate a unique persona.yaml with a fresh 128-bit seed
veneer init --preset dgx-h100-8x

# Compile into ./runtime/ and run pre-flight anti-fingerprinting checks
veneer build
veneer verify
```

### 2A. Run with Docker Compose

`veneer build` generates `runtime/docker-compose.override.yml` automatically so only the ports enabled in your `persona.yaml` are published:

```bash
docker compose -f docker/docker-compose.yml -f runtime/docker-compose.override.yml up -d
```

All containers run as an unprivileged `veneer` user with `read_only: true`, `cap_drop: [ALL]`, and `no-new-privileges:true`.

### 2B. Run on Bare-Metal Linux (`systemd`)

For production sensors on dedicated VPSes (recommended to avoid container bridge artifacts), use the hardened `systemd` installer:

```bash
sudo ./deploy/install-systemd.sh persona.yaml

# Optional: redirect public TCP :22 -> :2222 AFTER moving your admin sshd
# to another port and verifying you can log in on the new port!
# sudo VENEER_REDIRECT_PORT_22=1 ./deploy/install-systemd.sh persona.yaml
```

This installs Veneer to `/opt/veneer`, builds and verifies the runtime bundle, locks down permissions on `canaries.json` and `persona.yaml`, and starts `veneer-ssh.service` and `veneer-beacon.service` under `ProtectSystem=strict` and `NoNewPrivileges=true`.

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for full hardening, port-22 redirection, and fleet telemetry setup.

---

## Built-In Presets

Veneer ships with four realistic hardware/OS presets—covering enterprise GPU nodes, AI workstations, and generic CPU-only Linux servers:

| Preset | OS Profile | Hardware | Default Beacons | Best For |
| :--- | :--- | :--- | :--- | :--- |
| `dgx-h100-8x` | `ubuntu-22.04` | NVIDIA DGX H100 — 8x H100 80GB, 224 vCPU (2x Xeon 8480+), 2 TB RAM, 30 TB RAID | vLLM (`8000`), Docker (`2375`), DCGM (`9400`) | High-value AI/GPU infrastructure & container attackers |
| `gpu-infer-a100-4x` | `ubuntu-22.04` | Dell PowerEdge XE8545 — 4x A100 80GB, 128 vCPU (EPYC 7763), 512 GB RAM, 8 TB RAID | Ray (`8265`), Jupyter (`8888`) | ShadowRay, Ray Jobs RCE & interactive notebook hunters |
| `workstation-rtx4090` | `ubuntu-24.04` | Lenovo ThinkStation P620 — 2x RTX 4090 24GB, 64 vCPU (Threadripper PRO 5975WX), 256 GB RAM | Ollama (`11434`), Jupyter (`8888`) | Lab/research workstations & Ollama LLMjacking |
| `linux-server-cpu` | `debian-12` | HPE ProLiant DL380 Gen10 — CPU-only, 32 vCPU (Xeon Silver 4314), 64 GB RAM | SSH-only (optional Docker) | Standard Linux SSH botnets, cryptominers & post-exploitation |

See [docs/PRESETS.md](docs/PRESETS.md) for the complete `persona.yaml` schema reference and custom preset authoring guide.

---

## CLI Reference

### `veneer presets`

Lists all built-in presets with their OS profile, hardware summary, and default beacon ports.

```console
$ veneer presets
  dgx-h100-8x            ubuntu-22.04  8x H100        beacons=2375,8000,9400
  gpu-infer-a100-4x      ubuntu-22.04  4x A100        beacons=8265,8888
  linux-server-cpu       debian-12     CPU-only       beacons=ssh-only
  workstation-rtx4090    ubuntu-24.04  2x RTX 4090    beacons=8888,11434
```

### `veneer init`

Creates a `persona.yaml` from a preset with a freshly generated 128-bit random seed (or an explicit `--seed` for reproducible builds). Pass `--canary-domain <domain>` to wire optional, passive per-sensor callback URLs (for `.env`, `.aws/config`, `.kube/config`, `.docker/config.json`, and ops notes) under an operator-controlled DNS zone.

```console
$ veneer init --preset dgx-h100-8x -o persona.yaml
Initialized persona.yaml from preset 'dgx-h100-8x' with unique seed 9f3c1e8b4a7d2056c8e41b9a2f60d317.
Next: edit persona.yaml if desired, then run `veneer build -c persona.yaml`.
```

Flags: `--preset NAME` (default `dgx-h100-8x`), `-o/--output PATH` (default `persona.yaml`), `--seed HEX`, `--force`.

### `veneer build`

Compiles `persona.yaml` into a self-contained `runtime/` bundle (`profile.json`, `canaries.json`, `ssh.cfg`, `honeyfs/`, `txtcmds/`, `docker-compose.override.yml`).

```console
$ veneer build -c persona.yaml -o runtime
Compiled Veneer runtime -> /opt/veneer/runtime
  Hostname:  ml-worker-dc1-07 (10.142.8.119, admin=gpuops)
  OS/SSH:    Ubuntu 22.04.5 LTS | SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.11
  Hardware:  224 vCPU, 2048 GB RAM, 8x H100
  Beacons:   [2375, 8000, 9400]
  Model:     Qwen/Qwen2.5-72B-Instruct
```

Flags: `-c/--config PATH` (default `persona.yaml`), `-o/--output DIR` (default `runtime`), `--data DIR`, `--decoys DIR`.

### `veneer verify`

Runs pre-flight anti-fingerprinting and cross-surface consistency checks against a compiled `runtime/` directory. Exits non-zero on any failure.

```console
$ veneer verify -r runtime
[PASS] Hostname consistent across all layers (ml-worker-dc1-07)
[PASS] OS & OpenSSH banner consistent (ubuntu-22.04)
[PASS] CPU count consistent (224 vCPUs)
[PASS] GPU topology consistent (8x H100)
[PASS] Storage layout consistent (lsblk, df, /proc/partitions, mounts)
[PASS] Root filesystem UUID consistent (fstab, cmdline)
[PASS] NFS mounts consistent (fstab, mounts)
[PASS] SSH login fingerprints match authorized_keys
[PASS] CPU identity consistent (vendor, family, microcode)
[PASS] Memory counters page-aligned and plausible
[PASS] TCP listeners consistent (ss, /proc/net/tcp)
[PASS] Zero unrendered template placeholders
[PASS] Zero static/public canary tokens leaked
[PASS] Exposed service surface realistic (3 beacon port(s))
```

Flags: `-r/--runtime DIR` (default `runtime`).

### `veneer audit`

Parses Cowrie/Veneer JSONL logs to summarize attacker activity, flag high-frequency failed commands (potential honeypot tells), and detect exfiltrated per-deployment canary tokens.

```console
$ veneer audit --log data/log/cowrie.json data/log/beacon.jsonl --canaries runtime/canaries.json
Events parsed:     48210
Unique source IPs: 614
Successful logins: 392
Captured files:    27
Canary hits:       1
  ! CANARY hf_token triggered by 198.51.100.42 (cowrie.command.input)
Top failed commands (potential tells):
     41  lshw
     19  numactl
      8  nvcc
```

Flags: `--log PATH [PATH ...]` (required), `--canaries PATH` (default `runtime/canaries.json`).

---

## Documentation

- [Anti-Fingerprinting Operator Guide](docs/ANTI_FINGERPRINTING.md) — Stealth checklist, SSH/HTTP parity, port-22 redirection, ASN/rDNS alignment, and audit loops.
- [Presets & `persona.yaml` Schema](docs/PRESETS.md) — Complete field reference, OS profiles, and custom persona authoring.
- [Deployment & Operations](docs/DEPLOYMENT.md) — Docker Compose vs. bare-metal `systemd`, hardening, telemetry, and `fleet_digest.py`.
- [Contributing](CONTRIBUTING.md) — Dev setup, testing, linting, and OpSec rules for contributors.
- [Security Policy](SECURITY.md) — Responsible disclosure and safe deployment guidelines.

---

## License & Attribution

Veneer is licensed under the **BSD 3-Clause License** — see [LICENSE](LICENSE).

Portions of the SSH/SFTP shell emulation engine are derived from [Cowrie](https://github.com/cowrie/cowrie), also licensed under the BSD 3-Clause License. See [NOTICE](NOTICE) for full copyright and attribution details.
