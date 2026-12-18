# Veneer

**Veneer** is a procedural, anti-fingerprinting multi-protocol SSH and AI/infrastructure honeypot.

Instead of shipping a single static persona that scanners can fingerprint within days of an open-source release, Veneer compiles a declarative `persona.yaml` + per-deployment 128-bit random seed into a completely unique, cross-surface-consistent runtime bundle covering:

- **High-realism SSH / SFTP shell** (derived from Cowrie, BSD-3-Clause) with `/24`-scoped instance persistence, realistic `AuthRandom` credential caching, and optional ELF execution emulation.
- **Multi-protocol capture-only beacons** (vLLM, Docker Engine, Ray Dashboard/Jobs, JupyterLab, Ollama, NVIDIA DCGM Exporter, MCP) sharing the exact same identity, hostnames, IPs, and container names as the SSH layer.
- **Zero shared static tells**: every deployment generates unique hostnames, RFC1918 subnets, GPU UUIDs, PCI bus layouts, MAC addresses, uptime offsets, filesystem timestamps, and private per-deployment canary tokens.

## Quickstart (5 Minutes)

```bash
# 1. Install
pip install -e .

# 2. List built-in presets (GPU/AI + generic non-GPU Linux)
veneer presets

# 3. Initialize a unique persona.yaml (generates a fresh random seed)
veneer init --preset dgx-h100-8x

# 4. Compile into ./runtime/ and run pre-flight anti-fingerprinting checks
veneer build
veneer verify
```

### Run with Docker Compose

```bash
docker compose -f docker/docker-compose.yml -f runtime/docker-compose.override.yml up -d
```

### Run on Bare-Metal Linux (`systemd`)

```bash
sudo ./deploy/install-systemd.sh persona.yaml
# Optional: redirect port 22 -> 2222 AFTER moving admin sshd to another port:
# sudo VENEER_REDIRECT_PORT_22=1 ./deploy/install-systemd.sh persona.yaml
```

### Audit Logs for Tells & Canary Hits

```bash
veneer audit --log data/log/cowrie.json --canaries runtime/canaries.json
```

## Built-In Presets

| Preset | OS Profile | Hardware | Default Beacons |
| :--- | :--- | :--- | :--- |
| `dgx-h100-8x` | Ubuntu 22.04 | 8x NVIDIA H100 80GB, 224 vCPU, 2TB RAM | vLLM (`8000`), Docker (`2375`), DCGM (`9400`) |
| `gpu-infer-a100-4x` | Ubuntu 22.04 | 4x NVIDIA A100 80GB, 128 vCPU, 512GB RAM | Ray (`8265`), Jupyter (`8888`) |
| `workstation-rtx4090` | Ubuntu 24.04 | 2x RTX 4090 24GB, 64 vCPU, 256GB RAM | Ollama (`11434`), Jupyter (`8888`) |
| `linux-server-cpu` | Debian 12 | CPU-only, 32 vCPU, 64GB RAM | SSH-only (optional Docker) |

See [docs/ANTI_FINGERPRINTING.md](docs/ANTI_FINGERPRINTING.md) for the operator stealth checklist.

## License & Attribution

Licensed under the **BSD 3-Clause License** ([LICENSE](LICENSE)). Portions of the SSH/SFTP shell engine are derived from [Cowrie](https://github.com/cowrie/cowrie) — see [NOTICE](NOTICE).
