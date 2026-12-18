# Presets & `persona.yaml` Schema Reference

Every Veneer deployment is driven by a single declarative `persona.yaml` file. You can start from any built-in preset (`veneer init --preset <name>`) and customize individual fields—or author a completely custom persona from scratch.

---

## Built-In Presets

Run `veneer presets` to view all presets shipped under `presets/`:

| Preset | OS Profile | Platform & CPU | RAM / Storage | GPU | Default Beacons |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `dgx-h100-8x` | `ubuntu-22.04` | NVIDIA DGX H100 — 2× Xeon Platinum 8480+ (224 vCPU) | 2048 GB / 3840 GB + 30 TB RAID | 8× NVIDIA H100 80GB HBM3 (`550.90.07`, CUDA `12.4`) | vLLM (`8000`), Docker (`2375`), DCGM (`9400`) |
| `gpu-infer-a100-4x` | `ubuntu-22.04` | Dell PowerEdge XE8545 — 1× AMD EPYC 7763 (128 vCPU) | 512 GB / 1920 GB + 8 TB RAID | 4× NVIDIA A100-SXM4-80GB (`550.54.15`, CUDA `12.4`) | Ray (`8265`), Jupyter (`8888`) |
| `workstation-rtx4090` | `ubuntu-24.04` | Lenovo ThinkStation P620 — 1× Threadripper PRO 5975WX (64 vCPU) | 256 GB / 4000 GB | 2× NVIDIA GeForce RTX 4090 (`560.35.03`, CUDA `12.6`) | Ollama (`11434`), Jupyter (`8888`) |
| `linux-server-cpu` | `debian-12` | HPE ProLiant DL380 Gen10 — 1× Xeon Silver 4314 (32 vCPU) | 64 GB / 1000 GB | None (`enabled: false`) | SSH-only (all beacons disabled) |

> **Non-GPU cleanliness:** When `hardware.gpu.enabled` is `false` (as in `linux-server-cpu`), `veneer build` automatically strips `/proc/driver/nvidia`, `/raid`, Hugging Face cache directories, and NCCL/HF environment variables from the compiled honeyfs. `veneer verify` enforces that zero GPU/AI artifacts leak onto CPU-only personas.

---

## Supported OS Profiles

The `os_profile` field selects a matched set of `/etc/os-release` metadata, Linux kernel version + build string, OpenSSH banner + OpenSSL string, and SSH cipher/MAC lists (defined in `src/veneer/entropy.py`):

| `os_profile` | Pretty Name | Kernel Candidates | OpenSSH Banner Candidates |
| :--- | :--- | :--- | :--- |
| `ubuntu-22.04` | `Ubuntu 22.04.5 LTS` | `5.15.0-119/122/125-generic`, `6.8.0-45-generic` | `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10`, `.11` |
| `ubuntu-24.04` | `Ubuntu 24.04.1 LTS` | `6.8.0-45/48/49-generic` | `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5`, `.8` |
| `debian-12` | `Debian GNU/Linux 12 (bookworm)` | `6.1.0-25/26/28-amd64` | `SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3`, `u4` |
| `rocky-9` | `Rocky Linux 9.4 (Blue Onyx)` | `5.14.0-427.33.1/37.1.el9_4.x86_64` | `SSH-2.0-OpenSSH_8.7` |

The specific patch-level kernel and OpenSSH banner are chosen deterministically from your deployment's `seed`.

---

## Complete `persona.yaml` Schema Reference

All fields are validated by `src/veneer/schema.py`. Unknown keys raise a `ValueError` during `veneer build`.

### Top-Level Fields (`PersonaSpec`)

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `preset` | `string` | `"custom"` | Label identifying the source preset (informational). |
| `seed` | `string` | `"auto"` | 128-bit hex string for deterministic procedural generation. `veneer init` populates a fresh random seed; `"auto"` generates a new seed on every build. |
| `os_profile` | `string` | `"ubuntu-22.04"` | One of `ubuntu-22.04`, `ubuntu-24.04`, `debian-12`, `rocky-9`. |
| `identity` | `object` | `{}` | Hostname, domain, user, subnet, and timezone settings. |
| `hardware` | `object` | `{}` | Platform, RAM, storage, CPU, and GPU specifications. |
| `services` | `object` | `{}` | SSH, AI/infra beacons, and ELF emulation settings. |

### `identity` (`IdentitySpec`)

Setting any string field to `"auto"` lets the seed-driven entropy engine synthesize a realistic value.

| Field | Type | Default | Validation / Notes |
| :--- | :--- | :--- | :--- |
| `hostname` | `string` | `"auto"` | Must match `^[a-z0-9][a-z0-9-]{0,62}$` when explicit. |
| `domain` | `string` | `"auto"` | Internal DNS suffix (e.g., `compute.internal`, `dc.local`). |
| `admin_user` | `string` | `"auto"` | Primary non-root user; must match `^[a-z_][a-z0-9_-]{0,31}$`. |
| `subnet_prefix` | `string` | `"auto"` | RFC1918 `/16` prefix matching `10.<0-255>`, `172.<16-31>`, or `192.168`. |
| `internal_ip` | `string` | `"auto"` | Host's internal RFC1918 IP written to `/etc/hosts` and beacons. |
| `bastion_ip` | `string` | `"auto"` | Primary jump/bastion host IP referenced in `/etc/hosts` and logs. |
| `bastion_ip2` | `string` | `"auto"` | Secondary bastion IP referenced in honeyfs configs. |
| `timezone` | `string` | `"UTC"` | System timezone label. |

### `hardware` (`HardwareSpec`)

| Field | Type | Default | Validation / Notes |
| :--- | :--- | :--- | :--- |
| `platform_name` | `string` | `"ProLiant DL380 Gen10"` | Reported in `dmidecode` System Product Name. |
| `manufacturer` | `string` | `"HPE"` | Reported in `dmidecode` System Manufacturer. |
| `ram_gb` | `integer` | `64` | Must be `>= 1`. Drives `/proc/meminfo`. |
| `disk_gb` | `integer` | `1000` | Root disk size in GB for `df`. |
| `raid_tb` | `integer` | `0` | Optional `/raid` array size in TB (set `> 0` for GPU/training nodes). |
| `cpu` | `object` | `{}` | CPU topology (`CpuSpec`). |
| `gpu` | `object` | `{}` | GPU topology (`GpuSpec`). |

#### `hardware.cpu` (`CpuSpec`)

Total vCPUs are computed as `sockets * cores_per_socket * threads_per_core` (must be `>= 1`) and synthesized consistently across `/proc/cpuinfo`, `nproc`, and `lscpu`.

| Field | Type | Default | Notes |
| :--- | :--- | :--- | :--- |
| `model` | `string` | `"Intel(R) Xeon(R) Silver 4314 CPU @ 2.40GHz"` | `model name` in `/proc/cpuinfo` and `lscpu`. |
| `vendor` | `string` | `"GenuineIntel"` | Use `"GenuineIntel"` or `"AuthenticAMD"` to select matching CPU flags and family/model IDs. |
| `sockets` | `integer` | `1` | Number of physical CPU sockets. |
| `cores_per_socket` | `integer` | `16` | Physical cores per socket. |
| `threads_per_core` | `integer` | `2` | SMT/Hyper-Threading factor (`1` or `2`). |
| `mhz` | `float` | `2400.0` | Nominal CPU clock speed in MHz. |

#### `hardware.gpu` (`GpuSpec`)

| Field | Type | Default | Validation / Notes |
| :--- | :--- | :--- | :--- |
| `enabled` | `boolean` | `false` | Enables GPU devices, `/proc/driver/nvidia/`, and GPU beacons. |
| `model` | `string` | `"NVIDIA H100 80GB HBM3"` | Full GPU model string. |
| `short_name` | `string` | `"H100"` | Short label shown in CLI summaries and metrics. |
| `count` | `integer` | `0` | Must be `>= 1` when `enabled: true`. |
| `memory_mib` | `integer` | `81920` | Per-GPU VRAM in MiB. |
| `driver_version` | `string` | `"550.90.07"` | NVIDIA driver version string. |
| `cuda_version` | `string` | `"12.4"` | CUDA runtime version string. |
| `tdp_watts` | `integer` | `700` | Per-GPU power limit in Watts. |

### `services` (`ServicesSpec`)

#### `services.ssh` (`SshServiceSpec`)

| Field | Type | Default | Validation / Notes |
| :--- | :--- | :--- | :--- |
| `enabled` | `boolean` | `true` | Enable SSH/SFTP honeypot listener. |
| `listen_port` | `integer` | `2222` | Unprivileged local bind port. |
| `public_port` | `integer` | `22` | External port mapped via Docker or `iptables` NAT. |
| `sftp_enabled` | `boolean` | `true` | Enable SFTP subsystem capture. |
| `auth_mode` | `string` | `"random"` | `"random"` (reject first `N` attempts, then accept & cache) or `"userdb"` (`etc/userdb.txt`). |
| `auth_min_failures` | `integer` | `2` | Minimum rejected attempts before login succeeds. Values `< 1` trigger a stealth warning. |
| `auth_max_failures` | `integer` | `4` | Maximum rejected attempts before login succeeds. |
| `auth_cache_size` | `integer` | `20` | Number of accepted credential pairs cached per source. |
| `share_instance_scope` | `string` | `"subnet24"` | `"subnet24"` (share emulated filesystem state across a `/24`) or `"ip"`. |
| `download_limit_mb` | `integer` | `50` | Maximum captured download size in MB. |

#### `services.vllm` (`VllmServiceSpec`)

| Field | Type | Default | Notes |
| :--- | :--- | :--- | :--- |
| `enabled` | `boolean` | `false` | Enable vLLM OpenAI-compatible beacon. Warns if enabled on a CPU-only persona. |
| `port` | `integer` | `8000` | TCP port (`1–65535`). |
| `container_name` | `string` | `"auto"` | Auto-derives `vllm-<model-slug>` from `primary_model`. |
| `primary_model` | `string` | `"meta-llama/Llama-3.1-70B-Instruct"` | Primary model served on `/v1/models`. |
| `secondary_model` | `string` | `"internal-70b-finetune"` | Secondary internal/finetuned model decoy. |
| `model_path` | `string` | `"/raid/models/Llama-3.1-70B-Instruct"` | Model directory path mirrored in honeyfs. |

#### Other Beacon Endpoints (`BeaconEndpointSpec`) & ELF Emulation

Each of `docker`, `ray`, `jupyter`, `dcgm`, `ollama`, and `mcp` takes `{ enabled: bool, port: int }`:

| Service | Default `enabled` | Default `port` | Notes |
| :--- | :--- | :--- | :--- |
| `docker` | `false` | `2375` | Docker Engine API capture. |
| `ray` | `false` | `8265` | Anyscale Ray Dashboard & Jobs API capture. |
| `jupyter` | `false` | `8888` | JupyterLab / Notebook server API capture. |
| `dcgm` | `false` | `9400` | NVIDIA DCGM Exporter (`/metrics`). **Error** if `hardware.gpu.enabled` is `false`. |
| `ollama` | `false` | `11434` | Ollama local LLM API capture. |
| `mcp` | `false` | `8080` | Model Context Protocol endpoint capture. |
| `elf_emulation` | `true` | — | Top-level boolean under `services:` enabling capture-only ELF emulation. |

### Built-In Validation Rules

`PersonaSpec.validate()` enforces:
- **Hard errors (`ValueError`)**: Unsupported `os_profile`, invalid hostname/username/subnet syntax, `ram_gb < 1`, `total_vcpus < 1`, `gpu.enabled: true` with `gpu.count < 1`, `services.dcgm.enabled: true` on a non-GPU persona, out-of-range ports, or port collisions between SSH and any enabled beacon.
- **Stealth warnings**: `services.vllm` enabled on a CPU-only host, 5 or more beacon ports enabled simultaneously, or `services.ssh.auth_min_failures < 1`.

---

## Authoring a Custom Preset

1. **Create a new YAML file** (either as your sensor's `persona.yaml` or under `presets/<name>.yaml` if you want it selectable via `veneer init --preset <name>`):

   ```yaml
   # Custom Rocky Linux 9 Build Server (SSH + Docker)
   preset: rocky-ci-runner
   seed: auto
   os_profile: rocky-9

   identity:
     hostname: auto
     domain: auto
     admin_user: auto
     subnet_prefix: auto
     timezone: UTC

   hardware:
     platform_name: PowerEdge R650
     manufacturer: Dell Inc.
     ram_gb: 128
     disk_gb: 2000
     raid_tb: 0
     cpu:
       model: Intel(R) Xeon(R) Gold 6338 CPU @ 2.00GHz
       vendor: GenuineIntel
       sockets: 2
       cores_per_socket: 32
       threads_per_core: 2
       mhz: 2000.0
     gpu:
       enabled: false
       model: ""
       short_name: ""
       count: 0
       memory_mib: 0
       driver_version: ""
       cuda_version: ""
       tdp_watts: 0

   services:
     ssh:
       enabled: true
       listen_port: 2222
       public_port: 22
       auth_mode: random
       auth_min_failures: 2
       auth_max_failures: 4
       auth_cache_size: 20
       share_instance_scope: subnet24
     docker:
       enabled: true
       port: 2375
     vllm:
       enabled: false
       port: 8000
     ray:
       enabled: false
       port: 8265
     jupyter:
       enabled: false
       port: 8888
     dcgm:
       enabled: false
       port: 9400
     ollama:
       enabled: false
       port: 11434
     mcp:
       enabled: false
       port: 8080
     elf_emulation: true
   ```

2. **Initialize with a unique seed, build, and verify**:

   ```bash
   veneer init --preset rocky-ci-runner -o persona.yaml
   veneer build -c persona.yaml -o runtime
   veneer verify -r runtime
   ```

3. **Confirm all `[PASS]` checks** and zero `[FAIL]` or unexpected `[WARN]` messages before deploying.
