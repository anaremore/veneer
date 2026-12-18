# Anti-Fingerprinting Operator Guide

Open-source honeypots get detected when operators deploy unmodified defaults or mix contradictory signals. Follow this checklist before exposing a Veneer sensor to the internet.

## 1. Never Share Seeds or `runtime/` Across Sensors
- Always run `veneer init` separately for each sensor so every node gets a distinct 128-bit `seed`, hostname, subnet, GPU UUIDs, MAC address, `boot_offset`, and canary token set.
- Keep `persona.yaml`, `runtime/`, and `runtime/canaries.json` out of version control (`.gitignore` excludes them by default).

## 2. Avoid the "Kitchen Sink" Port Signature
- Real servers almost never expose Docker (`2375`), Ray (`8265`), vLLM (`8000`), Ollama (`11434`), Jupyter (`8888`), and DCGM (`9400`) on the same public IP.
- Enable **1 to 3 realistic services** per IP. `veneer verify` will warn if 5 or more beacon ports are enabled simultaneously.

## 3. Serve SSH on Port 22
- Move your real administrative `sshd` to a non-standard port (key-only, restricted by firewall/VPN) and redirect TCP `:22 -> :2222` (or map `22:2222` in Docker).
- Keep `auth_mode: random` with `auth_min_failures >= 2` so automated canary probes that test bogus passwords on attempt #1 are rejected.

## 4. Match Infrastructure to Persona
- Choose a VPS/cloud provider and reverse DNS that plausibly hosts your chosen preset (e.g., avoid advertising an 8x H100 DGX on a residential ISP IP).
- For bare-metal VPSes, prefer the `systemd` deployment over Docker Compose to avoid container bridge artifacts.

## 5. Run `veneer verify` and `veneer audit` Regularly
- Run `veneer verify` after every `persona.yaml` change to catch cross-surface mismatches before going live.
- Run `veneer audit --log data/log/cowrie.json` weekly to spot `command not found` tells from real attacker traffic and check for canary token exfiltration.
