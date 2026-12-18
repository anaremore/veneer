# Contributing to Veneer

Thank you for your interest in contributing to **Veneer**! Contributions that improve persona realism, add new OS/hardware presets, expand shell/beacon emulation fidelity, or harden anti-fingerprinting checks are welcome.

---

## Development Setup

Veneer requires **Python 3.11+**.

```bash
git clone https://github.com/anaremore/veneer.git
cd veneer

python3 -m venv .venv
source .venv/bin/activate   # On Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

---

## Quality Gates (Run Before Opening a PR)

Every pull request must pass linting, unit tests, and a full preset compile + verify sweep:

```bash
# 1. Lint & style check (ruff, line-length=100, py311)
ruff check src tests scripts

# 2. Unit & integration tests
pytest

# 3. End-to-end compile + anti-fingerprinting verification
veneer init --preset dgx-h100-8x -o /tmp/test-persona.yaml --force
veneer build -c /tmp/test-persona.yaml -o /tmp/test-runtime
veneer verify -r /tmp/test-runtime
```

If you add or modify a preset under `presets/`, run `veneer init`, `veneer build`, and `veneer verify` against that preset as well.

---

## Testing Philosophy

Veneer favors **fast, high-signal tests** over sheer test count:

- **Test real invariants, not trivia**: Focus on anti-fingerprinting guarantees, cross-surface consistency (SSH/VFS/beacons agreeing on hardware and services), SSRF/DoS/path-traversal guards, payload capture, and real protocol parity.
- **Avoid low-signal bloat**: Do not add tests that merely confirm Python/type behavior, mirror mock return values, duplicate existing coverage across multiple files, or exhaustively test stock POSIX/coreutils minutiae that Veneer does not customize.
- **Keep CI fast**: Never rely on real wall-clock `sleep()` timers or default `0.5s` `serve_forever()` shutdown polls (`poll_interval=0.02` in HTTP test servers), and share read-only compiled fixtures (`scope="module"`) where safe.

---

## OpSec Rules for Contributors (Strict)

Because Veneer is a security deception platform, **never commit sensitive operational data** to any branch, commit message, test fixture, or pull request:

- **Never commit real sensor IPs, hostnames, or provider details** — use RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and synthetic hostnames in docs and tests.
- **Never commit live attacker logs, captured malware/payloads, or TTY recordings** (`data/`, `var/`, `*.jsonl`).
- **Never commit generated deployment files**: `persona.yaml`, `runtime/`, `runtime/canaries.json`, `var/fleet_nodes.json`, `var/discord_webhook.txt`, or SSH host keys (`etc/ssh_host_*`).
- **Never hardcode real credentials or static public canaries** inside `honeyfs/` templates — always use template placeholders (`{{CANARY_AWS_ACCESS_KEY}}`, `{{CANARY_HF_TOKEN}}`, etc.) so `src/veneer/compiler.py` injects unique per-deployment tokens.

---

## What Makes a Great Contribution?

- **New Presets (`presets/*.yaml`)**: Realistic, cohesive hardware + OS + 1–3 service profiles (e.g., Kubernetes worker, HPC Slurm node, AMD ROCm workstation) with matching `os_profile` and hardware specs.
- **Closing `command not found` Tells**: Adding realistic command handlers or `txtcmds/` outputs informed by `veneer audit` (without introducing static fingerprints).
- **Beacon Parity & Capture Fidelity**: Improving HTTP header, error-code, and JSON schema parity across vLLM, Docker, Ray, Jupyter, Ollama, DCGM, and MCP while keeping every beacon strictly capture-only (zero outbound calls, zero execution).
- **Anti-Fingerprinting Checks**: Adding new invariants to `src/veneer/verifier.py` and tests in `tests/`.

---

## Pull Request Process

1. Fork the repository and create a feature branch from `main`.
2. Keep PRs focused and well-scoped, with unit tests covering new behavior.
3. Ensure `ruff check`, `pytest`, and `veneer verify` all pass cleanly.
4. Explain *why* the change improves realism, stealth, or reliability in your PR description.

---

## License

By contributing to Veneer, you agree that your contributions will be licensed under the **BSD 3-Clause License** ([LICENSE](LICENSE)). Portions of the SSH/SFTP engine are derived from Cowrie — see [NOTICE](NOTICE).
