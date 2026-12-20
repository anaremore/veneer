# Security Policy

## Supported Versions

Security fixes are applied to the latest release on the `main` branch.

| Version | Supported |
| :--- | :--- |
| `0.1.x` (`main`) | Yes |

---

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

If you discover a security vulnerability in Veneer—especially a sandbox escape, remote code execution on the host, unintended outbound network traffic (SSRF), or sensitive file disclosure—please report it privately:

1. **Preferred**: Open a private [GitHub Security Advisory](https://github.com/anaremore/veneer/security/advisories/new) on `anaremore/veneer`.
2. Include:
   - Affected component (`src/veneer/` (including `src/veneer/beacon/`), `src/cowrie/`, `scripts/gpu_ai_beacon.py`, `scripts/elf_emu_daemon.py`, `deploy/`, or `docker/`).
   - Minimal reproduction steps or proof-of-concept.
   - Impact assessment (e.g., host file read, command execution outside the honeypot, outbound network bypass).
   - Suggested remediation, if you have one.

### Response Expectations

- **Acknowledgement**: Within 72 hours of receiving a report.
- **Triage & Remediation**: Critical host-escape or RCE issues are prioritized for immediate patching and coordinated disclosure.

---

## Scope

### In Scope

- **Host escape / RCE**: Any attacker input over SSH, SFTP, HTTP beacons, or ELF emulation that executes code on the underlying host or container outside the intended emulation layer.
- **Host filesystem disclosure**: Reading real host files outside the compiled `runtime/honeyfs` or writing outside `data/`.
- **Unintended outbound network traffic**: Any beacon or shell command that makes real outbound TCP/UDP/DNS/HTTP requests (SSRF / abuse as an attack proxy).
- **Denial-of-service with unbounded resource exhaustion**: Unbounded memory, disk, or file-descriptor exhaustion bypassing configured limits (e.g., `download_limit_mb`).
- **Secret / canary leakage**: Compiler or verifier bugs that leak `runtime/canaries.json`, `persona.yaml`, or real host credentials to unauthenticated visitors.

### Out of Scope

- **Intentional honeypot behavior**: Accepting attacker logins under `auth_mode: random`, presenting decoy credentials inside the emulated `honeyfs/`, or logging attacker commands/payloads.
- **Operator misconfiguration**: Self-lockout from improper port-22 redirection, deploying on a non-isolated corporate host, or exposing real administrative SSH without key-only auth/firewalling.
- **Fingerprinting / detection heuristics**: Reports of new honeypot detection techniques are welcome as standard GitHub issues or PRs unless they also expose the underlying host.

---

## Safe Deployment Guidelines

Honeypots are intentionally exposed to hostile traffic. Always:

- Deploy Veneer on a **dedicated, isolated VPS or segmented VLAN** with no access to internal networks, VPNs, or cloud IAM metadata (`169.254.169.254`).
- Run under the unprivileged `veneer` user with either the hardened `systemd` units (`deploy/install-systemd.sh`) or the read-only, `cap_drop: [ALL]` Docker Compose stack (`docker/docker-compose.yml`).
- Treat everything in `data/downloads/` and `data/log/` as untrusted, potentially malicious data.
