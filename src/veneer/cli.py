"""Veneer CLI: init, presets, build, verify, and audit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from veneer.auditor import audit_logs
from veneer.compiler import compile_persona
from veneer.entropy import generate_seed
from veneer.schema import load_persona, normalize_seed, save_persona
from veneer.verifier import verify_runtime


def _repo_root() -> Path:
    """Locate the Veneer checkout (must contain both ``presets/`` and ``honeyfs/``).

    Raises ``ValueError`` (reported as a clean CLI error) instead of silently
    falling back to an unrelated working directory.
    """
    # src/veneer/cli.py -> repo root is 2 levels up from src
    here = Path(__file__).resolve()
    candidates = (here.parent.parent.parent, Path.cwd())
    for candidate in candidates:
        if (candidate / "presets").is_dir() and (candidate / "honeyfs").is_dir():
            return candidate
    tried = ", ".join(str(c) for c in candidates)
    raise ValueError(
        f"cannot locate the Veneer repository (need presets/ and honeyfs/); tried: {tried}. "
        "Run veneer from the repository root."
    )


def cmd_presets(_args: argparse.Namespace) -> int:
    presets_dir = _repo_root() / "presets"
    if not presets_dir.is_dir():
        print("No presets directory found.", file=sys.stderr)
        return 1
    for p in sorted(presets_dir.glob("*.yaml")):
        spec = load_persona(p)
        gpu_desc = (
            f"{spec.hardware.gpu.count}x {spec.hardware.gpu.short_name}"
            if spec.hardware.gpu.enabled
            else "CPU-only"
        )
        ports = ",".join(str(port) for port in spec.services.enabled_beacon_ports()) or "ssh-only"
        print(f"  {p.stem:<22} {spec.os_profile:<13} {gpu_desc:<14} beacons={ports}")
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    presets_dir = _repo_root() / "presets"
    preset_file = presets_dir / f"{args.preset}.yaml"
    if not preset_file.is_file():
        avail = ", ".join(p.stem for p in sorted(presets_dir.glob("*.yaml")))
        print(f"Unknown preset {args.preset!r}. Available: {avail}", file=sys.stderr)
        return 2

    out = Path(args.output)
    if out.exists() and not args.force:
        print(f"{out} already exists (use --force to overwrite).", file=sys.stderr)
        return 1

    spec = load_persona(preset_file)
    seed = normalize_seed(args.seed)
    spec.seed = generate_seed() if seed == "auto" else seed
    if args.canary_domain:
        spec.canary_domain = args.canary_domain.strip().lower().rstrip(".")
        spec.validate()
    save_persona(spec, out)
    print(f"Initialized {out} from preset '{args.preset}' with unique seed {spec.seed}.")
    print(f"Next: edit {out} if desired, then run `veneer build -c {out}`.")
    return 0


def cmd_build(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    if not config_path.is_file():
        print(f"Persona config not found: {config_path}", file=sys.stderr)
        return 2

    spec = load_persona(config_path)
    warnings = spec.validate()
    for w in warnings:
        print(f"[WARN] {w}", file=sys.stderr)

    decoys = Path(args.decoys) if args.decoys else None
    if decoys is not None and not decoys.is_dir():
        print(f"--decoys directory not found: {decoys}", file=sys.stderr)
        return 2

    profile = compile_persona(
        spec=spec,
        repo_root=_repo_root(),
        runtime_dir=Path(args.output),
        data_dir=Path(args.data) if args.data else None,
        decoys_dir=decoys,
    )
    ident = profile["identity"]
    hw = profile["hardware"]
    gpu_str = f"{hw['gpu']['count']}x {hw['gpu']['short_name']}" if hw["gpu"]["enabled"] else "CPU-only"
    print(f"Compiled Veneer runtime -> {Path(args.output).resolve()}")
    print(f"  Hostname:  {ident['hostname']} ({ident['internal_ip']}, admin={ident['admin_user']})")
    print(f"  OS/SSH:    {profile['os']['pretty_name']} | {profile['os']['ssh_banner']}")
    print(f"  Hardware:  {hw['cpu']['total_vcpus']} vCPU, {hw['ram_gb']} GB RAM, {gpu_str}")
    print(f"  Beacons:   {profile['services']['beacon_ports'] or 'none (SSH only)'}")
    if profile["services"]["vllm"]["enabled"]:
        print(f"  Model:     {profile['services']['vllm']['primary_model']}")
    if profile["canaries"].get("canary_domain"):
        print(
            f"  Canary:    *.{profile['canaries']['canary_domain']} "
            f"(tag={profile['canaries']['sensor_tag']})"
        )
    if decoys is not None:
        print(f"  Decoys:    overlay from {decoys.resolve()}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    report = verify_runtime(Path(args.runtime))
    for msg in report.passed:
        print(f"[PASS] {msg}")
    for msg in report.warnings:
        print(f"[WARN] {msg}")
    for msg in report.errors:
        print(f"[FAIL] {msg}")
    return 0 if report.ok else 1


def cmd_audit(args: argparse.Namespace) -> int:
    log_paths = [Path(p) for p in args.log]
    canaries = Path(args.canaries) if args.canaries else None
    summary = audit_logs(log_paths, canaries)
    print(f"Events parsed:     {summary.total_events}")
    print(f"Unique source IPs: {len(summary.unique_ips)}")
    print(f"Successful logins: {summary.successful_logins}")
    print(f"Captured files:    {summary.captured_files}")
    print(f"Canary hits:       {len(summary.canary_hits)}")
    if summary.canary_hits:
        for hit in summary.canary_hits[:10]:
            print(f"  ! CANARY {hit['canary']} triggered by {hit['src_ip']} ({hit['eventid']})")
    if summary.failed_commands:
        print("Top failed commands (potential tells):")
        for cmd, count in summary.failed_commands.most_common(10):
            print(f"  {count:>5}  {cmd}")
    for path in summary.missing_paths:
        print(f"[WARN] audit input not found, results are incomplete: {path}", file=sys.stderr)
    return 1 if summary.missing_paths else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="veneer",
        description="Veneer: procedural, anti-fingerprinting multi-protocol honeypot.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_presets = sub.add_parser("presets", help="List built-in persona presets.")
    p_presets.set_defaults(func=cmd_presets)

    p_init = sub.add_parser("init", help="Create a persona.yaml from a preset with a unique seed.")
    p_init.add_argument("--preset", default="dgx-h100-8x", help="Preset name (see `veneer presets`).")
    p_init.add_argument("-o", "--output", default="persona.yaml", help="Output YAML path.")
    p_init.add_argument("--seed", default="", help="Optional deterministic seed (default: random).")
    p_init.add_argument(
        "--canary-domain",
        default="",
        help="Optional operator-controlled DNS domain for passive per-sensor canary callbacks.",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing output file.")
    p_init.set_defaults(func=cmd_init)

    p_build = sub.add_parser("build", help="Compile persona.yaml into a runtime/ bundle.")
    p_build.add_argument("-c", "--config", default="persona.yaml", help="Path to persona.yaml.")
    p_build.add_argument("-o", "--output", default="runtime", help="Output runtime directory.")
    p_build.add_argument("--data", default="", help="Optional persistent data/log directory.")
    p_build.add_argument(
        "--decoys",
        default="",
        help="Optional private decoy tree overlaid onto runtime/honeyfs (supports {{TOKEN}} "
        "placeholders such as {{ADMIN_USER}} in paths and text files).",
    )
    p_build.set_defaults(func=cmd_build)

    p_verify = sub.add_parser("verify", help="Run anti-fingerprinting & consistency checks.")
    p_verify.add_argument("-r", "--runtime", default="runtime", help="Compiled runtime directory.")
    p_verify.set_defaults(func=cmd_verify)

    p_audit = sub.add_parser("audit", help="Audit JSONL logs for tells and canary hits.")
    p_audit.add_argument("--log", nargs="+", required=True, help="Path(s) to JSONL log files.")
    p_audit.add_argument("--canaries", default="runtime/canaries.json",
                         help="Canary manifest path (pass '' to skip canary matching).")
    p_audit.set_defaults(func=cmd_audit)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except ValueError as exc:  # invalid persona, paths or JSON: user error, not a crash
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
