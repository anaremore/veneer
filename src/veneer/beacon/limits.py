"""Static constants, size/time caps and compiled regexes shared across the beacon."""

from __future__ import annotations

import re
import tarfile
from typing import Any

PROFILES: dict[str, dict[str, Any]] = {
    "dgx-h100-01": {
        "hostname": "dgx-h100-01",
        "internal_ip": "10.24" + ".1.101",
        "subnet_prefix": "10.24",
        "admin_user": "mladmin",
        "vllm_container": "vllm-llama31-70b",
        "vllm_model_primary": "meta-llama/Llama-3.1-70B-Instruct",
        "vllm_model_secondary": "corp-sec-70b-finetune",
        "vllm_model_path": "/raid/models/Llama-3.1-70B-Instruct",
        "uuid_salt": "0",
        "ports": (8000, 2375, 9400),
    },
    "h100-eu-02": {
        "hostname": "h100-eu-02",
        "internal_ip": "172.18.4.22",
        "subnet_prefix": "172.18",
        "admin_user": "gpuops",
        "vllm_container": "vllm-qwen25-72b",
        "vllm_model_primary": "Qwen/Qwen2.5-72B-Instruct",
        "vllm_model_secondary": "eu-rag-72b-v2",
        "vllm_model_path": "/raid/models/Qwen2.5-72B-Instruct",
        "uuid_salt": "e",
        "ports": (8265, 8888),
    },
    "ml-infer-03": {
        "hostname": "ml-infer-03",
        "internal_ip": "10.88.2.41",
        "subnet_prefix": "10.88",
        "admin_user": "airesearch",
        "vllm_container": "vllm-deepseek-r1-70b",
        "vllm_model_primary": "deepseek-ai/DeepSeek-R1-Distill-Llama-70B",
        "vllm_model_secondary": "qwen2.5-coder-32b",
        "vllm_model_path": "/raid/models/DeepSeek-R1-Distill-Llama-70B",
        "uuid_salt": "a",
        "ports": (11434, 8000),
    },
}
# Hardware defaults (legacy DGX H100). A Veneer --profile-file overrides them.
_HW_DEFAULTS: dict[str, Any] = {
    "gpu_count": 8,
    "gpu_model": "NVIDIA H100 80GB HBM3",
    "gpu_short": "H100",
    "gpu_mem_mib": 81559,
    "gpu_tdp": 700,
    "gpu_devices": None,
    "gpu_driver": "550.127.05",
    "gpu_cuda": "12.4",
    "cpu_count": 224,
    "cpu_model": "Intel(R) Xeon(R) Platinum 8480+",
    "ram_gb": 2048,
    "os_pretty": "Ubuntu 22.04.5 LTS",
    "kernel": "5.15.0-122-generic",
    "kernel_build": "#132-Ubuntu SMP Thu Aug 29 13:45:52 UTC 2024",
}
# Serving defaults for the legacy (no --profile-file) personas.
_SERVE_DEFAULTS: dict[str, Any] = {
    "vllm_port": 8000,
    "vllm_tp": 4,
    "vllm_max_model_len": 131072,
    "vllm_gmu": 0.9,
    "vllm_model_created": 0,
    "vllm_served_models": None,  # None -> primary (+ secondary when set)
    "ollama_models": ["llama3.1:70b", "qwen2.5:72b", "deepseek-r1:70b"],
}
for _legacy in PROFILES.values():
    for _k, _v in {**_HW_DEFAULTS, **_SERVE_DEFAULTS}.items():
        _legacy.setdefault(_k, _v)
# Emulated service -> (default port, label). Names are profile["services"] keys.
_LISTENERS: dict[str, tuple[int, str]] = {
    "dcgm": (9400, "DCGM Exporter"),
    "ray": (8265, "Ray Dashboard/Jobs"),
    "vllm": (8000, "vLLM OpenAI API"),
    "ollama": (11434, "Ollama API"),
    "docker": (2375, "Docker Engine API"),
    "jupyter": (8888, "JupyterLab API"),
    "mcp": (8080, "MCP Server"),
}
GPUS = [
    (0, "GPU-8c4a19e2-7b11-4d0e-9a52-1f08d3c940a0", "00000000:1B:00.0", 49, 312.4, 74812, 41),
    (1, "GPU-3e71b408-19c4-4a83-b120-6c4d9e8211b1", "00000000:43:00.0", 51, 318.1, 74812, 42),
    (2, "GPU-9f02d841-6a23-4f19-83e4-2b7a5c1902c2", "00000000:52:00.0", 50, 315.0, 74812, 40),
    (3, "GPU-5a18c734-8d05-4e62-a791-4d8e0b3723d3", "00000000:61:00.0", 48, 309.8, 74812, 41),
    (4, "GPU-c264e910-3f48-4b77-9c05-8a1f6d4834e4", "00000000:9D:00.0", 32, 68.2, 4, 0),
    (5, "GPU-7d19a4f3-2e8b-4c61-a430-9b2e5f1745e5", "00000000:C3:00.0", 31, 67.5, 4, 0),
    (6, "GPU-4b83e1c9-6d12-4a90-8f74-3c9a1e2656f6", "00000000:D1:00.0", 33, 69.1, 4, 0),
    (7, "GPU-f172b539-8c04-4e51-9d28-6a4b7c386707", "00000000:DF:00.0", 32, 68.0, 4, 0),
]
# Ollama library metadata: base name -> (family, families). Unknown names -> llama.
_OLLAMA_FAMILIES: dict[str, tuple[str, list[str]]] = {
    "qwen2.5": ("qwen2", ["qwen2"]),
    "qwen2.5-coder": ("qwen2", ["qwen2"]),
    "qwq": ("qwen2", ["qwen2"]),
    "gemma2": ("gemma2", ["gemma2"]),
    "phi4": ("phi3", ["phi3"]),
    "llava": ("llama", ["llama", "clip"]),
    "nomic-embed-text": ("nomic-bert", ["nomic-bert"]),
}
_OLLAMA_PARAMS: dict[str, float] = {"8x7b": 46.7, "8x22b": 140.6, "70b": 70.6, "72b": 72.7, "32b": 32.8}
URL_RE = re.compile(r"https?://[^\s'\"`<>|;]+")
TOKEN_PROMPT_RE = re.compile(
    r"(?:reply|respond|output|print|say|return|echo)[^\n:]{0,60}[:\s]+['\"`]?([A-Za-z0-9_\-]{3,40})['\"`]?\s*\.?$",
    re.IGNORECASE,
)
# Liveness-validator instructions sit at the very end of a prompt; only this many trailing
# characters are ever matched against TOKEN_PROMPT_RE (bounds its backtracking).
PROMPT_TAIL = 256
MATH_PROMPT_RE = re.compile(r"\b(\d{1,4})\s*([+\-*])\s*(\d{1,4})\b")
MAX_BODY = 65536
_IMAGE_REF_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,382}")
_DOCKER_PROPAGATIONS = frozenset({"private", "rprivate", "shared", "rshared", "slave", "rslave"})
_MONTH_ABBR = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_ALPINE_ROOT_ID = (
    "uid=0(root) gid=0(root) "
    "groups=0(root),0(root),1(bin),2(daemon),3(sys),4(adm),6(disk),10(wheel),11(floppy),20(dialout),26(tape),27(video)"
)
_GNU_ROOT_ID = "uid=0(root) gid=0(root) groups=0(root)"
_KNOWN_HOST_BINS: frozenset[str] = frozenset(
    {
        "sh", "bash", "ash", "dash", "ls", "cat", "echo", "printf", "head", "tail",
        "grep", "egrep", "fgrep", "wc", "stat", "file", "md5sum", "sha256sum",
        "base64", "od", "tr", "awk", "sed", "cut", "sort", "uniq", "find", "xargs",
        "id", "whoami", "hostname", "uname", "ps", "pgrep", "pkill", "free", "df",
        "du", "mount", "env", "printenv", "date", "uptime", "nproc", "sleep", "touch",
        "mkdir", "rm", "cp", "mv", "chmod", "chown", "ln", "readlink", "setsid",
        "nohup", "timeout", "python3", "python", "wget", "curl", "tar", "gzip", "nc",
        "openssl", "nvidia-smi", "systemctl", "crontab", "docker", "nsenter", "chroot",
        "ssh", "which", "whereis", "getent", "lspci", "dmesg", "ldd", "gcc", "strings",
        "xxd", "busybox", "true", "false", "test",
    }
)
_BIN_ONLY_CMDS: frozenset[str] = frozenset({"sh", "bash", "ls", "cat", "echo", "cp", "mv", "rm", "mkdir", "ps", "uname", "date", "df", "mount", "tar", "gzip", "sleep", "true", "false"})
_NVIDIA_SMI_FAKE_SIZE = 741624
_OVERLAY_REDIR_RE = re.compile(
    r"(?:^|\s)1?(>>?)\s*((?:/host)?/(?:tmp|var/tmp|root|home|dev/shm|opt|srv|data|workspace|mnt)/[A-Za-z0-9._/@-]+)"
)
# Any other stdout redirect to an absolute path: the write "succeeds" (we are root) but
# nothing is kept, and the redirect must never be echoed back as text.
_ANY_REDIR_RE = re.compile(r"(?:^|\s)1?(>>?)\s*(/(?!dev/(?:tcp|udp)/)[^\s;|&<>]+)")


def _unquoted_match(pattern: re.Pattern[str], seg: str) -> re.Match[str] | None:
    """First match of ``pattern`` in ``seg`` whose redirect operator is outside quotes."""
    quoted: list[bool] = []
    q = ""
    esc = False
    for ch in seg:
        if esc:
            esc = False
            quoted.append(bool(q))
            continue
        if ch == "\\" and q != "'":
            esc = True
            quoted.append(bool(q))
            continue
        if q:
            quoted.append(True)
            if ch == q:
                q = ""
            continue
        if ch in ("'", '"'):
            q = ch
            quoted.append(True)
            continue
        quoted.append(False)
    for m in pattern.finditer(seg):
        if not quoted[m.start(1)]:
            return m
    return None
_INT_STR_LIMIT_MSG = (
    "Exceeds the limit (4300 digits) for integer string conversion; "
    "use sys.set_int_max_str_digits() to increase the limit"
)
_DOCKER_MAX_TAR_MEMBERS = 10000
_DOCKER_MAX_JSON_BYTES = 256 * 1024
_DOCKER_MAX_TAR_EXTENSION = 64 * 1024
_TAR_EXTENSION_TYPES = frozenset(
    {
        tarfile.GNUTYPE_LONGNAME,
        tarfile.GNUTYPE_LONGLINK,
        tarfile.XHDTYPE,
        tarfile.XGLTYPE,
        tarfile.SOLARIS_XHDTYPE,
    }
)
_DOCKER_CONFIG_KEYS = (
    "Env",
    "Cmd",
    "Entrypoint",
    "WorkingDir",
    "User",
    "Labels",
    "ExposedPorts",
    "Volumes",
)
_DOCKER_SHORT_UTILITIES = frozenset(
    {
        "echo",
        "cat",
        "id",
        "uname",
        "whoami",
        "hostname",
        "ls",
        "true",
        "env",
        "printenv",
        "nproc",
        "nvidia-smi",
        "df",
        "free",
        "ps",
    }
)
_DOCKER_SHELLS = frozenset({"sh", "bash", "ash", "dash"})
_SLEEP_RE = re.compile(r"\bsleep\s+(\d+(?:\.\d+)?)([smhd]?)\b")
_SLEEP_MULT = {"": 1.0, "s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}
# Only stdout redirects silence a command; `2>/dev/null` does not.
_DEVNULL_RE = re.compile(r"(?:^|[\s;|&])(?:1|&)?>{1,2}\s*/dev/null\b")
_STDERR_REDIR_RE = re.compile(r"(?<!\s)\s*\b2>>?\s*(?:/dev/null\b|&1)")
_SYNTH_TMP_PREFIXES = (
    "/tmp/", "/var/tmp/", "/root/", "/home/", "/dev/shm/", "/opt/", "/srv/", "/data/", "/workspace/", "/mnt/",
)
# Writable tmpfs-style directories that exist even when the persona fs has no node for them.
_VIRTUAL_DIRS: dict[str, int] = {"/dev/shm": 0o41777, "/run/shm": 0o41777, "/var/tmp": 0o41777, "/tmp": 0o41777}
