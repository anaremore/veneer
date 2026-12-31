"""Seed-based procedural entropy generator for anti-fingerprinting personas.

Every Veneer deployment derives its hostname, subnet, GPU UUIDs, PCI topology,
MAC addresses, disk serials, uptime offset, filesystem timestamps, and unique
canary tokens from a per-deployment 256-bit seed. Two operators using the same
preset share zero static fingerprints.
"""

from __future__ import annotations

import hashlib
import random
import re
import secrets
import string
import time
from datetime import datetime
from typing import Any

from veneer.os_versions import KERNEL_BUILDS, KERNEL_CURRENT, SSH_BUILDS
from veneer.schema import MAX_GPUS, PersonaSpec, normalize_seed

# Realistic OS profiles with matched kernel + OpenSSH versions & cipher suites.
OS_PROFILES: dict[str, dict[str, Any]] = {
    "ubuntu-22.04": {
        "pretty_name": "Ubuntu 22.04.5 LTS",
        "name": "Ubuntu",
        "version_id": "22.04",
        "version_codename": "jammy",
        "id": "ubuntu",
        "id_like": "debian",
        "kernel_name": "Linux",
        "legacy_kernel_versions": [
            ("5.15.0-119-generic", "#129-Ubuntu SMP Fri Aug 2 19:25:20 UTC 2024"),
            ("5.15.0-122-generic", "#132-Ubuntu SMP Thu Aug 29 13:45:52 UTC 2024"),
            ("5.15.0-125-generic", "#135-Ubuntu SMP Fri Sep 27 13:53:58 UTC 2024"),
            ("6.8.0-45-generic", "#45~22.04.1-Ubuntu SMP PREEMPT_DYNAMIC Wed Sep 11 15:25:05 UTC 2024"),
        ],
        "legacy_ssh_banners": [
            ("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10, OpenSSL 3.0.2 15 Mar 2022"),
            ("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.11", "OpenSSH_8.9p1 Ubuntu-3ubuntu0.11, OpenSSL 3.0.2 15 Mar 2022"),
        ],
        "openssl": "OpenSSL 3.0.2 15 Mar 2022",
        "ssh_ciphers": "aes128-ctr,aes192-ctr,aes256-ctr",
        "ssh_macs": "hmac-sha2-256,hmac-sha2-512",
    },
    "ubuntu-24.04": {
        "pretty_name": "Ubuntu 24.04.1 LTS",
        "name": "Ubuntu",
        "version_id": "24.04",
        "version_codename": "noble",
        "id": "ubuntu",
        "id_like": "debian",
        "kernel_name": "Linux",
        "legacy_kernel_versions": [
            ("6.8.0-45-generic", "#45-Ubuntu SMP PREEMPT_DYNAMIC Fri Aug 30 12:02:04 UTC 2024"),
            ("6.8.0-48-generic", "#48-Ubuntu SMP PREEMPT_DYNAMIC Fri Sep 27 14:04:52 UTC 2024"),
            ("6.8.0-49-generic", "#49-Ubuntu SMP PREEMPT_DYNAMIC Mon Nov 4 02:06:24 UTC 2024"),
        ],
        "legacy_ssh_banners": [
            ("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13 30 Jan 2024"),
            ("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.8", "OpenSSH_9.6p1 Ubuntu-3ubuntu13.8, OpenSSL 3.0.13 30 Jan 2024"),
        ],
        "openssl": "OpenSSL 3.0.13 30 Jan 2024",
        "ssh_ciphers": "aes128-ctr,aes192-ctr,aes256-ctr",
        "ssh_macs": "hmac-sha2-256,hmac-sha2-512",
    },
    "debian-12": {
        "pretty_name": "Debian GNU/Linux 12 (bookworm)",
        "name": "Debian GNU/Linux",
        "version_id": "12",
        "version_codename": "bookworm",
        "id": "debian",
        "id_like": "",
        "kernel_name": "Linux",
        "legacy_kernel_versions": [
            ("6.1.0-25-amd64", "#1 SMP PREEMPT_DYNAMIC Debian 6.1.106-3 (2024-08-26)"),
            ("6.1.0-26-amd64", "#1 SMP PREEMPT_DYNAMIC Debian 6.1.112-1 (2024-09-30)"),
            ("6.1.0-28-amd64", "#1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2024-11-22)"),
        ],
        "legacy_ssh_banners": [
            ("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", "OpenSSH_9.2p1 Debian-2+deb12u3, OpenSSL 3.0.14 4 Jun 2024"),
            ("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u4", "OpenSSH_9.2p1 Debian-2+deb12u4, OpenSSL 3.0.15 3 Sep 2024"),
        ],
        "openssl": "OpenSSL 3.0.15 3 Sep 2024",
        "ssh_ciphers": "aes128-ctr,aes192-ctr,aes256-ctr",
        "ssh_macs": "hmac-sha2-256,hmac-sha2-512",
    },
    "rocky-9": {
        "pretty_name": "Rocky Linux 9.4 (Blue Onyx)",
        "name": "Rocky Linux",
        "version_id": "9.4",
        "version_codename": "",
        "id": "rocky",
        "id_like": "rhel centos fedora",
        "kernel_name": "Linux",
        "legacy_kernel_versions": [
            ("5.14.0-427.33.1.el9_4.x86_64", "#1 SMP PREEMPT_DYNAMIC Fri Aug 30 11:02:14 UTC 2024"),
            ("5.14.0-427.37.1.el9_4.x86_64", "#1 SMP PREEMPT_DYNAMIC Wed Sep 25 14:21:08 UTC 2024"),
        ],
        "legacy_ssh_banners": [
            ("SSH-2.0-OpenSSH_8.7", "OpenSSH_8.7, OpenSSL 3.0.7 1 Nov 2022"),
        ],
        "openssl": "OpenSSL 3.0.7 1 Nov 2022",
        "ssh_ciphers": "aes128-ctr,aes192-ctr,aes256-ctr",
        "ssh_macs": "hmac-sha2-256,hmac-sha2-512",
    },
}

# Naming pools are deliberately wide (30+ entries each) and combined through
# several hostname layouts, so no wordlist or regex over the public repo can
# single out a Veneer node by its name, user or search domain.
_GPU_HOST_PREFIXES = (
    "gpu-node", "ml-worker", "compute", "ai-infer", "train-node", "cuda-srv", "hgx-node",
    "gpu", "gpusrv", "hgx", "ml", "mlsrv", "ai", "aisrv", "infer", "inference",
    "train", "trn", "llm", "llm-serve", "serve", "dl", "dlbox", "hpc", "hpc-gpu", "node",
    "cn", "gn", "accel", "research", "rsch-gpu", "lab-gpu", "gpub", "model-srv",
    "batch", "worker", "kube-gpu", "k8s-gpu", "ray-worker", "slurm-gpu", "vision", "nlp",
)
_CPU_HOST_PREFIXES = (
    "srv-app", "prod-web", "api-node", "edge-gw", "ops-box", "build-srv", "bastion",
    "app", "web", "api", "db", "pg", "mysql", "redis", "cache", "mq", "kafka", "es",
    "log", "mon", "metrics", "grafana", "ci", "runner", "build", "jenkins", "git", "repo",
    "nfs", "files", "backup", "bkp", "proxy", "lb", "haproxy", "nginx", "vpn", "jump",
    "jumphost", "util", "mgmt", "admin", "svc", "worker", "k8s-node", "kube", "docker",
    "vm", "host", "srv", "linux", "deb", "stage", "dev", "test",
)
_REGIONS = (
    "us", "eu", "east", "west", "prod", "stg", "lab", "dc1", "dc2", "dc3", "use1", "use2",
    "usw2", "euw1", "euc1", "apse1", "apne1", "sjc", "iad", "ord", "dfw", "lax", "sea",
    "ams", "fra", "lhr", "cdg", "sin", "nrt", "syd", "yyz", "gru", "dub", "mad", "waw",
    "phx", "atl", "den", "bos", "ewr", "prd", "dev", "qa", "uat", "r1", "r2", "az1",
    "az2", "pod1", "pod2", "rack4", "row2", "hq", "colo",
)
_ADMIN_USERS_GPU = (
    "mlops", "gpuops", "aiadmin", "research", "cudaops", "sysml", "trainer", "mleng",
    "aiops", "dlops", "hpcadmin", "hpcops", "labadmin", "mlinfra", "modelops", "llmops",
    "datasci", "dsadmin", "svc-ml", "mluser", "airesearch", "gpuadmin", "clusterops",
    "slurmadm", "mladm", "deeplearn", "ai-svc", "mlplatform", "inference", "rsch",
    "jchen", "akumar", "mrodriguez", "spatel", "dkim", "lnguyen", "ewang", "tmueller",
    "ozhang", "rsingh", "ubuntu",
)
_ADMIN_USERS_CPU = (
    "sysadmin", "opsadm", "deploy", "infra", "srvops", "devops", "adminops", "ops",
    "admin", "svcadmin", "webadmin", "appadmin", "sre", "oncall", "platform", "release",
    "ansible", "automation", "provision", "maint", "netops", "itadmin", "linuxadm",
    "unixadm", "sysop", "support", "deployer", "appuser", "operator1", "svc-deploy",
    "jsmith", "mjones", "abrown", "kgarcia", "pmiller", "dlee", "cmartin", "rwhite",
    "debian", "admin1",
)
_DOMAINS = (
    "internal.local", "corp.internal", "compute.internal", "lan.internal", "dc.local",
    "infra.local", "prod.internal", "int.corp", "corp.local", "ad.corp", "hpc.internal",
    "cluster.local", "research.internal", "lab.internal", "mgmt.internal", "svc.internal",
    "priv.internal", "home.arpa", "localdomain", "core.internal", "datacenter.local",
    "colo.internal", "net.internal", "ops.internal", "infra.internal", "srv.internal",
    "private.local", "rack.internal", "site.internal", "office.lan", "us.corp.internal",
    "eu.corp.internal", "ml.internal", "ai.internal", "gpu.internal", "prod.local",
    "int.lan", "dc1.internal", "dmz.internal", "backend.internal",
)
# Hostname layouts; most end in digits like real fleet naming schemes.
_HOST_LAYOUTS = (
    "{prefix}-{region}-{num:02d}",
    "{prefix}-{region}-{num:02d}",
    "{prefix}-{num:02d}",
    "{prefix}{num:02d}",
    "{region}-{prefix}-{num:02d}",
    "{region}-{prefix}{num:03d}",
    "{prefix}-{region}{num}",
    "{prefix}{num:03d}-{region}",
)
_OUI_PREFIXES = ("b8:ce:f6", "0c:42:a1", "3c:fd:fe", "a4:bf:01", "f4:52:14")
_PCI_BUS_SLOTS = ("1b", "2a", "43", "52", "61", "89", "9d", "b4", "c3", "d1", "df", "e6",
                  "ec", "f2", "f7", "fb")
assert len(set(_PCI_BUS_SLOTS)) >= MAX_GPUS


def _llama_cfg(hidden: int, inter: int, layers: int, heads: int, kv: int, eos: Any = 128009,
               max_pos: int = 131072) -> dict[str, Any]:
    return {
        "architectures": ["LlamaForCausalLM"], "model_type": "llama", "hidden_act": "silu",
        "hidden_size": hidden, "intermediate_size": inter, "num_hidden_layers": layers,
        "num_attention_heads": heads, "num_key_value_heads": kv, "vocab_size": 128256,
        "max_position_embeddings": max_pos, "rope_theta": 500000.0, "rms_norm_eps": 1e-05,
        "bos_token_id": 128000, "eos_token_id": eos, "torch_dtype": "bfloat16",
        "tie_word_embeddings": False, "transformers_version": "4.43.0.dev0",
    }


def _qwen_cfg(hidden: int, inter: int, layers: int, heads: int, kv: int, max_pos: int = 32768,
              bos: int = 151643, eos: int = 151645) -> dict[str, Any]:
    return {
        "architectures": ["Qwen2ForCausalLM"], "model_type": "qwen2", "hidden_act": "silu",
        "hidden_size": hidden, "intermediate_size": inter, "num_hidden_layers": layers,
        "num_attention_heads": heads, "num_key_value_heads": kv, "vocab_size": 152064,
        "max_position_embeddings": max_pos, "rope_theta": 1000000.0, "rms_norm_eps": 1e-06,
        "sliding_window": 131072, "use_sliding_window": False, "bos_token_id": bos,
        "eos_token_id": eos, "torch_dtype": "bfloat16", "tie_word_embeddings": False,
        "transformers_version": "4.43.1",
    }


def _mistral_cfg(hidden: int, inter: int, layers: int, heads: int, kv: int, vocab: int,
                 max_pos: int, rope: float = 1000000.0) -> dict[str, Any]:
    return {
        "architectures": ["MistralForCausalLM"], "model_type": "mistral", "hidden_act": "silu",
        "hidden_size": hidden, "intermediate_size": inter, "num_hidden_layers": layers,
        "num_attention_heads": heads, "num_key_value_heads": kv, "vocab_size": vocab,
        "max_position_embeddings": max_pos, "rope_theta": rope, "rms_norm_eps": 1e-05,
        "bos_token_id": 1, "eos_token_id": 2, "head_dim": 128, "torch_dtype": "bfloat16",
        "tie_word_embeddings": False, "transformers_version": "4.42.3",
    }


def _gemma2_cfg(hidden: int, inter: int, layers: int, heads: int, kv: int) -> dict[str, Any]:
    return {
        "architectures": ["Gemma2ForCausalLM"], "model_type": "gemma2",
        "hidden_activation": "gelu_pytorch_tanh", "hidden_size": hidden,
        "intermediate_size": inter, "num_hidden_layers": layers, "num_attention_heads": heads,
        "num_key_value_heads": kv, "head_dim": 128, "vocab_size": 256000,
        "max_position_embeddings": 8192, "sliding_window": 4096, "bos_token_id": 2,
        "eos_token_id": [1, 107], "torch_dtype": "bfloat16", "transformers_version": "4.42.4",
    }


_AWQ = {"bits": 4, "group_size": 128, "modules_to_not_convert": None, "quant_method": "awq",
        "version": "gemm", "zero_point": True}

_L70 = _llama_cfg(8192, 28672, 80, 64, 8, eos=[128001, 128008, 128009])
_Q32 = _qwen_cfg(5120, 27648, 64, 40, 8)

# Public HuggingFace models with real config.json shapes: (params in B, bytes/param, config).
MODEL_CATALOG: dict[str, dict[str, Any]] = {
    "meta-llama/Llama-3.1-70B-Instruct": {"params_b": 70.6, "bytes_per_param": 2, "config": _L70},
    "meta-llama/Llama-3.3-70B-Instruct": {"params_b": 70.6, "bytes_per_param": 2, "config": _L70},
    "nvidia/Llama-3.1-Nemotron-70B-Instruct-HF": {"params_b": 70.6, "bytes_per_param": 2,
                                                  "config": _L70},
    "deepseek-ai/DeepSeek-R1-Distill-Llama-70B": {
        "params_b": 70.6, "bytes_per_param": 2,
        "config": _llama_cfg(8192, 28672, 80, 64, 8, eos=128001)},
    "Qwen/Qwen2.5-72B-Instruct": {"params_b": 72.7, "bytes_per_param": 2,
                                  "config": _qwen_cfg(8192, 29568, 80, 64, 8)},
    "mistralai/Mistral-Large-Instruct-2407": {
        "params_b": 122.6, "bytes_per_param": 2,
        "config": _mistral_cfg(12288, 28672, 88, 96, 8, 32768, 131072)},
    "mistralai/Mixtral-8x22B-Instruct-v0.1": {
        "params_b": 140.6, "bytes_per_param": 2,
        "config": {**_mistral_cfg(6144, 16384, 56, 48, 8, 32768, 65536),
                   "architectures": ["MixtralForCausalLM"], "model_type": "mixtral",
                   "num_local_experts": 8, "num_experts_per_tok": 2}},
    "Qwen/Qwen2.5-Coder-32B-Instruct": {"params_b": 32.8, "bytes_per_param": 2, "config": _Q32},
    "Qwen/QwQ-32B": {"params_b": 32.8, "bytes_per_param": 2,
                     "config": {**_Q32, "max_position_embeddings": 40960}},
    "deepseek-ai/DeepSeek-R1-Distill-Qwen-32B": {
        "params_b": 32.8, "bytes_per_param": 2,
        "config": _qwen_cfg(5120, 27648, 64, 40, 8, 131072, 151646, 151643)},
    "google/gemma-2-27b-it": {"params_b": 27.2, "bytes_per_param": 2,
                              "config": _gemma2_cfg(4608, 36864, 46, 32, 16)},
    "mistralai/Mistral-Small-24B-Instruct-2501": {
        "params_b": 23.6, "bytes_per_param": 2,
        "config": _mistral_cfg(5120, 32768, 40, 32, 8, 131072, 32768, 100000000.0)},
    "Qwen/Qwen2.5-14B-Instruct": {"params_b": 14.8, "bytes_per_param": 2,
                                  "config": _qwen_cfg(5120, 13824, 48, 40, 8)},
    "deepseek-ai/DeepSeek-R1-Distill-Qwen-14B": {
        "params_b": 14.8, "bytes_per_param": 2,
        "config": _qwen_cfg(5120, 13824, 48, 40, 8, 131072, 151646, 151643)},
    "microsoft/phi-4": {
        "params_b": 14.7, "bytes_per_param": 2,
        "config": {"architectures": ["Phi3ForCausalLM"], "model_type": "phi3",
                   "hidden_size": 5120, "intermediate_size": 17920, "num_hidden_layers": 40,
                   "num_attention_heads": 40, "num_key_value_heads": 10, "vocab_size": 100352,
                   "max_position_embeddings": 16384, "bos_token_id": 100257,
                   "eos_token_id": 100265, "torch_dtype": "bfloat16"}},
    "google/gemma-2-9b-it": {"params_b": 9.2, "bytes_per_param": 2,
                             "config": _gemma2_cfg(3584, 14336, 42, 16, 8)},
    "meta-llama/Llama-3.1-8B-Instruct": {
        "params_b": 8.0, "bytes_per_param": 2,
        "config": _llama_cfg(4096, 14336, 32, 32, 8, eos=[128001, 128008, 128009])},
    "mistralai/Mistral-7B-Instruct-v0.3": {
        "params_b": 7.2, "bytes_per_param": 2,
        "config": {k: v for k, v in _mistral_cfg(4096, 14336, 32, 32, 8, 32768, 32768).items()
                   if k != "head_dim"}},
    "Qwen/Qwen2.5-Coder-7B-Instruct": {"params_b": 7.6, "bytes_per_param": 2,
                                       "config": _qwen_cfg(3584, 18944, 28, 28, 4)},
    "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ": {
        "params_b": 32.8, "bytes_per_param": 0.6,
        "config": {**_Q32, "torch_dtype": "float16", "quantization_config": _AWQ}},
    "Qwen/Qwen2.5-32B-Instruct-AWQ": {
        "params_b": 32.8, "bytes_per_param": 0.6,
        "config": {**_Q32, "torch_dtype": "float16", "quantization_config": _AWQ}},
}

# Per-preset pools: plausible serving choices for that hardware class.
_PRESET_MODEL_POOLS: dict[str, tuple[str, ...]] = {
    "dgx-h100-8x": (
        "meta-llama/Llama-3.1-70B-Instruct", "meta-llama/Llama-3.3-70B-Instruct",
        "Qwen/Qwen2.5-72B-Instruct", "mistralai/Mistral-Large-Instruct-2407",
        "deepseek-ai/DeepSeek-R1-Distill-Llama-70B", "mistralai/Mixtral-8x22B-Instruct-v0.1",
        "nvidia/Llama-3.1-Nemotron-70B-Instruct-HF", "Qwen/Qwen2.5-Coder-32B-Instruct",
        "Qwen/QwQ-32B", "deepseek-ai/DeepSeek-R1-Distill-Qwen-32B",
    ),
    "gpu-infer-a100-4x": (
        "meta-llama/Llama-3.1-70B-Instruct", "meta-llama/Llama-3.3-70B-Instruct",
        "Qwen/Qwen2.5-72B-Instruct", "deepseek-ai/DeepSeek-R1-Distill-Llama-70B",
        "nvidia/Llama-3.1-Nemotron-70B-Instruct-HF", "Qwen/Qwen2.5-Coder-32B-Instruct",
        "Qwen/QwQ-32B", "deepseek-ai/DeepSeek-R1-Distill-Qwen-32B", "google/gemma-2-27b-it",
        "mistralai/Mistral-Small-24B-Instruct-2501",
    ),
    "workstation-rtx4090": (
        "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ", "Qwen/Qwen2.5-32B-Instruct-AWQ",
        "deepseek-ai/DeepSeek-R1-Distill-Qwen-14B", "Qwen/Qwen2.5-14B-Instruct",
        "microsoft/phi-4", "google/gemma-2-9b-it", "meta-llama/Llama-3.1-8B-Instruct",
        "mistralai/Mistral-7B-Instruct-v0.3", "Qwen/Qwen2.5-Coder-7B-Instruct",
    ),
}

# Public Ollama library tags with approximate VRAM need (GB).
_OLLAMA_TAGS: tuple[tuple[str, int], ...] = (
    ("llama3.1:8b", 6), ("llama3.2:3b", 3), ("qwen2.5:14b", 10), ("qwen2.5-coder:7b", 6),
    ("qwen2.5-coder:32b", 22), ("deepseek-r1:14b", 10), ("deepseek-r1:32b", 22),
    ("deepseek-r1:8b", 6), ("gemma2:9b", 7), ("gemma2:27b", 18), ("mistral:7b", 5),
    ("mistral-small:24b", 16), ("phi4:14b", 10), ("llama3.3:70b", 44), ("qwq:32b", 22),
    ("codellama:13b", 9), ("llava:13b", 9), ("mixtral:8x7b", 28),
)

_INTERNAL_TEAMS = ("support", "sec", "legal", "fin", "sales", "docs", "code", "ops", "hr", "rag",
                   "search", "kb", "triage", "soc", "eng", "cs", "risk", "claims", "contracts")
_INTERNAL_TASKS = ("sft", "lora", "dpo", "ft", "rag", "chat", "assist", "qa", "summ", "classify")


def model_meta(model_id: str) -> dict[str, Any]:
    """Catalog entry for model_id, or a generic llama-70B-shaped entry for custom ids."""
    if model_id in MODEL_CATALOG:
        return MODEL_CATALOG[model_id]
    low = model_id.lower()
    for size, params in (("405b", 405.0), ("72b", 72.7), ("70b", 70.6), ("32b", 32.8),
                         ("14b", 14.8), ("8b", 8.0), ("7b", 7.2)):
        if size in low:
            base = MODEL_CATALOG["meta-llama/Llama-3.1-8B-Instruct" if params < 10
                                 else "meta-llama/Llama-3.1-70B-Instruct"]
            return {**base, "params_b": params}
    return MODEL_CATALOG["meta-llama/Llama-3.1-70B-Instruct"]


def model_pool(preset: str, total_vram_gb: float) -> tuple[str, ...]:
    """Seed-selectable public models for a preset; custom presets filter by VRAM fit."""
    if preset in _PRESET_MODEL_POOLS:
        return _PRESET_MODEL_POOLS[preset]
    fits = tuple(
        mid for mid, m in MODEL_CATALOG.items()
        if m["params_b"] * m["bytes_per_param"] * 1.2 <= max(total_vram_gb, 0.0)
    )
    return fits or ("meta-llama/Llama-3.1-8B-Instruct", "Qwen/Qwen2.5-Coder-7B-Instruct",
                    "mistralai/Mistral-7B-Instruct-v0.3", "google/gemma-2-9b-it")


def model_slug(model_id: str) -> str:
    """Short docker/systemd-friendly slug: Llama-3.1-70B-Instruct -> llama31-70b."""
    base = model_id.rstrip("/").split("/")[-1].lower().replace(".", "")
    drop = {"instruct", "it", "hf", "awq", "chat", "distill"}
    tokens = [
        t for t in base.split("-")
        if t and t not in drop and not (t.isdigit() and len(t) == 4) and not re.fullmatch(r"v\d+", t)
    ]
    slug = ""
    for tok in tokens:
        cand = f"{slug}-{tok}" if slug else tok
        if len(cand) > 24:
            break
        slug = cand
    slug = "".join(c if c.isalnum() or c == "-" else "-" for c in slug)
    return slug.strip("-") or "model"


def internal_model_slug(rng: random.Random, primary: str) -> str:
    """A realistic in-house finetune name derived from the primary model."""
    team = rng.choice(_INTERNAL_TEAMS)
    task = rng.choice(_INTERNAL_TASKS)
    ver = rng.choice((f"v{rng.randint(1, 6)}", f"v{rng.randint(1, 3)}.{rng.randint(0, 9)}",
                      f"{rng.randint(2024, 2025)}{rng.randint(1, 12):02d}"))
    return f"{team}-{model_slug(primary)}-{task}-{ver}"


# Recency weights for the current builds, oldest first: most of a real fleet
# sits on the newest build or one behind, with a tail that patches less often.
_BUILD_WEIGHTS = (1, 1, 2, 3, 5, 8)


def ssh_version_for(os_profile: str, banner: str) -> str:
    """The ``ssh -V`` line that goes with ``banner`` on ``os_profile``."""
    os_meta = OS_PROFILES[os_profile]
    for b, v in (*SSH_BUILDS.get(os_profile, ()), *os_meta["legacy_ssh_banners"]):
        if b == banner:
            return v
    builds = SSH_BUILDS.get(os_profile)
    # A host on an older OpenSSH build still runs the current libssl.
    openssl = builds[-1][1].split(", ", 1)[1] if builds else os_meta["openssl"]
    return f"{banner.removeprefix('SSH-2.0-')}, {openssl}"


def _ssh_build(spec: Any, seed: str, os_meta: dict[str, Any], legacy_pick: tuple[str, str]) -> tuple[str, str]:
    if spec.ssh_banner != "auto":
        return spec.ssh_banner, ssh_version_for(spec.os_profile, spec.ssh_banner)
    builds = SSH_BUILDS.get(spec.os_profile)
    if not builds:
        return legacy_pick
    weights = _BUILD_WEIGHTS[-len(builds):] if len(builds) <= len(_BUILD_WEIGHTS) else None
    return _rng_for(seed, "ssh-build").choices(builds, weights=weights)[0]


# The kernel truncates UTS_VERSION (uname -v) to 64 bytes; long HWE strings
# really do end mid-year on a live host.
_UTS_LEN = 64


def kernel_known(os_profile: str, release: str) -> bool:
    legacy = OS_PROFILES[os_profile]["legacy_kernel_versions"]
    return release in KERNEL_BUILDS.get(os_profile, {}) or any(r == release for r, _ in legacy)


def _kernel_build(spec: Any, seed: str, legacy: tuple[str, str], booted: int) -> tuple[str, str, str, str]:
    """(uname -r, uname -v, builder, compiler) for the persona. Builder and
    compiler are empty for the frozen legacy kernels, whose /proc/version line
    the decoys still synthesise."""
    table = KERNEL_BUILDS.get(spec.os_profile, {})
    legacy_list = OS_PROFILES[spec.os_profile]["legacy_kernel_versions"]
    if spec.kernel != "auto":
        if spec.kernel in table:
            uts, builder, compiler, _ = table[spec.kernel]
            return spec.kernel, uts[:_UTS_LEN], builder, compiler
        for release, uts in legacy_list:
            if release == spec.kernel:
                return release, uts[:_UTS_LEN], "", ""
        raise ValueError(f"kernel {spec.kernel!r} is not a known {spec.os_profile} build")
    current = KERNEL_CURRENT.get(spec.os_profile)
    if not current:
        return legacy[0], legacy[1][:_UTS_LEN], "", ""
    # A host runs a kernel that existed when it last booted.
    ready = [r for r in current if table[r][3] < booted - 86400]
    if not ready:
        older = sorted((e[3], r) for r, e in table.items() if e[3] < booted - 86400)
        ready = [older[-1][1]] if older else [current[0]]
    weights = _BUILD_WEIGHTS[-len(ready):] if len(ready) <= len(_BUILD_WEIGHTS) else None
    release = _rng_for(seed, "kernel-build").choices(ready, weights=weights)[0]
    uts, builder, compiler, _ = table[release]
    return release, uts[:_UTS_LEN], builder, compiler


def generate_seed() -> str:
    """Return a fresh 128-bit hex seed."""
    return secrets.token_hex(16)


def _rng_for(seed: str, domain: str) -> random.Random:
    digest = hashlib.sha256(f"veneer:{seed}:{domain}".encode()).digest()
    return random.Random(int.from_bytes(digest, "big"))


def rng_for(seed: str, domain: str) -> random.Random:
    """Deterministic per-seed RNG for one named domain (public alias)."""
    return _rng_for(seed, domain)


def home_dir(user: str) -> str:
    """Absolute home directory of an account (root lives in /root, never /home/root)."""
    return "/root" if user == "root" else f"/home/{user}"


def _rand_hex(rng: random.Random, length: int) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(length))


def _rand_alnum(rng: random.Random, length: int, upper_only: bool = False) -> str:
    alphabet = (string.ascii_uppercase + string.digits) if upper_only else (string.ascii_letters + string.digits)
    return "".join(rng.choice(alphabet) for _ in range(length))


def _uuid4_like(rng: random.Random) -> str:
    h = _rand_hex(rng, 32)
    return f"{h[0:8]}-{h[8:12]}-4{h[13:16]}-{rng.choice('89ab')}{h[17:20]}-{h[20:32]}"


def _resolve_models(
    spec: PersonaSpec, seed: str, has_gpu: bool, admin_user: str
) -> dict[str, Any]:
    """Resolve vLLM model identity: ``auto`` fields come from seed-picked public
    HuggingFace models that fit the persona's VRAM; explicit values are kept verbatim."""
    rng = _rng_for(seed, "models")
    vllm = spec.services.vllm
    gpu = spec.hardware.gpu
    gpu_count = gpu.count if has_gpu else 0
    total_vram_gb = (gpu.memory_mib * gpu_count) / 1024 if has_gpu else 0.0

    if vllm.primary_model == "auto":
        primary = rng.choice(model_pool(spec.preset, total_vram_gb))
    else:
        primary = vllm.primary_model
    meta = model_meta(primary)

    if vllm.secondary_model == "auto":
        secondary = ""
    elif vllm.secondary_model == "auto-internal":
        secondary = internal_model_slug(rng, primary)
    else:
        secondary = vllm.secondary_model

    if vllm.model_path == "auto":
        if spec.hardware.raid_tb > 0:
            roots = ("/raid/models", "/raid/models", "/raid/hf", "/raid/llm/weights", "/raid/checkpoints/base")
        else:
            roots = ("/opt/models", "/data/models", "/srv/models", f"{home_dir(admin_user)}/models", "/models")
        model_path = f"{rng.choice(roots)}/{primary.rstrip('/').split('/')[-1]}"
    else:
        model_path = vllm.model_path

    # Tensor parallelism: largest power of two <= GPU count that holds the weights.
    tp = 1
    if gpu_count > 1:
        need_gb = meta["params_b"] * meta["bytes_per_param"] * 1.25
        per_gpu = gpu.memory_mib / 1024
        while tp * 2 <= gpu_count and tp * per_gpu < need_gb:
            tp *= 2
        if tp * 2 <= gpu_count and rng.random() < 0.35:
            tp *= 2
    max_pos = int(meta["config"].get("max_position_embeddings", 32768))
    max_len = rng.choice([v for v in (max_pos, 32768, 16384, 8192) if v <= max_pos] or [max_pos])

    slug = model_slug(primary)
    if vllm.container_name == "auto":
        layout = rng.choice(
            ("vllm-{slug}", "vllm-{slug}", "{slug}-vllm", "vllm-openai", "vllm-{slug}-tp{tp}",
             "inference-{slug}", "llm-serving", "vllm", "{slug}-api", "vllm-server")
        )
        container = layout.format(slug=slug, tp=tp)[:48].strip("-")
    else:
        container = vllm.container_name

    served = [primary] + ([secondary] if secondary else [])
    return {
        "primary_model": primary,
        "secondary_model": secondary,
        "model_path": model_path,
        "container_name": container,
        "served_models": served,
        "tensor_parallel_size": tp,
        "max_model_len": max_len,
        "gpu_memory_utilization": rng.choice((0.85, 0.88, 0.9, 0.9, 0.92, 0.95)),
        "model_created": 0,  # filled from fs_ctime by resolve_profile
    }


def _ollama_models(seed: str, has_gpu: bool, spec: PersonaSpec) -> list[str]:
    """2-4 seed-picked public Ollama tags that fit the persona's VRAM."""
    rng = _rng_for(seed, "ollama")
    vram = (spec.hardware.gpu.memory_mib * spec.hardware.gpu.count / 1024) if has_gpu else 0
    pool = [tag for tag, need in _OLLAMA_TAGS if need <= max(vram, 8)]
    picks = rng.sample(pool, k=min(len(pool), rng.randint(2, 4)))
    if rng.random() < 0.5:
        picks.append("nomic-embed-text:latest")
    return picks


def resolve_profile(spec: PersonaSpec, now: datetime | float | None = None) -> dict[str, Any]:
    """Compile a PersonaSpec into a fully resolved, zero-static-tell profile dict.

    ``now`` pins the wall clock (``datetime`` or epoch seconds) so time-derived
    fields such as ``fs_ctime`` and ``model_created`` are fully deterministic.
    """
    seed = normalize_seed(spec.seed)
    if seed == "auto":
        seed = generate_seed()
    rng_id = _rng_for(seed, "identity")
    rng_hw = _rng_for(seed, "hardware")
    rng_os = _rng_for(seed, "os")
    rng_can = _rng_for(seed, "canaries")

    has_gpu = spec.hardware.gpu.enabled and spec.hardware.gpu.count > 0

    # Identity
    if spec.identity.hostname == "auto":
        prefix = rng_id.choice(_GPU_HOST_PREFIXES if has_gpu else _CPU_HOST_PREFIXES)
        region = rng_id.choice(_REGIONS)
        num = rng_id.randint(1, 48)
        hostname = rng_id.choice(_HOST_LAYOUTS).format(prefix=prefix, region=region, num=num)
    else:
        hostname = spec.identity.hostname

    domain = rng_id.choice(_DOMAINS) if spec.identity.domain == "auto" else spec.identity.domain

    if spec.identity.admin_user == "auto":
        admin_user = rng_id.choice(_ADMIN_USERS_GPU if has_gpu else _ADMIN_USERS_CPU)
    else:
        admin_user = spec.identity.admin_user

    if spec.identity.subnet_prefix == "auto":
        if rng_id.random() < 0.7:
            subnet_prefix = f"10.{rng_id.randint(16, 239)}"
        else:
            subnet_prefix = f"172.{rng_id.randint(16, 31)}"
    else:
        subnet_prefix = spec.identity.subnet_prefix

    internal_ip = (
        f"{subnet_prefix}.{rng_id.randint(1, 14)}.{rng_id.randint(11, 240)}"
        if spec.identity.internal_ip == "auto"
        else spec.identity.internal_ip
    )
    bastion_ip = (
        f"{subnet_prefix}.0.{rng_id.randint(10, 60)}"
        if spec.identity.bastion_ip == "auto"
        else spec.identity.bastion_ip
    )
    bastion_ip2 = (
        f"{subnet_prefix}.0.{rng_id.randint(61, 120)}"
        if spec.identity.bastion_ip2 == "auto"
        else spec.identity.bastion_ip2
    )

    # OS & SSH
    os_meta = OS_PROFILES[spec.os_profile]
    # The os stream used to pick the kernel and banner here from frozen legacy
    # lists. Keep consuming exactly those draws so every later os-stream value
    # (uptime, filesystem age) stays the same for personas built before both
    # moved to the refreshed tables in os_versions.
    legacy_kernel = rng_os.choice(os_meta["legacy_kernel_versions"])
    legacy_pick = rng_os.choice(os_meta["legacy_ssh_banners"])
    ssh_banner, ssh_version = _ssh_build(spec, seed, os_meta, legacy_pick)

    # Realistic jittered uptime (11 to 97 days) & filesystem ctime (90-420 days ago)
    boot_offset = rng_os.randint(11 * 86400, 97 * 86400)
    if now is None:
        now_ts = int(time.time())
    elif isinstance(now, datetime):
        now_ts = int(now.timestamp())
    else:
        now_ts = int(now)
    fs_ctime = now_ts - rng_os.randint(90 * 86400, 420 * 86400)
    kernel_version, kernel_build_string, kernel_builder, kernel_compiler = _kernel_build(
        spec, seed, legacy_kernel, now_ts - boot_offset
    )

    # Hardware: MACs, GPUs, serials
    oui = rng_hw.choice(_OUI_PREFIXES)
    primary_mac = f"{oui}:{_rand_hex(rng_hw, 2)}:{_rand_hex(rng_hw, 2)}:{_rand_hex(rng_hw, 2)}"
    chassis_serial = f"SN{rng_hw.randint(10000000, 99999999)}{_rand_alnum(rng_hw, 4, upper_only=True)}"
    machine_id = _rand_hex(rng_hw, 32)

    gpus: list[dict[str, Any]] = []
    if has_gpu:
        # validate() caps the count at MAX_GPUS; strict zip refuses to reuse a bus.
        count = spec.hardware.gpu.count
        for idx, bus in zip(range(count), _PCI_BUS_SLOTS[:count], strict=True):
            gpus.append(
                {
                    "index": idx,
                    "pci_bus": f"0000:{bus}:00.0",
                    "uuid": f"GPU-{_uuid4_like(rng_hw)}",
                    "serial": f"165{rng_hw.randint(1000000000, 9999999999)}",
                    "minor": idx,
                    "model": spec.hardware.gpu.model,
                    "memory_mib": spec.hardware.gpu.memory_mib,
                    "tdp_watts": spec.hardware.gpu.tdp_watts,
                }
            )

    # Model identity, model path & container name (auto -> seed, explicit -> verbatim)
    models = _resolve_models(spec, seed, has_gpu, admin_user)
    models["model_created"] = fs_ctime + _rng_for(seed, "model-created").randint(20, 70) * 86400

    # Unique per-deployment canaries (NEVER shared across public deployments)
    canaries: dict[str, Any] = {
        "aws_access_key": "AKIA" + _rand_alnum(rng_can, 16, upper_only=True),
        "aws_secret_key": _rand_alnum(rng_can, 40),
        "hf_token": "hf_" + _rand_alnum(rng_can, 34),
        "wandb_key": _rand_hex(rng_can, 40),
        "vllm_api_key": f"sk-{hostname[:8]}-{_rand_hex(rng_can, 32)}",
    }
    if spec.canary_domain:
        sensor_tag = _rand_hex(rng_can, 8)
        cdom = spec.canary_domain
        canaries["canary_domain"] = cdom
        canaries["sensor_tag"] = sensor_tag
        canaries["callback_hosts"] = {
            "api": f"gw-{sensor_tag}.{cdom}",
            "hf": f"hf-{sensor_tag}.{cdom}",
            "artifacts": f"artifacts-{sensor_tag}.{cdom}",
            "registry": f"registry-{sensor_tag}.{cdom}",
            "k8s": f"k8s-{sensor_tag}.{cdom}",
        }

    return {
        "schema_version": 1,
        "preset": spec.preset,
        "seed": seed,
        "identity": {
            "hostname": hostname,
            "domain": domain,
            "fqdn": f"{hostname}.{domain}",
            "admin_user": admin_user,
            "subnet_prefix": subnet_prefix,
            "internal_ip": internal_ip,
            "bastion_ip": bastion_ip,
            "bastion_ip2": bastion_ip2,
            "timezone": spec.identity.timezone,
            "machine_id": machine_id,
            "primary_mac": primary_mac,
        },
        "os": {
            "profile": spec.os_profile,
            "pretty_name": os_meta["pretty_name"],
            "name": os_meta["name"],
            "version_id": os_meta["version_id"],
            "version_codename": os_meta["version_codename"],
            "id": os_meta["id"],
            "id_like": os_meta["id_like"],
            "kernel_name": os_meta["kernel_name"],
            "kernel_version": kernel_version,
            "kernel_build_string": kernel_build_string,
            "kernel_builder": kernel_builder,
            "kernel_compiler": kernel_compiler,
            "ssh_banner": ssh_banner,
            "ssh_version": ssh_version,
            "ssh_ciphers": os_meta["ssh_ciphers"],
            "ssh_macs": os_meta["ssh_macs"],
            "boot_offset": boot_offset,
            "fs_ctime": fs_ctime,
        },
        "hardware": {
            "platform_name": spec.hardware.platform_name,
            "manufacturer": spec.hardware.manufacturer,
            "chassis_serial": chassis_serial,
            "ram_gb": spec.hardware.ram_gb,
            "disk_gb": spec.hardware.disk_gb,
            "raid_tb": spec.hardware.raid_tb,
            "cpu": {
                "model": spec.hardware.cpu.model,
                "vendor": spec.hardware.cpu.vendor,
                "sockets": spec.hardware.cpu.sockets,
                "cores_per_socket": spec.hardware.cpu.cores_per_socket,
                "threads_per_core": spec.hardware.cpu.threads_per_core,
                "total_vcpus": spec.hardware.total_vcpus,
                "mhz": spec.hardware.cpu.mhz,
            },
            "gpu": {
                "enabled": has_gpu,
                "model": spec.hardware.gpu.model if has_gpu else "",
                "short_name": spec.hardware.gpu.short_name if has_gpu else "",
                "count": len(gpus),
                "memory_mib": spec.hardware.gpu.memory_mib if has_gpu else 0,
                "driver_version": spec.hardware.gpu.driver_version if has_gpu else "",
                "cuda_version": spec.hardware.gpu.cuda_version if has_gpu else "",
                "devices": gpus,
            },
        },
        "services": {
            "ssh": {
                "enabled": spec.services.ssh.enabled,
                "listen_port": spec.services.ssh.listen_port,
                "public_port": spec.services.ssh.public_port,
                "sftp_enabled": spec.services.ssh.sftp_enabled,
                "auth_mode": spec.services.ssh.auth_mode,
                "auth_min_failures": spec.services.ssh.auth_min_failures,
                "auth_max_failures": spec.services.ssh.auth_max_failures,
                "auth_cache_size": spec.services.ssh.auth_cache_size,
                "share_instance_scope": spec.services.ssh.share_instance_scope,
                "download_limit_mb": spec.services.ssh.download_limit_mb,
            },
            "vllm": {
                "enabled": spec.services.vllm.enabled,
                "port": spec.services.vllm.port,
                **models,
            },
            "docker": {"enabled": spec.services.docker.enabled, "port": spec.services.docker.port},
            "ray": {"enabled": spec.services.ray.enabled, "port": spec.services.ray.port},
            "jupyter": {"enabled": spec.services.jupyter.enabled, "port": spec.services.jupyter.port},
            "dcgm": {"enabled": spec.services.dcgm.enabled, "port": spec.services.dcgm.port},
            "ollama": {"enabled": spec.services.ollama.enabled, "port": spec.services.ollama.port,
                       "models": _ollama_models(seed, has_gpu, spec)},
            "mcp": {"enabled": spec.services.mcp.enabled, "port": spec.services.mcp.port},
            "beacon_ports": spec.services.enabled_beacon_ports(),
            "elf_emulation": spec.services.elf_emulation,
        },
        "canaries": canaries,
    }
