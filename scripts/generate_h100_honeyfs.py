#!/usr/bin/env python3
"""Generate repetitive hardware files under honeyfs/ for the 8x NVIDIA H100 profile.

Generates:
- honeyfs/proc/cpuinfo (224 logical CPUs: 2x Intel Xeon Platinum 8480+, 56C/112T per socket)
- honeyfs/proc/driver/nvidia/gpus/<pci_bus>/information (8x NVIDIA H100 80GB HBM3 SXM5)
- honeyfs/raid/models/Llama-3.1-70B-Instruct/config.json
- honeyfs/home/ubuntu/README.txt
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HONEYFS = ROOT / "honeyfs"

CPU_FLAGS = (
    "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 "
    "clflush dts acpi mmx fxsr sse sse2 ss ht tm pbe syscall nx pdpe1gb rdtscp "
    "lm constant_tsc art arch_perfmon pebs bts rep_good nopl xtopology nonstop_tsc "
    "cpuid aperfmperf tsc_known_freq pni pclmulqdq dtes64 monitor ds_cpl vmx smx "
    "est tm2 ssse3 sdbg fma cx16 xtpr pdcm pcid dca sse4_1 sse4_2 x2apic movbe "
    "popcnt tsc_deadline_timer aes xsave avx f16c rdrand lahf_lm abm 3dnowprefetch "
    "cpuid_fault epb cat_l3 cat_l2 cdp_l3 invpcid_single intel_ppin cdp_l2 ssbd "
    "mba ibrs ibpb stibp ibrs_enhanced tpr_shadow vnmi flexpriority ept vpid "
    "ept_ad fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid cqm rdt_a "
    "avx512f avx512dq rdseed adx smap avx512ifma clflushopt clwb intel_pt "
    "avx512cd sha_ni avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves cqm_llc "
    "cqm_occup_llc cqm_mbm_total cqm_mbm_local split_lock_detect avx_vnni "
    "avx512_bf16 wbnoinvd dtherm ida arat pln pts hwp hwp_act_window hwp_epp "
    "hwp_pkg_req avx512vbmi umip pku ospke waitpkg avx512_vbmi2 gfni vaes "
    "vpclmulqdq avx512_vnni avx512_bitalg tme avx512_vpopcntdq la57 rdpid "
    "bus_lock_detect cldemote movdiri movdir64b enqcmd fsrm md_clear serialize "
    "tsxldtrk pconfig arch_lbr amx_bf16 avx512_fp16 amx_tile amx_int8 flush_l1d "
    "arch_capabilities"
)

GPUS = [
    ("0000:1b:00.0", "GPU-8c4a19e2-7b11-4d0e-9a52-1f08d3c940a0", 214, 0),
    ("0000:43:00.0", "GPU-3e71b408-19c4-4a83-b120-6c4d9e8211b1", 215, 1),
    ("0000:52:00.0", "GPU-9f02d841-6a23-4f19-83e4-2b7a5c1902c2", 216, 2),
    ("0000:61:00.0", "GPU-5a18c734-8d05-4e62-a791-4d8e0b3723d3", 217, 3),
    ("0000:9d:00.0", "GPU-c264e910-3f48-4b77-9c05-8a1f6d4834e4", 218, 4),
    ("0000:c3:00.0", "GPU-71b9a356-2e17-4c91-b543-9e2c7a5945f5", 219, 5),
    ("0000:d1:00.0", "GPU-d480f267-5c89-4d30-8e16-3f9b1c6056a6", 220, 6),
    ("0000:df:00.0", "GPU-19e5c678-4a32-4f88-9d27-7b0d2e7167b7", 221, 7),
]


def generate_cpuinfo() -> None:
    blocks: list[str] = []
    # 2 sockets x 56 cores x 2 threads = 224 logical processors
    # 0..55: socket 0 primary threads, 56..111: socket 1 primary threads
    # 112..167: socket 0 sibling threads, 168..223: socket 1 sibling threads
    for proc in range(224):
        if proc < 56:
            phys_id = 0
            core_id = proc
            apicid = core_id * 2
        elif proc < 112:
            phys_id = 1
            core_id = proc - 56
            apicid = 128 + core_id * 2
        elif proc < 168:
            phys_id = 0
            core_id = proc - 112
            apicid = core_id * 2 + 1
        else:
            phys_id = 1
            core_id = proc - 168
            apicid = 128 + core_id * 2 + 1

        block = f"""processor\t: {proc}
vendor_id\t: GenuineIntel
cpu family\t: 6
model\t\t: 143
model name\t: Intel(R) Xeon(R) Platinum 8480+
stepping\t: 8
microcode\t: 0x2b0005c0
cpu MHz\t\t: 2000.000
cache size\t: 107520 KB
physical id\t: {phys_id}
siblings\t: 112
core id\t\t: {core_id}
cpu cores\t: 56
apicid\t\t: {apicid}
initial apicid\t: {apicid}
fpu\t\t: yes
fpu_exception\t: yes
cpuid level\t: 32
wp\t\t: yes
flags\t\t: {CPU_FLAGS}
bugs\t\t: spectre_v1 spectre_v2 spec_store_bypass swapgs eibrs_pbrsb
bogomips\t: 4000.00
clflush size\t: 64
cache_alignment\t: 64
address sizes\t: 46 bits physical, 57 bits virtual
power management:"""
        blocks.append(block)

    cpuinfo_path = HONEYFS / "proc" / "cpuinfo"
    cpuinfo_path.parent.mkdir(parents=True, exist_ok=True)
    cpuinfo_path.write_text("\n\n".join(blocks) + "\n", encoding="utf-8", newline="\n")


def generate_nvidia_proc() -> None:
    # Note: PCI bus directories contain ':' (e.g. 0000:1b:00.0), which Windows
    # filesystems disallow on disk. On POSIX we write them to honeyfs/ as well;
    # on all platforms scripts/build_h100_fs.py embeds them directly into
    # etc/fs.pickle (A_CONTENTS), so Cowrie serves them seamlessly everywhere.
    import os

    if os.name == "nt":
        return
    for bus_id, uuid, irq, minor in GPUS:
        info = f"""Model: \t\t NVIDIA H100 80GB HBM3
IRQ:   \t\t {irq}
GPU UUID: \t {uuid}
Video BIOS: \t 96.00.89.00.01
Bus Type: \t PCIe
DMA Size: \t 52 bits
DMA Mask: \t 0xfffffffffffff
Bus Location: \t {bus_id}
Device Minor: \t {minor}
GPU Excluded: \t No
"""
        p = HONEYFS / "proc" / "driver" / "nvidia" / "gpus" / bus_id / "information"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(info, encoding="utf-8", newline="\n")


def generate_lure_files() -> None:
    ubuntu_readme = HONEYFS / "home" / "ubuntu" / "README.txt"
    ubuntu_readme.parent.mkdir(parents=True, exist_ok=True)
    ubuntu_readme.write_text(
        "Shared operator account on dgx-h100-01.\n"
        "Use `mladmin` or `/raid` for model weights and checkpoint storage.\n",
        encoding="utf-8",
        newline="\n",
    )

    model_cfg = HONEYFS / "raid" / "models" / "Llama-3.1-70B-Instruct" / "config.json"
    model_cfg.parent.mkdir(parents=True, exist_ok=True)
    model_cfg.write_text(
        json.dumps(
            {
                "architectures": ["LlamaForCausalLM"],
                "bos_token_id": 128000,
                "eos_token_id": [128001, 128008, 128009],
                "hidden_act": "silu",
                "hidden_size": 8192,
                "intermediate_size": 28672,
                "max_position_embeddings": 131072,
                "model_type": "llama",
                "num_attention_heads": 64,
                "num_hidden_layers": 80,
                "num_key_value_heads": 8,
                "torch_dtype": "bfloat16",
                "vocab_size": 128256,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )


if __name__ == "__main__":
    generate_cpuinfo()
    generate_nvidia_proc()
    generate_lure_files()
    print("Generated honeyfs hardware & lure files successfully.")
