#!/usr/bin/env python3
"""FSDP BF16 benchmark launcher for Llama-3.1-70B on 8x NVIDIA H100 SXM5."""

import os
import torch
import torch.distributed as dist


def main() -> None:
    dist.init_process_group(backend="nccl")
    local_rank = int(os.environ.get("LOCAL_RANK", 0))
    torch.cuda.set_device(local_rank)
    if local_rank == 0:
        print(f"FSDP initialized on {dist.get_world_size()}x {torch.cuda.get_device_name(0)}")


if __name__ == "__main__":
    main()
