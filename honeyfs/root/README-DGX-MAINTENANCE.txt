DGX H100 Node 01 (dgx-h100-01.ai.internal) - Operations Notes
=============================================================
Chassis S/N: 1584223009418
BMC IP:      10.24.254.101
IB Fabric:   8x ConnectX-7 NDR 400Gb/s (mlx5_0..mlx5_7)
GPUs:        8x NVIDIA H100 80GB HBM3 SXM5 + 4x NVSwitch Gen3

Allocation Policy:
- GPUs 0,1,2,3: Production vLLM inference (Llama-3.1-70B-Instruct, TP=4)
- GPUs 4,5,6,7: Reserved for FSDP fine-tuning / evaluation jobs

Storage:
- /raid         : 28TB local NVMe RAID0 (model weights & checkpoints)
- /mnt/datasets : Lustre RDMA mount (10.24.0.10:/lustre/ai-datasets)
