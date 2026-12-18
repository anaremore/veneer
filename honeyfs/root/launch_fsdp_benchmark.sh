#!/usr/bin/env bash
set -euo pipefail

export CUDA_VISIBLE_DEVICES=4,5,6,7
export NCCL_IB_DISABLE=0
export NCCL_NET_GDR_LEVEL=5
export OMP_NUM_THREADS=16

torchrun --nproc_per_node=4 \
  /raid/training/fsdp_finetune.py \
  --model_path /raid/models/Llama-3.1-70B-Instruct \
  --dataset /mnt/datasets/instruct_mix_v4.jsonl \
  --bf16 True \
  --batch_size 8 \
  --output_dir /raid/checkpoints/run-$(date +%Y%m%d)
