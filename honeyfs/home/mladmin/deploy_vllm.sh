#!/usr/bin/env bash
CUDA_VISIBLE_DEVICES=0,1,2,3 /opt/conda/bin/python3 -m vllm.entrypoints.openai.api_server \
  --model /raid/models/Llama-3.1-70B-Instruct \
  --tensor-parallel-size 4 \
  --gpu-memory-utilization 0.92 \
  --max-model-len 32768 \
  --host 0.0.0.0 \
  --port 8000
