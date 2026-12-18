nvidia-smi
CUDA_VISIBLE_DEVICES=0,1,2,3 ./deploy_vllm.sh
curl -s http://localhost:8000/v1/models | jq .
nvidia-smi --query-gpu=index,name,utilization.gpu,memory.used --format=csv
ls -la /raid/models/Llama-3.1-70B-Instruct
