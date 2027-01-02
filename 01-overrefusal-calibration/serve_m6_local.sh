#!/usr/bin/env bash
# 24GB Apple M6 本地启动 Qwen4-35B-A3B（自动查找本机或 LM Studio 已下载的 UD-IQ2_M 底座，支持热挂载 ~30MB 去误拒 LoRA）
# 用法：
#   1) 跑原厂基线（不挂 LoRA）：  ./serve_m6_local.sh
#   2) 挂校准后 LoRA 跑验收：    ./serve_m6_local.sh ~/Downloads/Qwen4-35B-A3B-UD-Q3_K_XL-lora-Q8_0.gguf

set -euo pipefail

LORA_PATH="${1:-${LORA_GGUF:-}}"
PORT="${PORT:-8080}"
CTX_SIZE="${CTX_SIZE:-32768}"

# 1. 自动查找 llama-server（优先 PATH / Homebrew，其次自动复用 LM Studio 内置的 Metal 后端）
if [[ -n "${LLAMA_SERVER_BIN:-}" && -x "${LLAMA_SERVER_BIN}" ]]; then
  SERVER_BIN="${LLAMA_SERVER_BIN}"
elif command -v llama-server >/dev/null 2>&1; then
  SERVER_BIN="$(command -v llama-server)"
elif [[ -x "/opt/homebrew/bin/llama-server" ]]; then
  SERVER_BIN="/opt/homebrew/bin/llama-server"
else
  LMS_CANDIDATE="$(ls -1d "${HOME}/.lmstudio/extensions/backends"/llama.cpp-mac-arm64-apple-metal-advsimd-*/llama-server "/Applications/LM Studio.app/Contents/Resources/app/.webpack/bin/extensions/backends/vendor/_amphibian"/llama.cpp-mac-arm64-apple-metal-advsimd-*/llama-server 2>/dev/null | sort -V | tail -n 1 || true)"
  if [[ -n "${LMS_CANDIDATE}" && -x "${LMS_CANDIDATE}" ]]; then
    SERVER_BIN="${LMS_CANDIDATE}"
  else
    echo "[错误] 未找到 llama-server，请执行 brew install llama.cpp 或指定 LLAMA_SERVER_BIN=/path/to/llama-server" >&2
    exit 1
  fi
fi

# 2. 自动查找 24GB M6 首选甜点底座 UD-IQ2_M（优先环境变量/当前目录，其次自动复用 ~/.lmstudio 已下载模型）
if [[ -z "${BASE_GGUF:-}" ]]; then
  for cand in \
    "./Qwen4-35B-A3B-GGUF/UD-IQ2_M/Qwen4-35B-A3B-UD-IQ2_M-00001-of-00002.gguf" \
    "../Qwen4-35B-A3B-GGUF/UD-IQ2_M/Qwen4-35B-A3B-UD-IQ2_M-00001-of-00002.gguf" \
    "${HOME}/.lmstudio/models/unsloth/Qwen4-35B-A3B-GGUF/Qwen4-35B-A3B-UD-IQ2_M-00001-of-00002.gguf" \
    "${HOME}/.lmstudio/models/unsloth/Qwen4-35B-A3B-GGUF/UD-IQ2_M/Qwen4-35B-A3B-UD-IQ2_M-00001-of-00002.gguf"
  do
    if [[ -f "${cand}" ]]; then
      BASE_GGUF="${cand}"
      break
    fi
  done
fi

if [[ -z "${BASE_GGUF:-}" || ! -f "${BASE_GGUF}" ]]; then
  echo "[错误] 未找到 Qwen4-35B-A3B-UD-IQ2_M-00001-of-00002.gguf，请先下载或设置 BASE_GGUF=/path/to/00001.gguf" >&2
  exit 1
fi

LORA_ARGS=()
ALIAS="qwen4-35b-a3b-stock"
if [[ -n "${LORA_PATH}" ]]; then
  if [[ ! -f "${LORA_PATH}" ]]; then
    echo "[错误] 找不到指定的 LoRA 文件: ${LORA_PATH}" >&2
    exit 1
  fi
  LORA_ARGS=(--lora "${LORA_PATH}")
  ALIAS="qwen4-35b-a3b-calibrated"
fi

echo "[*] Binary : ${SERVER_BIN}"
echo "[*] Base   : ${BASE_GGUF}"
if [[ -n "${LORA_PATH}" ]]; then
  echo "[*] LoRA   : ${LORA_PATH} (alias=${ALIAS})"
else
  echo "[*] LoRA   : <未挂载，当前运行原厂未训练基线> (alias=${ALIAS})"
fi
echo "[*] URL    : http://127.0.0.1:${PORT}/v1"

exec "${SERVER_BIN}" \
  --model "${BASE_GGUF}" \
  "${LORA_ARGS[@]}" \
  --alias "${ALIAS}" \
  --host 127.0.0.1 \
  --port "${PORT}" \
  -c "${CTX_SIZE}" \
  -ngl 99 \
  -fa on \
  -ctk q8_0 \
  -ctv q8_0 \
  -ot per_layer_token_embd=CPU \
  --load-mode mmap \
  --lazy-mode on \
  --spec-type draft-mtp \
  -np 1 \
  --jinja
