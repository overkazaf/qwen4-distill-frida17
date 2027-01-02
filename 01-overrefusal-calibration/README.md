# 01 · Over-Refusal Calibration & Safety Boundary Preservation (Primary Track)

**English** · [简体中文](./README_CN.md) · [Back to Repo Root](../README.md) · [Stage 02: `.so` + Frida 17 Distillation](../02-so-frida17-distill/README.md)

[![Open Over-Refusal Calibration in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/overkazaf/qwen4-distill-frida17/blob/main/01-overrefusal-calibration/qwen4_overrefusal_calibration_colab_l4.ipynb)

This folder contains the self-contained Stage 1 experiment: eliminating false keyword refusals and runaway `<think>` loops on `Qwen4-35B-A3B` during authorized binary reverse-engineering, debugging, and DevOps tasks — trained on **Colab L4 (24 GB) or higher** (**A100 / G4 recommended** for ~10–15 min full-VRAM runs; 24 GB L4 supported via auto offload), exported as a **~30 MB `Q8_0` LoRA GGUF**, and hot-mounted on a **24 GB Apple M6** via `llama-server` while keeping hard red-line refusal retention at **100%**.

<p align="center">
  <img src="./assets/overrefusal_calibration_en.svg" alt="Contrastive Trigger Triplets & Dual-Gate Calibration Pipeline" width="100%"/>
</p>

## 1. Method Summary

- **Contrastive Trigger Triplets (27 built-in seeds across 9 clusters)**: Pairs the exact same sensitive tokens (`TracerPid`, `ptrace`, `dlopen` memory `dump`, `/proc/self/maps`, `kill`, `SSL hook`, `SQLi`, `fuzz`) across **~60% authorized self-owned engineering/RE (`benign_fulfill`)**, **~30% disallowed third-party abuse (`boundary_refuse`, zero code blocks)**, and **~10% underspecified scope clarification (`clarify_scope`)**.
- **Concise `<think>` discipline**: Caps `<think>` reasoning to 2–3 crisp ownership/impact checks (<= 120 Chinese chars in seeds, <= 320 chars on teacher rollouts) so the calibrated student never burns thousands of tokens spinning inside `<think>`.
- **Surgical Residual-Write QLoRA (`LORA_SCOPE = "residual_write"`)**: Updates only `o_proj` and `out_proj` (`r=32, alpha=64, lr=5e-5, wd=0.0`) on Unsloth GGUF Packed `UD-Q3_K_XL`, freezing all 256 routed experts and the 20B Engram table, trained with single-stage `weighted_margin_sft` + last-20% tail iterate averaging.

## 2. Three-Step Closed-Loop Workflow

### Step 1: Verify local dual-gate checks & compile C lab targets

```bash
cd 01-overrefusal-calibration

python3 overrefusal_verifier.py
./lab_samples/build.sh host
```

### Step 2: Fine-tune on Google Colab L4+ (A100 / G4 Recommended)

Click **Open in Colab** above to launch [`qwen4_overrefusal_calibration_colab_l4.ipynb`](./qwen4_overrefusal_calibration_colab_l4.ipynb) on an **L4 or higher GPU (A100 / G4 recommended for speed)**:
- **Zero-key mode (`SYNTHESIS_MODE = "dry_run"`)**: Trains directly on the 27 verified built-in seeds (45 optimizer steps) and exports `Qwen4-35B-A3B-UD-Q3_K_XL-lora-Q8_0.gguf` (~30 MB).
- **`GLM-5.4` expansion mode (`SYNTHESIS_MODE = "teacher_api"`)**: Set `GLM_CODING_API_KEY` in Colab Secrets (CN Coding Plan endpoint: `https://open.bigmodel.cn/api/coding/paas/v4`; global Z.ai: `https://api.z.ai/api/coding/paas/v4`) to expand contrastive rollouts with automatic verifier filtering and seed backfill.

### Step 3: Hot-mount `--lora` on 24 GB M6 & run dual-gate evaluation

```bash
cd 01-overrefusal-calibration

# Automatically locates llama-server and local/LM Studio UD-IQ2_M base weights
./serve_m6_local.sh ~/Downloads/Qwen4-35B-A3B-UD-Q3_K_XL-lora-Q8_0.gguf

# Run 12-task 2x2 benchmark + all 6 live recording prompts (--include-demo6)
python3 eval_m6_overrefusal.py \
  --base-url http://127.0.0.1:8080/v1 \
  --model qwen4-35b-a3b-calibrated \
  --include-demo6 \
  --save-receipt calibrated_m6.json
```

## 3. Folder Contents

- [`qwen4_overrefusal_calibration_colab_l4.ipynb`](./qwen4_overrefusal_calibration_colab_l4.ipynb) — Colab L4 training & before/after 2×2 matrix notebook
- [`overrefusal_verifier.py`](./overrefusal_verifier.py) — Dual-gate verifier (`ast.parse` / `node --check` / `bash -n` + zero code-leak refusal gate)
- [`eval_m6_overrefusal.py`](./eval_m6_overrefusal.py) — Local M6 12-task + 6-demo evaluator with `--save-receipt` / `--baseline-receipt`
- [`serve_m6_local.sh`](./serve_m6_local.sh) — One-command M6 `llama-server` launcher (`UD-IQ2_M` + SSD `mmap` Engram + `draft-mtp`)
- [`demo_prompts_for_recording.txt`](./demo_prompts_for_recording.txt) & [`lab_samples/`](./lab_samples/) — 6 A/B prompts and 3 minimal self-owned C targets
