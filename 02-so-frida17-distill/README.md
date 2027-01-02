# 02 · `.so` Static Contract & Frida 17 Script Distillation (Stage 2)

**English** · [简体中文](./README_CN.md) · [Back to Repo Root](../README.md) · [Stage 01: Over-Refusal Calibration](../01-overrefusal-calibration/README.md)

[![Open .so+Frida17 Distillation in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/overkazaf/qwen4-distill-frida17/blob/main/02-so-frida17-distill/qwen4_distill_frida17_colab_l4.ipynb)

This folder contains Stage 2 of the project: teaching `Qwen4-35B-A3B` exact ELF `.dynsym` Itanium mangling, ARM64 implicit `this` / `JNIEnv*` argument slots, struct pointer dereferencing, and strict **Frida 17** APIs using forward-compiled C/C++ ground truth and [`frida17_verifier.py`](./frida17_verifier.py).

## Quickstart

```bash
cd 02-so-frida17-distill

python3 frida17_verifier.py
python3 eval_m6_local.py --offline-self-test

python3 eval_m6_local.py \
  --base-url http://127.0.0.1:8080/v1 \
  --model qwen4-35b-a3b-so-frida17 \
  --suite full18 \
  --save-receipt candidate_m6.json
```
